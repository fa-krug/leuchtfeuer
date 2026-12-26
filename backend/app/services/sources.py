"""Where problems come from: one function per source, each turning what CI (or the worker) reported into
:func:`problems.report` and :func:`problems.resolve` calls.

=========================  ======================================  ==============================================
Event                      Key                                     Fixed when
=========================  ======================================  ==============================================
``gate_failed``            ``gate:<repo>:<branch>``                a later scan of the branch passes the gate
                                                                   (dismissed when the branch ends)
``findings_new``           ``findings:<repo>``                     its findings are fixed (triaged: triaged)
``cve_new``                ``cve:<scope>:<type>/<package>``        a later check of the SBOM no longer matches
                                                                   (triaged: every match VEX'd as not affected)
``dependencies_outdated``  ``dependencies:<repo>``                 a later check reports nothing outdated (held
                                                                   back by a dependency hold does not count)
``pipeline_failed``        ``pipeline:<repo>:<branch>``            a later pipeline of the branch uploads a scan
``pipeline_standard``      ``pipeline-standard:<repo>``            a later check finds the CI file current
``dast_findings``          ``dast:<repo>:<target>``                its findings are fixed by later staging scans
``bug``                    ``bug:<service>:<fingerprint>``         not seen for 24 hours since a new service
                                                                   version, quiet for 7 days, or resolved by a
                                                                   person
``accepted_risk_expired``  ``risk:<repo>``                         its findings are fixed or triaged again
=========================  ======================================  ==============================================
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import any_of
from app.core.masking import mask, tail
from app.models import Finding, Problem, Release, ReleaseImage, Repository, Rule, Scan, VulnerabilityMatch
from app.services import depholds, pipeline_check, problems
from app.services.pipeline_standard import DIVERGED

#: Findings with full details in an event (the rest is counted).
DETAIL_FINDINGS = 50
#: Characters of a finding's rule help kept in an event.
HELP = 1_500
#: Characters of the diff of a pipeline check kept in an event.
DIFF = 50_000
#: Characters of one job log tail kept in an event.
LOG_TAIL = 16_000
#: Packages (outdated, held) with details in an event.
DETAIL_PACKAGES = 500
#: VEX states that take a vulnerability out of a problem.
VEX_DONE = ("not_affected", "fixed")


# --- findings -------------------------------------------------------------------------------------------------
def finding_details(db: Session, findings: Sequence[Finding]) -> list[dict[str, Any]]:
    """The findings as events show them: rule, place, message, help and flagged code (secrets arrive masked)."""
    shown = sorted(findings, key=lambda f: (f.route or f.file or "", f.start_line or 0, f.tool, f.rule_id))[
        :DETAIL_FINDINGS
    ]
    keys = {(f.tool, f.rule_id) for f in shown}
    rules = {
        (r.tool, r.rule_id): r
        for r in db.scalars(select(Rule).where(Rule.tool.in_({t for t, _ in keys})))
        if (r.tool, r.rule_id) in keys
    }
    out = []
    for f in shown:
        rule = rules.get((f.tool, f.rule_id))
        props = f.properties or {}
        handler = props.get("leuchtfeuer/handler")
        out.append(
            {
                "id": str(f.id),
                "fingerprint": f.fingerprint,
                "tool": f.tool,
                "rule_id": f.rule_id,
                "rule_name": rule.name if rule and rule.name else None,
                "severity": f.severity,
                "category": f.category,
                "file": f.file or None,
                "start_line": f.start_line,
                "end_line": f.end_line,
                "route": f.route,
                "parameter": props.get("leuchtfeuer/parameter") or None,
                "handler": f"{handler.get('file')}:{handler.get('line') or '?'}" if isinstance(handler, dict) else None,
                "message": mask(f.message or "")[:2_000],
                "help": mask(rule.help_text or rule.short_description or "")[:HELP] if rule else None,
                "help_uri": rule.help_uri if rule else None,
                "cwe": list(dict.fromkeys([*(f.cwe or []), *((rule.cwe or []) if rule else [])]))[:5],
                "snippet": mask(f.snippet)[:600] if f.snippet else None,
            }
        )
    return out


def _findings(db: Session, repository_id: uuid.UUID, fingerprints: Sequence[str]) -> list[Finding]:
    if not fingerprints:
        return []
    return list(
        db.scalars(
            select(Finding).where(
                Finding.repository_id == repository_id, Finding.fingerprint == any_of(list(fingerprints))
            )
        )
    )


def _finding_problem(
    db: Session,
    repo: Repository,
    *,
    type_: str,
    key: str,
    new: Sequence[str],
    branch: str | None,
    commit: str | None,
    extra: dict[str, Any] | None = None,
) -> Any:
    """Report a finding problem: the new fingerprints plus those of the problem that still count."""
    if not new:
        return None
    items = sorted(set(problems.live_items(db, problems.get(db, repo.project_id, key))) | set(new))
    found = _findings(db, repo.id, items)
    details = {**(extra or {}), "findings": finding_details(db, found), "findings_total": len(found)}
    return problems.report(
        db,
        problems.Report(
            project_id=repo.project_id,
            repository_id=repo.id,
            type=type_,
            key=key,
            items=items,
            details=details,
            branch=branch,
            commit=commit,
        ),
    )


# --- scans ----------------------------------------------------------------------------------------------------
def on_scan(db: Session, repo: Repository, scan: Scan) -> list[Any]:
    """After a pipeline's scan: its gate, new findings of a scheduled scan, fixes it shows."""
    if scan.kind != "ci" or scan.status != "done":
        return []
    raised: list[Any] = []
    pid = repo.project_id
    gate_key = f"gate:{repo.id}:{scan.branch}"
    new = list((scan.summary or {}).get("new_fingerprints") or [])
    problems.refresh_findings(db, [repo.id])
    if scan.gate_status == "passed":
        problems.resolve_key(db, pid, gate_key, resolution=f"the gate passed at {scan.commit_sha[:12]}")
    scheduled_default = scan.trigger == "schedule" and scan.is_default_branch
    if scheduled_default:
        raised.append(
            _finding_problem(
                db,
                repo,
                type_="findings_new",
                key=f"findings:{repo.id}",
                new=new,
                branch=scan.branch,
                commit=scan.commit_sha,
                extra={"scan_id": str(scan.id), "pipeline_url": scan.pipeline_url},
            )
        )
    elif scan.gate_status == "failed":
        failed = [g for g in scan.gate_results or [] if not g.get("passed", True) and not g.get("advisory")]
        found = _findings(db, repo.id, new)
        details = {
            "scan_id": str(scan.id),
            "pipeline_url": scan.pipeline_url,
            "mr_id": scan.mr_id,
            "target_branch": scan.target_branch,
            "gates": [{"id": g.get("id"), "name": g.get("name"), "message": g.get("message")} for g in failed],
            "findings": finding_details(db, found),
            "findings_total": len(found),
        }
        raised.append(
            problems.report(
                db,
                problems.Report(
                    project_id=pid,
                    repository_id=repo.id,
                    type="gate_failed",
                    key=gate_key,
                    items=[*new, *(f"gate:{g.get('id')}" for g in failed)],
                    details=details,
                    branch=scan.branch,
                    commit=scan.commit_sha,
                ),
            )
        )
    pipeline = problems.get(db, pid, f"pipeline:{repo.id}:{scan.branch}")
    failed_pipeline = (pipeline.details or {}).get("pipeline_id") if pipeline else None
    if pipeline is not None and (not failed_pipeline or (scan.pipeline_id and scan.pipeline_id != failed_pipeline)):
        problems.resolve(db, pipeline, resolution="a later pipeline of the branch uploaded its scan")
    return [e for e in raised if e is not None]


def on_branches(db: Session, repo: Repository, live: set[str]) -> int:
    """Gate problems of branches that ended are dismissed (they were neither fixed nor merged as they were)."""
    ended = 0
    prefix = f"gate:{repo.id}:"
    for p in db.scalars(
        select(Problem).where(
            Problem.project_id == repo.project_id,
            Problem.repository_id == repo.id,
            Problem.type == "gate_failed",
            Problem.state == "open",
        )
    ):
        branch = p.key[len(prefix) :]
        if branch != repo.default_branch and branch not in live:
            problems.dismiss(db, p, by="ci", reason="the branch ended")
            ended += 1
    return ended


def on_staging_scan(db: Session, repo: Repository, scan: Scan, new: Sequence[Finding]) -> Any:
    problems.refresh_findings(db, [repo.id])
    return _finding_problem(
        db,
        repo,
        type_="dast_findings",
        key=f"dast:{repo.id}:{scan.target_url}",
        new=[f.fingerprint for f in new],
        branch=scan.branch,
        commit=scan.commit_sha,
        extra={"target_url": scan.target_url, "scan_id": str(scan.id)},
    )


def on_risks_expired(db: Session, findings: Sequence[Finding]) -> list[Any]:
    by_repo: dict[uuid.UUID, list[Finding]] = defaultdict(list)
    for f in findings:
        by_repo[f.repository_id].append(f)
    raised = []
    for repo_id, group in by_repo.items():
        repo = db.get(Repository, repo_id)
        if repo is None:
            continue
        key = f"risk:{repo.id}"
        items = sorted(
            set(problems.live_items(db, problems.get(db, repo.project_id, key))) | {f.fingerprint for f in group}
        )
        found = _findings(db, repo.id, items)
        details = finding_details(db, found)
        expired = {f.fingerprint: f for f in group}
        for d in details:
            f = expired.get(d["fingerprint"])
            if f is not None:
                d["accepted_until"] = f.accepted_until.isoformat() if f.accepted_until else None
                d["accepted_by"] = f.accepted_by
        raised.append(
            problems.report(
                db,
                problems.Report(
                    project_id=repo.project_id,
                    repository_id=repo.id,
                    type="accepted_risk_expired",
                    key=key,
                    items=items,
                    details={"findings": details, "findings_total": len(found)},
                    branch=repo.default_branch,
                ),
            )
        )
    return [e for e in raised if e is not None]


# --- CI checks ------------------------------------------------------------------------------------------------
def on_pipeline_check(db: Session, repo: Repository, result: dict[str, Any], system: str) -> Any:
    key = f"pipeline-standard:{repo.id}"
    state = result.get("state")
    if state in ("current", "adapted"):
        problems.resolve_key(db, repo.project_id, key, resolution=f"the CI file is {state}")
        return None
    if state not in DIVERGED:
        return None
    differences = list(result.get("differences") or [])
    items = [f"{d.get('job')}:{d.get('kind')}" for d in differences] or [str(state)]
    details = {
        "state": state,
        "system": system,
        "ci_path": result.get("ci_path"),
        "differences": differences,
        "diff": str(result.get("diff") or "")[:DIFF],
    }
    return problems.report(
        db,
        problems.Report(
            project_id=repo.project_id,
            repository_id=repo.id,
            type="pipeline_standard",
            key=key,
            items=items,
            details=details,
            branch=repo.default_branch,
        ),
    )


def on_dependencies(
    db: Session,
    repo: Repository,
    packages: list[dict[str, Any]],
    held: list[dict[str, Any]],
    *,
    branch: str | None,
    commit: str | None,
) -> tuple[Any, int, int]:
    """The daily dependency check: ``(event, outdated, held)``. The repository's dependency holds decide what is
    held (:func:`depholds.classify`); only outdated packages are the problem's items, so held ones never raise an
    event, and none outdated fixes the problem."""
    key = f"dependencies:{repo.id}"
    outdated, kept = depholds.classify(db, repo.id, packages, held)
    if not outdated:
        resolution = "no outdated dependencies reported"
        if kept:
            resolution += f" ({len(kept)} held back)"
        problems.resolve_key(db, repo.project_id, key, resolution=resolution)
        return None, 0, len(kept)

    def order(p: dict[str, Any]) -> tuple[str, str, str]:
        return p["ecosystem"], p["name"], p.get("manifest") or ""

    ordered, kept = sorted(outdated, key=order), sorted(kept, key=order)
    event = problems.report(
        db,
        problems.Report(
            project_id=repo.project_id,
            repository_id=repo.id,
            type="dependencies_outdated",
            key=key,
            items=[f"{p['ecosystem']}:{p['name']}@{p['latest']}" for p in ordered],
            details={
                "packages": ordered[:DETAIL_PACKAGES],
                "total": len(ordered),
                "held": kept[:DETAIL_PACKAGES],
                "held_total": len(kept),
            },
            branch=branch or repo.default_branch,
            commit=commit,
        ),
    )
    return event, len(ordered), len(kept)


def on_failure(
    db: Session,
    repo: Repository,
    *,
    system: str,
    jobs: list[dict[str, Any]],
    ci_text: str | None,
    ci_path: str | None,
    branch: str,
    commit: str | None,
    pipeline_id: str | None,
    pipeline_url: str | None,
    scan_received: bool,
) -> tuple[Any, list[dict[str, Any]]]:
    """A failed pipeline reported from CI: each failed job diagnosed (:func:`pipeline_check.diagnose`, from its
    name, the CI file and its log tail); a pipeline that failed only on the quality gate, or only in the failure
    job itself, raises nothing here (``gate_failed`` covers the gate)."""
    by_name = {j["name"]: j for j in jobs}
    path = ci_path or (".github/workflows/leuchtfeuer.yml" if system == "github" else ".gitlab-ci.yml")
    diagnosis = pipeline_check.diagnose(system, jobs, ci_text=ci_text, scan_received=scan_received, ci_path=path)
    for entry in diagnosis:
        log = by_name.get(entry["name"], {}).get("log_tail")
        if log:
            entry["log_tail"] = tail(mask(log), LOG_TAIL)
    if not pipeline_check.actionable(diagnosis):
        return None, diagnosis
    event = problems.report(
        db,
        problems.Report(
            project_id=repo.project_id,
            repository_id=repo.id,
            type="pipeline_failed",
            key=f"pipeline:{repo.id}:{branch}",
            items=[f"{e.get('job') or e['name']}:{e.get('cause')}" for e in diagnosis],
            details={
                "system": system,
                "ci_path": path,
                "pipeline_id": pipeline_id,
                "pipeline_url": pipeline_url,
                "jobs": diagnosis,
            },
            branch=branch,
            commit=commit,
        ),
    )
    return event, diagnosis


# --- vulnerabilities ------------------------------------------------------------------------------------------
def on_vulnerabilities(
    db: Session,
    *,
    project_id: uuid.UUID,
    repository_id: uuid.UUID | None,
    scope: str,
    target: dict[str, Any],
    branch: str | None = None,
    commit: str | None = None,
    count: int = 1,
    baseline: bool = False,
) -> list[Any]:
    """After the matches of one SBOM were stored: one problem per vulnerable package (``scope`` = ``img:<id>`` or
    ``repo:<id>``), fixed when no match of the package is left, triaged when every one left is VEX'd. ``baseline``:
    the target's first check, whose problems open without events (later checks raise cve_new for new matches)."""
    col = (
        VulnerabilityMatch.release_image_id == uuid.UUID(scope[4:])
        if scope.startswith("img:")
        else VulnerabilityMatch.repository_id == uuid.UUID(scope[5:])
    )
    matches = list(db.scalars(select(VulnerabilityMatch).where(col, VulnerabilityMatch.resolved_at.is_(None))))
    by_pkg: dict[tuple[str, str], list[VulnerabilityMatch]] = defaultdict(list)
    for m in matches:
        by_pkg[(m.package_type or "", m.package_name)].append(m)
    prefix = f"cve:{scope}:"
    raised: list[Any] = []
    seen_keys: set[str] = set()
    for (ptype, name), group in sorted(by_pkg.items()):
        key = f"{prefix}{ptype}/{name}"[:300]
        seen_keys.add(key)
        live = [m for m in group if m.vex_status not in VEX_DONE]
        if not live:
            problems.resolve_key(db, project_id, key, state="triaged", resolution="every match is VEX'd")
            continue
        live.sort(key=lambda m: (_SEVERITY_ORDER.get(m.severity, 9), m.vuln_id))
        details = {
            "target": target,
            "package": {
                "name": name,
                "type": ptype,
                "versions": sorted({m.package_version for m in live if m.package_version}),
                "purl": live[0].purl,
            },
            "vulnerabilities": [
                {
                    "id": m.vuln_id,
                    "severity": m.severity,
                    "fixed_version": m.fixed_version,
                    "aliases": list(m.aliases or [])[:5],
                    "kev": m.kev,
                    "epss": m.epss,
                    "description": mask(m.description or "")[:800] or None,
                }
                for m in live[:100]
            ],
        }
        raised.append(
            problems.report(
                db,
                problems.Report(
                    project_id=project_id,
                    repository_id=repository_id,
                    type="cve_new",
                    key=key,
                    items=sorted({m.vuln_id for m in live}),
                    details=details,
                    branch=branch,
                    commit=commit,
                    count=count,
                    silent=baseline,
                ),
            )
        )
    for p in db.scalars(
        select(Problem).where(
            Problem.project_id == project_id,
            Problem.type == "cve_new",
            Problem.key.startswith(prefix, autoescape=True),
            Problem.state.in_(("open", "triaged")),
        )
    ):
        if p.key not in seen_keys:
            problems.resolve(db, p, resolution="the vulnerability check no longer matches the package")
    return [e for e in raised if e is not None]


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def refresh_vex(db: Session, match: VulnerabilityMatch) -> None:
    """After a VEX decision: re-judge the package's problem."""
    if match.release_image_id:
        img = db.get(ReleaseImage, match.release_image_id)
        release = db.get(Release, img.release_id) if img else None
        if img is None or release is None:
            return
        on_vulnerabilities(
            db,
            project_id=release.project_id,
            repository_id=img.repository_id,
            scope=f"img:{img.id}",
            target=image_target(img),
            count=0,
        )
    elif match.repository_id:
        repo = db.get(Repository, match.repository_id)
        if repo is not None:
            on_vulnerabilities(
                db,
                project_id=repo.project_id,
                repository_id=repo.id,
                scope=f"repo:{repo.id}",
                target=repository_target(repo),
                count=0,
            )


def image_target(img: ReleaseImage) -> dict[str, Any]:
    return {"kind": "image", "ref": img.ref, "digest": img.digest, "label": f"image {img.ref}"}


def repository_target(repo: Repository) -> dict[str, Any]:
    return {"kind": "repository", "ref": repo.path, "digest": None, "label": f"repository {repo.path}"}
