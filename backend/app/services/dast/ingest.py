"""A staging scan's findings: the staging target is the reference for dynamic findings.

* A staging scan's baseline is the previous staging scan of the same target (repository and URL); a finding is new
  when the previous scan of that target that ran its tool did not have it. Several tools (the scheduled DAST job, a
  pen test with its own tool name) can test one target on their own schedules.
* It marks the open ``dast`` findings of its repository fixed when they are gone, but only for tools that ran
  successfully (``executionSuccessful``); a finding that shows up again opens again.
* What it finds is open on the reference (``on_default_branch``): lists, KPIs and advisories count it. Pipeline scans
  never fix or count dynamic findings, and ``branch_closed`` does not apply to them.
* No gate: staging scans are advisory.
* Recorded traffic must arrive masked: a run that carries an unmasked credential is refused (it fixes nothing).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.canonical import canonical_hash, canonical_json
from app.core.catalog import DYNAMIC_CATEGORIES, SEVERITIES, catalog_version
from app.core.db import any_of, utcnow
from app.models import Finding, FindingOccurrence, Repository, Scan, ScanArtifact
from app.models.findings import CLOSED_TRIAGE, REOPENS
from app.services import audit, occurrences, profiles
from app.services.ingest import HANDLER_KEY, _gz, _upsert_rules, extract_items, is_active_triage

MASK = "****"
#: Headers whose values never arrive unmasked.
SECRET_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


def unmasked(sarif: dict[str, Any]) -> str | None:
    """Why a run's traffic looks unmasked (None: it does not): a secret header with a value, or a JWT."""
    text = json.dumps(sarif, ensure_ascii=False)
    if _JWT.search(text):
        return "a token (JWT)"
    for run in sarif.get("runs") or []:
        for res in run.get("results") or []:
            for part in ("webRequest", "webResponse"):
                headers = (res.get(part) or {}).get("headers") or {}
                for name, value in headers.items() if isinstance(headers, dict) else []:
                    if str(name).lower() in SECRET_HEADERS and str(value) not in ("", MASK):
                        return f"the {name} header"
    return None


def _versions(runs: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for entry in runs:
        for run in entry["sarif"].get("runs") or []:
            version = ((run.get("tool") or {}).get("driver") or {}).get("version")
            if version:
                out[entry["tool"]] = str(version)
    return out


def previous_scan(
    db: Session, repository_id: Any, target_url: str, before: Scan | None = None, tool: str | None = None
) -> Scan | None:
    """The previous finished staging scan of the target (same repository and URL): the baseline of the next one.
    With ``tool``: the previous one that ran that tool (a target can be tested by several tools on their own
    schedules, e.g. the scheduled DAST job and a pen test)."""
    q = select(Scan).where(
        Scan.kind == "staging",
        Scan.repository_id == repository_id,
        Scan.target_url == target_url,
        Scan.status == "done",
    )
    if before is not None:
        q = q.where(Scan.id != before.id, Scan.created_at <= before.created_at)
    if tool is not None:
        q = q.where(
            select(ScanArtifact.id)
            .where(ScanArtifact.scan_id == Scan.id, ScanArtifact.kind == "sarif", ScanArtifact.tool == tool)
            .exists()
        )
    return db.scalar(q.order_by(Scan.created_at.desc()).limit(1))


def _handler(it: Any) -> dict[str, Any] | None:
    if not it.related:
        return None
    file, line, _end = it.related[0]
    return {"file": file, "line": line} if file else None


def ingest_staging(
    db: Session,
    repo: Repository,
    *,
    target_url: str,
    branch: str,
    commit_sha: str,
    runs: list[dict[str, Any]],
    modes: list[str] | None = None,
) -> tuple[Scan, list[Finding]]:
    """Store the SARIF runs (``[{tool, category, sarif}]``) of a test of ``target_url`` as a staging scan; returns
    it and its new findings."""
    now = utcnow()
    profile, profile_version = profiles.effective(db, repo.project_id)
    scan = Scan(
        repository_id=repo.id,
        commit_sha=commit_sha.lower(),
        branch=branch,
        is_default_branch=False,
        kind="staging",
        target_url=target_url,
        catalog_version=catalog_version(),
        tool_versions=_versions(runs),
        profile_version=profile_version,
        profile_snapshot=profile,
        stats={"modes": list(modes or [])},
        status="processing",
    )
    db.add(scan)
    db.flush()
    ordered = sorted(runs, key=lambda r: (r["tool"], r["category"], canonical_hash(r["sarif"])))
    scan.sarif_hash = canonical_hash(ordered)
    for entry in ordered:
        data = canonical_json(entry["sarif"])
        db.add(
            ScanArtifact(
                scan_id=scan.id,
                kind="sarif",
                tool=entry["tool"],
                fmt=entry["category"],
                sha256=hashlib.sha256(data).hexdigest(),
                content_gz=_gz(data),
            )
        )
    rules: dict[tuple[str, str], dict[str, Any]] = {}
    items, tools_ok = extract_items(profile, ordered, rules)
    items = {fp: it for fp, it in items.items() if it.category in DYNAMIC_CATEGORIES}
    _upsert_rules(db, rules)
    existing = {
        f.fingerprint: f
        for f in db.scalars(
            select(Finding).where(Finding.repository_id == repo.id, Finding.fingerprint == any_of(list(items)))
        )
    }
    seen: dict[str, Finding] = {}
    for fp, it in items.items():
        f = existing.get(fp)
        if f is None:
            f = Finding(
                repository_id=repo.id,
                fingerprint=fp,
                tool=it.tool,
                rule_id=it.rule_id[:300],
                category=it.category,
                first_seen_scan_id=scan.id,
                first_seen_at=now,
                status="open",
                labels=[],
                is_legacy=False,
            )
            db.add(f)
        elif f.status in REOPENS:
            f.status, f.fixed_at, f.fixed_scan_id = "open", None, None
            audit.record(
                db,
                "finding.reopened",
                object_type="finding",
                object_id=f.id,
                after={"scan_id": str(scan.id), "reason": "reappeared"},
            )
        props = dict(it.properties)
        handler = _handler(it)
        if handler:
            props[HANDLER_KEY] = handler
        f.severity, f.kpi, f.category, f.cwe = it.severity, it.kpi, it.category, it.cwe
        f.message = it.message
        f.file, f.start_line, f.end_line, f.route = "", None, None, it.route
        f.snippet = it.snippet
        f.suppressed, f.suppression_kind, f.suppression_reason = (
            it.suppressed,
            it.suppression_kind,
            it.suppression_reason,
        )
        f.properties = props
        f.last_seen_scan_id, f.last_seen_at, f.last_seen_commit = scan.id, now, scan.commit_sha
        f.on_default_branch = True  # open on the reference: the target
        seen[fp] = f
    db.flush()
    for fp, f in seen.items():
        it = items[fp]
        db.add(
            FindingOccurrence(finding_id=f.id, scan_id=scan.id, file="", message=it.message, suppressed=it.suppressed)
        )

    # --- fixed: gone from the target, only for tools that ran successfully ---------------------------------------
    fixed = 0
    ran_ok = {t for t in tools_ok if any(e["tool"] == t for e in ordered)}
    if ran_ok:
        gone = db.scalars(
            select(Finding).where(
                Finding.repository_id == repo.id,
                Finding.category.in_(DYNAMIC_CATEGORIES),
                Finding.tool.in_(ran_ok),
                Finding.status != "fixed",
                Finding.on_default_branch.is_(True),
                Finding.last_seen_scan_id.is_distinct_from(scan.id),
            )
        )
        for f in gone:
            f.status, f.fixed_at, f.fixed_scan_id, f.on_default_branch = "fixed", now, scan.id, False
            fixed += 1

    # --- baseline and new findings ----------------------------------------------------------------------------
    # Each tool is compared with the previous scan that ran it, so tools testing the target on their own
    # schedules don't make each other's findings new.
    baseline = previous_scan(db, repo.id, target_url, scan)
    scan.baseline_scan_id = baseline.id if baseline else None
    baseline_fps: dict[str, set[str]] = {}
    for tool in {e["tool"] for e in ordered}:
        prev = previous_scan(db, repo.id, target_url, scan, tool=tool)
        baseline_fps[tool] = occurrences.baseline_fingerprints(db, prev) if prev else set()
    new = [
        f
        for fp, f in seen.items()
        if fp not in baseline_fps.get(f.tool, set())
        and not f.suppressed
        and not is_active_triage(f)
        and f.status not in CLOSED_TRIAGE
    ]
    scan.gate_status = "not_evaluated"
    scan.gate_results = [
        {
            "id": "staging",
            "name": "Staging scan (advisory)",
            "type": "advisory",
            "passed": True,
            "advisory": True,
            "message": f"{len(new)} new findings on the staging target (advisory, never blocks)",
        }
    ]
    scan.summary = {
        "new": {s: sum(1 for f in new if f.severity == s) for s in SEVERITIES},
        "new_count": len(new),
        "new_fingerprints": [f.fingerprint for f in new],
        "fixed": fixed,
        "total": len(seen),
        "total_open": sum(1 for f in seen.values() if f.status not in CLOSED_TRIAGE and not f.suppressed),
        "suppressed": sum(1 for f in seen.values() if f.suppressed),
        "tools_ok": sorted(ran_ok),
        "tools_failed": sorted({e["tool"] for e in ordered} - ran_ok),
    }
    scan.status = "done"
    scan.processed_at = utcnow()
    db.flush()
    return scan, new
