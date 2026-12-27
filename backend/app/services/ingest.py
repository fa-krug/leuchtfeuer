"""Ingest of a CI upload: normalized SARIF runs → stable findings, baseline, gates and KPIs."""

from __future__ import annotations

import copy
import gzip
import hashlib
import logging
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from app.core.canonical import canonical_hash, canonical_json
from app.core.catalog import DYNAMIC_CATEGORIES, SEVERITIES, catalog_version, tools_by_id
from app.core.db import any_of, utcnow
from app.models import Finding, FindingOccurrence, Package, Repository, Rule, Scan, ScanArtifact, TriageDecision
from app.models.findings import CLOSED_TRIAGE, OPEN_STATUSES, REOPENS
from app.services import audit, occurrences, profiles, sbom
from app.services.coverage import CoverageData, parse_coverage, parse_junit
from app.services.gates import evaluate_scan_gates
from app.services.severity import map_kpi, map_severity

log = logging.getLogger(__name__)
# Test job results that mean the job did not pass (GitLab $CI_JOB_STATUS, GitHub job.status).
FAILED_JOB = {"failed", "failure", "canceled", "cancelled", "timed_out"}

FINGERPRINT_KEY = "leuchtfeuer/v1"
#: The keys besides the fingerprint by which a finding is recognized under a new one: its flagged code
#: without its file (moved code), and the function it is about (an edited function). Scope first: it is the closer.
CONTINUITY_KEYS = ("leuchtfeuer/scope", "leuchtfeuer/moved")
SECRET_HASH_KEY = "leuchtfeuer/secretHash"  # noqa: S105 - SARIF property name, not a secret
MASK = "****"
#: Fingerprints per lookup: a large scan's findings are read in parts, so no single statement carries
#: tens of thousands of values.
CHUNK = 5000
#: How many earlier scans find_coverage_baseline looks at for one with complete coverage
COVERAGE_BASELINE_DEPTH = 20


#: Tools that test a staging target: their results are a staging scan, never part of a pipeline's code scan.
DYNAMIC_TOOLS = frozenset({"zap", "nuclei", "leuchtfeuer-authcheck"})
ROUTE_KEY = "leuchtfeuer/route"
HANDLER_KEY = "leuchtfeuer/handler"


class SarifRun(BaseModel):
    tool: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]*$", max_length=100)
    category: str = "import"
    sarif: dict[str, Any]

    @field_validator("category")
    @classmethod
    def _not_dynamic(cls, value: str) -> str:
        if value in DYNAMIC_CATEGORIES:
            raise ValueError("dynamic results (dast) are a staging scan of their own, not part of a code scan")
        return value

    @field_validator("tool")
    @classmethod
    def _not_dynamic_tool(cls, value: str) -> str:
        if value in DYNAMIC_TOOLS:
            raise ValueError(f"{value} runs against the staging target (dynamic testing), not in a pipeline")
        return value


class TextReport(BaseModel):
    path: str = ""
    content: str


class CoverageReport(BaseModel):
    format: str = Field(pattern="^(cobertura|lcov|go)$")
    path: str = ""
    content: str


class TestJobResult(BaseModel):
    """How a Leuchtfeuer test job of the pipeline ended, as it recorded itself."""

    id: str = Field(max_length=200)
    status: str = Field(max_length=40, description="success, failed/failure, canceled/cancelled …")
    allow_failure: bool = False


class ScanUpload(BaseModel):
    commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{7,64}$")
    branch: str = Field(min_length=1, max_length=255)
    target_branch: str | None = None
    merge_base_sha: str | None = None
    mr_id: str | None = None
    pipeline_id: str | None = None
    pipeline_url: str | None = None
    trigger: Literal["push", "merge_request", "schedule"] | None = Field(
        None,
        description="What started the pipeline. A scheduled scan of the default branch raises findings_new for its"
        " new findings instead of gate_failed",
    )
    cli_version: str | None = None
    scanner_image: str | None = None
    catalog_version: str | None = None
    tool_versions: dict[str, str] = Field(default_factory=dict)
    db_versions: dict[str, str] = Field(default_factory=dict)
    full_history_secrets: bool = False
    runs: list[SarifRun] = Field(default_factory=list)
    inactive_tools: dict[str, Literal["disabled", "no_files"]] = Field(
        default_factory=dict,
        max_length=200,
        description="Tools the repository no longer uses: switched off, or without a file in their languages. A scan"
        " of the default branch closes their findings. A tool that is enabled but failed or sent no report must not"
        " be listed. Older CLIs send nothing: their findings stay open",
    )
    junit: list[TextReport] = Field(default_factory=list)
    coverage: list[CoverageReport] = Field(default_factory=list)
    test_jobs: list[TestJobResult] = Field(
        default_factory=list,
        max_length=200,
        description="Results the Leuchtfeuer test jobs of the pipeline recorded (the CLI sends them from CI runs"
        " only). A failed one fails the failing-tests gate and leaves the coverage gates not evaluated; a job"
        " that did not run sends nothing",
    )
    changed_lines: dict[str, list[list[int]]] = Field(default_factory=dict)
    sbom: dict[str, Any] | None = None
    stats: dict[str, Any] = Field(default_factory=dict)


@dataclass
class Item:
    fingerprint: str
    tool: str
    category: str
    rule_id: str
    severity: str
    kpi: str
    message: str
    file: str
    start_line: int | None
    end_line: int | None
    start_column: int | None
    snippet: str | None
    secret_hash: str | None
    cwe: list[str]
    suppressed: bool
    suppression_kind: str | None
    suppression_reason: str | None
    properties: dict[str, Any] = field(default_factory=dict)
    #: Further places of the same finding (SARIF ``relatedLocations``, e.g. the other copies of a
    #: duplicated block): (file, start line, end line).
    related: list[tuple[str, int | None, int | None]] = field(default_factory=list)
    #: Its continuity keys (:data:`CONTINUITY_KEYS`) as the CLI sent them.
    continuity: dict[str, str] = field(default_factory=dict)
    #: A dynamic finding's route, "<METHOD> <route template>": its logical location of kind resource.
    route: str | None = None


Ranges = dict[str, list[list[int]]]


def on_changed_lines(changed: Ranges, file: str, start: int | None, end: int | None) -> bool:
    """Whether a place overlaps the changed lines; a place without lines counts when its file changed."""
    ranges = changed.get(file)
    if not ranges:
        return False
    if start is None:
        return True
    last = end if end is not None and end >= start else start
    return any(r[0] <= last and start <= r[-1] for r in ranges if r)


def place_on_changed_lines(it: Item, changed: Ranges) -> bool:
    """Whether any place of the finding overlaps the changed lines. A finding whose own location is
    untouched but one of whose other places (a copy of a duplicated block) was changed is moved
    there, so lists, comments and inline comments point at the code the change touched."""
    if on_changed_lines(changed, it.file, it.start_line, it.end_line):
        return True
    for i, (file, start, end) in enumerate(it.related):
        if on_changed_lines(changed, file, start, end):
            it.related[i] = (it.file, it.start_line, it.end_line)
            it.file, it.start_line, it.end_line, it.start_column, it.snippet = file, start, end, None, None
            return True
    return False


def _gz(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


def _text(obj: Any) -> str:
    if isinstance(obj, dict):
        return str(obj.get("text") or obj.get("markdown") or "")
    return str(obj or "")


def _help(rule: dict[str, Any]) -> str:
    """A rule's description and its help, both when they differ: Grype's description is the advisory, its help
    names the package, its version and the fixed version (what a fix needs)."""
    full, help_ = _text(rule.get("fullDescription")).strip(), _text(rule.get("help")).strip()
    if not full or full in help_:
        return help_ or full
    if not help_ or help_ in full:
        return full
    return f"{full}\n\n{help_}"


def _cwes(*prop_sets: dict[str, Any]) -> list[str]:
    out: set[str] = set()
    for props in prop_sets:
        for tag in props.get("tags", []) or []:
            t = str(tag).upper()
            if "CWE-" in t:
                num = "".join(ch for ch in t.split("CWE-", 1)[1] if ch.isdigit())
                if num:
                    out.add(f"CWE-{num}")
        for c in props.get("cwe", []) or []:
            out.add(str(c) if str(c).upper().startswith("CWE-") else f"CWE-{c}")
    return sorted(out)


def mask_secrets_in_result(result: dict[str, Any]) -> None:
    """Defense in depth: the CLI masks secrets already; never store a raw secret server side.

    A raw ``Secret`` property is also masked in the message's text and markdown, before the property itself is
    masked: afterwards nothing would tell what to look for."""
    raw = (result.get("properties") or {}).get("Secret")
    msg = result.get("message")
    if isinstance(raw, str) and len(raw) >= 4 and isinstance(msg, dict):
        for key in ("text", "markdown"):
            if isinstance(msg.get(key), str):
                msg[key] = msg[key].replace(raw, MASK)
    for loc in result.get("locations", []) or []:
        region = (loc.get("physicalLocation") or {}).get("region") or {}
        if "snippet" in region:
            region["snippet"] = {"text": MASK}
        ctx = (loc.get("physicalLocation") or {}).get("contextRegion") or {}
        if "snippet" in ctx:
            ctx["snippet"] = {"text": MASK}
    props = result.get("properties") or {}
    for k in list(props):
        if k.lower() in {"secret", "match", "raw", "rawsecret"}:
            props[k] = MASK


def sanitize_runs(upload: ScanUpload) -> list[dict[str, Any]]:
    """Return the canonical list of runs used for the scan's SARIF hash (secrets masked)."""
    out = []
    for run in sorted(upload.runs, key=lambda r: (r.tool, r.category, canonical_hash(r.sarif))):
        sarif = copy.deepcopy(run.sarif)
        if run.category == "secrets":
            for r in sarif.get("runs", []) or []:
                for res in r.get("results", []) or []:
                    mask_secrets_in_result(res)
        out.append({"tool": run.tool, "category": run.category, "sarif": sarif})
    return out


def extract_items(
    profile: dict[str, Any], runs: list[dict[str, Any]], rules_out: dict[tuple[str, str], dict[str, Any]]
) -> tuple[dict[str, Item], set[str]]:
    items: dict[str, Item] = {}
    tools_ok: set[str] = set()
    for entry in runs:
        tool, category = entry["tool"], entry["category"]
        for run in entry["sarif"].get("runs", []) or []:
            invocations = run.get("invocations") or []
            if all(inv.get("executionSuccessful", True) for inv in invocations):
                tools_ok.add(tool)
            driver = (run.get("tool") or {}).get("driver") or {}
            rule_index: dict[str, dict[str, Any]] = {}
            for rule in list(driver.get("rules") or []) + [
                r for ext in (run.get("tool") or {}).get("extensions") or [] for r in ext.get("rules") or []
            ]:
                if rule.get("id"):
                    rule_index[rule["id"]] = rule
            for res in run.get("results", []) or []:
                rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown"
                rule = rule_index.get(rule_id, {})
                rule_props = rule.get("properties") or {}
                res_props = res.get("properties") or {}
                first = (res.get("locations") or [{}])[0] or {}
                loc = first.get("physicalLocation") or {}
                uri = ((loc.get("artifactLocation") or {}).get("uri") or "").lstrip("/")
                route = _route(first, res_props) if category in DYNAMIC_CATEGORIES else None
                if route is not None:
                    uri = ""  # a dynamic result has no file: a target URL is never stored as if it were one
                region = loc.get("region") or {}
                start = region.get("startLine")
                end = region.get("endLine") or start
                message = _text(res.get("message"))[:4000]
                partial = res.get("partialFingerprints") or {}
                fp = partial.get(FINGERPRINT_KEY)
                if not fp:
                    fp = hashlib.sha256("\x00".join([tool, rule_id, uri, message]).encode()).hexdigest()
                if fp in items:  # duplicate in the same upload: keep the first (stable order)
                    continue
                level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                severity = map_severity(profile, tool, category, rule_id, level, res_props, rule_props)
                tags = list(rule_props.get("tags") or []) + list(res_props.get("tags") or [])
                kpi = map_kpi(profile, tool, category, rule_id, tags)
                sup = (res.get("suppressions") or [None])[0]
                snippet = _text(region.get("snippet")) or None
                secret_hash = res_props.get(SECRET_HASH_KEY)
                if category == "secrets":
                    snippet = MASK
                    message = (
                        message.replace(str(res_props.get("Secret", "")), MASK) if res_props.get("Secret") else message
                    )
                items[fp] = Item(
                    fingerprint=fp,
                    tool=tool,
                    category=category,
                    rule_id=rule_id,
                    severity=severity,
                    kpi=kpi,
                    message=message,
                    file=uri,
                    start_line=start,
                    end_line=end,
                    start_column=region.get("startColumn"),
                    snippet=snippet[:2000] if snippet else None,
                    secret_hash=secret_hash,
                    cwe=_cwes(rule_props, res_props),
                    suppressed=bool(sup) and sup.get("status", "accepted") == "accepted",
                    suppression_kind=(sup or {}).get("kind"),
                    suppression_reason=(sup or {}).get("justification"),
                    properties={k: v for k, v in res_props.items() if k not in {"Secret", "Match"}}
                    if category != "secrets"
                    else {},
                    continuity={
                        k: str(partial[k])[:128] for k in CONTINUITY_KEYS if partial.get(k) and category != "secrets"
                    },
                    route=route,
                )
                for rel in res.get("relatedLocations") or []:
                    rloc = (rel or {}).get("physicalLocation") or {}
                    ruri = ((rloc.get("artifactLocation") or {}).get("uri") or "").lstrip("/")
                    rregion = rloc.get("region") or {}
                    if ruri and len(items[fp].related) < 100:
                        rstart = rregion.get("startLine")
                        items[fp].related.append((ruri, rstart, rregion.get("endLine") or rstart))
                key = (tool, rule_id)
                if key not in rules_out:
                    rules_out[key] = {
                        "name": rule.get("name") or rule_id,
                        "short_description": _text(rule.get("shortDescription")),
                        "help_text": _help(rule),
                        "help_uri": rule.get("helpUri"),
                        "cwe": _cwes(rule_props),
                        "tags": [str(t) for t in tags][:20],
                    }
    return items, tools_ok


#: Carried-over findings a scan's summary lists at most (the done check reads them).
CARRIED_SUMMARY = 2000


class Candidate(Protocol):
    """What :func:`carried_over` reads of a finding (a :class:`Finding`, or any object with the same fields)."""

    @property
    def fingerprint(self) -> str: ...
    @property
    def tool(self) -> str: ...
    @property
    def file(self) -> str: ...
    @property
    def start_line(self) -> int | None: ...
    @property
    def continuity(self) -> dict[str, str]: ...


def carried_over(
    db: Session, repo: Repository, candidates: Sequence[Candidate], gone: set[str]
) -> dict[str, tuple[str, bool]]:
    """The candidates (findings the baseline did not have) that are a finding of the baseline under a new
    fingerprint: one that shares a continuity key (:data:`CONTINUITY_KEYS`) with a finding the baseline had and this
    scan no longer reports (``gone``), each of those matched once. Returns new fingerprint -> (the old
    fingerprint, whether the old finding was legacy). A baseline from before the CLI sent these keys matches
    nothing: everything stays as it was."""
    if not gone or not any(f.continuity for f in candidates):
        return {}
    olds: list[Finding] = []
    for part in chunks(sorted(gone)):
        olds += db.scalars(select(Finding).where(Finding.repository_id == repo.id, Finding.fingerprint == any_of(part)))
    olds.sort(key=lambda o: (o.file, o.start_line or 0, o.fingerprint))
    pool: dict[tuple[str, str], list[Finding]] = {}
    for old in olds:
        for key in CONTINUITY_KEYS:
            if (old.continuity or {}).get(key):
                pool.setdefault((key, old.continuity[key]), []).append(old)
    used: set[str] = set()
    out: dict[str, tuple[str, bool]] = {}
    for key in CONTINUITY_KEYS:  # every candidate's closest match first, then the looser one
        for f in sorted(candidates, key=lambda c: (c.file, c.start_line or 0, c.fingerprint)):
            value = (f.continuity or {}).get(key)
            if f.fingerprint in out or not value:
                continue
            match = next(
                (o for o in pool.get((key, value), []) if o.fingerprint not in used and o.tool == f.tool), None
            )
            if match is not None:
                used.add(match.fingerprint)
                out[f.fingerprint] = (match.fingerprint, match.is_legacy)
    return out


def chunks(values: Sequence[str], size: int | None = None) -> Iterator[list[str]]:
    """``values`` in lists of at most ``size`` (default :data:`CHUNK`), in order."""
    size = size or CHUNK
    for start in range(0, len(values), size):
        yield list(values[start : start + size])


def existing_findings(db: Session, repo_id: Any, fingerprints: Sequence[str]) -> dict[str, Finding]:
    """The repository's findings with these fingerprints, by fingerprint (looked up in :data:`CHUNK` parts)."""
    out: dict[str, Finding] = {}
    for part in chunks(fingerprints):
        for f in db.scalars(
            select(Finding).where(Finding.repository_id == repo_id, Finding.fingerprint == any_of(part))
        ):
            out[f.fingerprint] = f
    return out


def _route(location: dict[str, Any], props: dict[str, Any]) -> str | None:
    """The route of a dynamic result: its logical location of kind ``resource``, else its route property."""
    for logical in location.get("logicalLocations") or []:
        if isinstance(logical, dict) and logical.get("kind") == "resource" and logical.get("name"):
            return str(logical["name"])[:600]
    value = props.get(ROUTE_KEY)
    return str(value)[:600] if isinstance(value, str) and value else None


def _upsert_rules(db: Session, rules: dict[tuple[str, str], dict[str, Any]]) -> None:
    if not rules:
        return
    existing = {
        (r.tool, r.rule_id): r
        for r in db.scalars(select(Rule).where(Rule.tool.in_({t for t, _ in rules})))
        if (r.tool, r.rule_id) in rules
    }
    for key, meta in rules.items():
        r = existing.get(key)
        if r is None:
            db.add(Rule(tool=key[0], rule_id=key[1][:300], **meta))
        else:
            for k, v in meta.items():
                if v:
                    setattr(r, k, v)


def _baseline_queries(repo: Repository, scan: Scan) -> list[Select[tuple[Scan]]]:
    """The scans that may be a scan's baseline, in the order ``find_baseline`` tries them, newest first."""
    # A staging scan is never the baseline of a pipeline's scan: it tested the running app.
    base_q = select(Scan).where(
        Scan.repository_id == repo.id, Scan.status == "done", Scan.id != scan.id, Scan.kind == "ci"
    )
    # Scans created in the same instant (a retried pipeline) still give one answer.
    newest = (Scan.created_at.desc(), Scan.id.desc())
    if scan.target_branch:
        queries = []
        if scan.merge_base_sha:
            queries.append(base_q.where(Scan.commit_sha == scan.merge_base_sha).order_by(*newest))
        return [*queries, base_q.where(Scan.branch == scan.target_branch).order_by(*newest)]
    # by the flag ingest set, not by name: a renamed default branch keeps its earlier scans
    return [base_q.where(Scan.is_default_branch.is_(True)).order_by(*newest)]


def find_baseline(db: Session, repo: Repository, scan: Scan) -> Scan | None:
    """The scan a scan's findings are compared with ("new" = not in it).

    * A merge request scan: the scan of the merge-base on the target branch, else the latest scan of the target
      branch.
    * A default-branch scan: the previous scan of the default branch.
    * Any other branch scanned without a merge request (a custom CI job, ``leuchtfeuer run`` by hand): the latest
      scan of the default branch, never the branch's own earlier scan. Otherwise a second run would take the
      first run's findings as existing and pass with them.
    """
    for q in _baseline_queries(repo, scan):
        found = db.scalar(q.limit(1))
        if found:
            return found
    return None


def coverage_complete(db: Session, candidate: Scan, coverage_reports: int) -> bool:
    """Whether a scan's overall coverage can be compared with a scan that uploaded ``coverage_reports`` reports.

    Not when it had no coverage, failing tests or a failed test job (a test runner that stops on a failure
    writes no coverage report: the rest of the scan's coverage is a part of the whole), or when it carried
    fewer coverage reports (a test job that did not report)."""
    if candidate.coverage_overall is None:
        return False
    tests = (candidate.summary or {}).get("tests") or {}
    if tests.get("failed") or tests.get("failed_jobs"):
        return False
    reports = db.scalar(
        select(func.count())
        .select_from(ScanArtifact)
        .where(ScanArtifact.scan_id == candidate.id, ScanArtifact.kind == "coverage")
    )
    return (reports or 0) >= coverage_reports


def find_coverage_baseline(db: Session, repo: Repository, scan: Scan, coverage_reports: int) -> Scan | None:
    """The scan whose overall coverage a scan's coverage is compared with (``coverage_delta``).

    The latest of the scans ``find_baseline`` chooses from whose coverage is complete (``coverage_complete``),
    so that one failed test run does not become the baseline of the next green one. None: the gate is not
    evaluated. Only the latest ``COVERAGE_BASELINE_DEPTH`` candidates are looked at."""
    for q in _baseline_queries(repo, scan):
        for candidate in db.scalars(q.limit(COVERAGE_BASELINE_DEPTH)):
            if coverage_complete(db, candidate, coverage_reports):
                return candidate
    return None


def is_active_triage(f: Finding) -> bool:
    if f.status in {"false_positive", "wont_fix"}:
        return True
    return bool(f.status == "accepted_risk" and (f.accepted_until is None or f.accepted_until > utcnow()))


def restore_triage(db: Session, f: Finding) -> None:
    """A finding that reappears after ``fixed`` / ``branch_closed`` gets its latest triage decision back if that
    still holds (``false_positive``, ``wont_fix``, an ``accepted_risk`` that has not expired), else it is ``open``.

    Records of a labels-only edit that carry no status decision are skipped: one made while the finding was fixed
    (it recorded the status scans set) and one on an accepted risk (it recorded no expiry)."""
    latest = (
        db.scalar(
            select(TriageDecision)
            .where(
                TriageDecision.finding_id == f.id,
                TriageDecision.status.not_in(REOPENS),
                ~((TriageDecision.status == "accepted_risk") & TriageDecision.expires_at.is_(None)),
            )
            .order_by(TriageDecision.created_at.desc(), TriageDecision.id.desc())
            .limit(1)
        )
        if f.id is not None
        else None
    )
    status, until = "open", None
    if latest is not None and latest.status in {"false_positive", "wont_fix"}:
        status = latest.status
    elif latest is not None and latest.status == "accepted_risk" and latest.expires_at and latest.expires_at > utcnow():
        status, until = "accepted_risk", latest.expires_at
    f.status = status
    f.accepted_until = until
    if status != "accepted_risk":
        f.accepted_by = None


def close_inactive(db: Session, repo: Repository, scan: Scan, upload: ScanUpload, now: datetime) -> dict[str, int]:
    """Close the default branch's findings of tools the repository no longer uses: no later scan would. Returns how
    many per tool.

    Without files to check, everything the tool found is gone. A disabled tool says nothing about the code, so only
    undecided findings are closed (a triage decision still holds) and the reason keeps that apart from a fix. A tool
    with a run in this upload (an import under its name, a failed one included) is not inactive."""
    ran = {r.tool for r in upload.runs}
    inactive = {t: why for t, why in upload.inactive_tools.items() if t in tools_by_id() and t not in ran}
    if not inactive:
        return {}
    disabled = [t for t, why in inactive.items() if why == "disabled"]
    closed: dict[str, int] = {}
    for f in db.scalars(
        select(Finding).where(
            Finding.repository_id == repo.id,
            Finding.on_default_branch.is_(True),
            Finding.tool.in_(list(inactive)),
            Finding.category.not_in(DYNAMIC_CATEGORIES),
            Finding.status != "fixed",
            Finding.tool.not_in(disabled) | Finding.status.in_(OPEN_STATUSES),
        )
    ):
        f.status = "fixed"
        f.fixed_at = now
        f.fixed_scan_id = scan.id
        f.fixed_reason = "tool_disabled" if f.tool in disabled else "no_files"
        f.on_default_branch = False
        closed[f.tool] = closed.get(f.tool, 0) + 1
    if closed:
        audit.record(
            db,
            "findings.closed_inactive",
            by=audit.CI,
            object_type="repository",
            object_id=repo.id,
            after={"scan_id": str(scan.id), "tools": {t: inactive[t] for t in sorted(closed)}, "findings": closed},
        )
    return closed


def ingest(db: Session, repo: Repository, upload: ScanUpload, token_id: Any = None) -> Scan:
    now = utcnow()
    profile, profile_version = profiles.effective(db, repo.project_id)
    is_default = upload.branch == repo.default_branch and not upload.target_branch
    scan = Scan(
        repository_id=repo.id,
        commit_sha=upload.commit_sha.lower(),
        branch=upload.branch,
        target_branch=upload.target_branch,
        merge_base_sha=(upload.merge_base_sha or None) and upload.merge_base_sha.lower(),
        mr_id=upload.mr_id,
        pipeline_id=upload.pipeline_id,
        pipeline_url=upload.pipeline_url,
        trigger=upload.trigger,
        is_default_branch=is_default,
        cli_version=upload.cli_version,
        catalog_version=upload.catalog_version or catalog_version(),
        scanner_image=upload.scanner_image,
        tool_versions=upload.tool_versions,
        db_versions=upload.db_versions,
        profile_version=profile_version,
        profile_snapshot=profile,
        full_history_secrets=upload.full_history_secrets,
        stats={**upload.stats, "changed_lines": dict(list(upload.changed_lines.items())[:500])},
        token_id=token_id,
        status="processing",
    )
    db.add(scan)
    db.flush()

    runs = sanitize_runs(upload)
    scan.sarif_hash = canonical_hash(runs)
    for entry in runs:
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

    # --- findings -------------------------------------------------------------------------
    rules: dict[tuple[str, str], dict[str, Any]] = {}
    items, tools_ok = extract_items(profile, runs, rules)
    _upsert_rules(db, rules)

    existing = existing_findings(db, repo.id, list(items))

    # Changed lines are known for merge request scans (the CLI sends none when it cannot tell).
    changed: Ranges = upload.changed_lines
    on_changed = {fp: place_on_changed_lines(it, changed) for fp, it in items.items()} if changed else {}

    first_contact = repo.baseline_scan_id is None
    findings_in_scan: dict[str, Finding] = {}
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
                is_legacy=first_contact,
            )
            db.add(f)
        elif f.status in REOPENS:
            restore_triage(db, f)
            f.fixed_at = None
            f.fixed_scan_id = None
            f.fixed_reason = None
            audit.record(
                db,
                "finding.reopened",
                object_type="finding",
                object_id=f.id,
                after={"scan_id": str(scan.id), "reason": "reappeared", "status": f.status},
            )
        if it.suppressed and not f.suppressed:
            audit.record(
                db,
                "suppression.recorded",
                by=audit.CI,
                object_type="finding",
                object_id=fp,
                after={
                    "kind": it.suppression_kind,
                    "reason": it.suppression_reason,
                    "rule": it.rule_id,
                    "file": it.file,
                    "scan_id": str(scan.id),
                },
            )
        f.severity = it.severity
        f.kpi = it.kpi
        f.category = it.category
        f.cwe = it.cwe
        f.message = it.message
        f.file = it.file[:1000]
        f.start_line = it.start_line
        f.end_line = it.end_line
        f.route = it.route
        f.snippet = it.snippet
        f.secret_hash = it.secret_hash
        f.suppressed = it.suppressed
        f.suppression_kind = it.suppression_kind
        f.suppression_reason = it.suppression_reason
        f.properties = it.properties
        if it.continuity:
            f.continuity = it.continuity
        f.last_seen_scan_id = scan.id
        f.last_seen_at = now
        f.last_seen_commit = scan.commit_sha
        if is_default:
            f.on_default_branch = True
        findings_in_scan[fp] = f
    db.flush()
    for fp, f in findings_in_scan.items():
        it = items[fp]
        db.add(
            FindingOccurrence(
                finding_id=f.id,
                scan_id=scan.id,
                file=it.file[:1000],
                start_line=it.start_line,
                end_line=it.end_line,
                start_column=it.start_column,
                message=it.message,
                suppressed=it.suppressed,
            )
        )

    # --- fixed detection (default branch only, only for tools that ran successfully) ------
    fixed_count = 0
    if is_default and tools_ok:
        gone = db.scalars(
            select(Finding).where(
                Finding.repository_id == repo.id,
                Finding.on_default_branch.is_(True),
                Finding.tool.in_(tools_ok),
                Finding.category.not_in(DYNAMIC_CATEGORIES),  # only the staging target's scans decide those
                Finding.status != "fixed",
                # Every finding of this upload was stamped with this scan above (and flushed), so
                # "not seen" needs no list of fingerprints: a NOT IN over all of them would exceed
                # PostgreSQL's 65,535 parameters on a large scan.
                Finding.last_seen_scan_id.is_distinct_from(scan.id),
            )
        )
        for f in gone:
            f.status = "fixed"
            f.fixed_at = now
            f.fixed_scan_id = scan.id
            f.on_default_branch = False
            fixed_count += 1
    closed_inactive = close_inactive(db, repo, scan, upload, now) if is_default else {}

    # --- baseline and new findings ----------------------------------------------------------
    baseline = find_baseline(db, repo, scan)
    scan.baseline_scan_id = baseline.id if baseline else None
    baseline_fps: set[str] = occurrences.baseline_fingerprints(db, baseline) if baseline else set()
    # A scanner the baseline did not run has nothing to compare with (typically one added to an
    # repository that already uploads scans): its findings are existing debt, not new. On the default branch they are
    # marked legacy, like everything on the first scan; in a merge request they never count as new.
    uncompared: set[str] = set()
    if baseline:
        baseline_tools = set(
            db.scalars(
                select(ScanArtifact.tool).where(ScanArtifact.scan_id == baseline.id, ScanArtifact.kind == "sarif")
            )
        )
        uncompared = {entry["tool"] for entry in runs} - baseline_tools
    if uncompared and is_default and not first_contact:
        marked = [f for f in findings_in_scan.values() if f.tool in uncompared and not f.is_legacy]
        for f in marked:
            f.is_legacy = True
        audit.record(
            db,
            "repository.legacy_marked",
            by=audit.CI,
            object_type="repository",
            object_id=repo.id,
            after={"scan_id": str(scan.id), "tools": sorted(uncompared), "legacy_findings": len(marked)},
        )
    if first_contact and is_default:
        # New code focus: on the first scan every existing finding is marked "Legacy".
        for f in findings_in_scan.values():
            f.is_legacy = True
        repo.baseline_scan_id = scan.id
        repo.legacy_marked_at = now
        audit.record(
            db,
            "repository.baseline_set",
            by=audit.CI,
            object_type="repository",
            object_id=repo.id,
            after={"scan_id": str(scan.id), "legacy_findings": len(findings_in_scan)},
        )

    # A finding the baseline had under another fingerprint (its code moved to another file, its function was
    # edited) is carried over, not new: it keeps being legacy if it was.
    carried = carried_over(
        db,
        repo,
        [f for fp, f in findings_in_scan.items() if fp not in baseline_fps and f.tool not in uncompared],
        baseline_fps - set(findings_in_scan),
    )
    for fp, (_old, legacy) in carried.items():
        if legacy:
            findings_in_scan[fp].is_legacy = True
    new_findings: list[Finding] = [
        f
        for fp, f in findings_in_scan.items()
        if fp not in baseline_fps
        and fp not in carried
        and f.tool not in uncompared
        and not f.is_legacy
        and not f.suppressed
        and not is_active_triage(f)
    ]

    # --- tests and coverage -----------------------------------------------------------------
    tests = {"total": 0, "failed": 0, "skipped": 0, "failed_cases": []}
    for rep in upload.junit:
        data = rep.content.encode()
        db.add(
            ScanArtifact(
                scan_id=scan.id,
                kind="junit",
                path=rep.path,
                sha256=hashlib.sha256(data).hexdigest(),
                content_gz=_gz(data),
            )
        )
        try:
            ts = parse_junit(rep.content)
        except Exception as exc:  # noqa: BLE001 - bad report must not fail the scan
            log.warning("invalid junit %s: %s", rep.path, exc)
            continue
        tests["total"] += ts.tests
        tests["failed"] += ts.failed
        tests["skipped"] += ts.skipped
        tests["failed_cases"] += ts.failed_cases[:50]
    cov = CoverageData()
    for rep in upload.coverage:
        data = rep.content.encode()
        db.add(
            ScanArtifact(
                scan_id=scan.id,
                kind="coverage",
                path=rep.path,
                fmt=rep.format,
                sha256=hashlib.sha256(data).hexdigest(),
                content_gz=_gz(data),
            )
        )
        try:
            cov.merge(parse_coverage(rep.format, rep.content))
        except Exception as exc:  # noqa: BLE001
            log.warning("invalid coverage %s: %s", rep.path, exc)
    scan.coverage_overall = cov.overall()
    scan.coverage_changed = cov.changed(upload.changed_lines) if upload.changed_lines else None

    # --- SBOM of the source tree ------------------------------------------------------------
    # Its license violations are counted once, here, from the packages stored with the scan (None: no SBOM, or
    # one that cannot be read).
    license_violations: int | None = None
    if upload.sbom:
        data = canonical_json(upload.sbom)
        db.add(
            ScanArtifact(
                scan_id=scan.id,
                kind="sbom",
                fmt="cyclonedx",
                sha256=hashlib.sha256(data).hexdigest(),
                content_gz=_gz(data),
            )
        )
        try:
            pkgs = sbom.parse_any(upload.sbom)
            licenses = profile.get("licenses") or {}
            license_violations = len(
                sbom.license_violations(pkgs, licenses.get("allow") or [], licenses.get("deny") or [])
            )
            for p in pkgs:
                db.add(
                    Package(
                        scan_id=scan.id,
                        name=p.name[:500],
                        version=p.version[:200],
                        type=p.type[:50],
                        purl=p.purl,
                        licenses=list(p.licenses),
                    )
                )
        except ValueError as exc:
            log.warning("invalid sbom: %s", exc)

    # --- gates ------------------------------------------------------------------------------
    failed_jobs = [j.id for j in upload.test_jobs if j.status.lower() in FAILED_JOB and not j.allow_failure]
    allowed_jobs = [j.id for j in upload.test_jobs if j.status.lower() in FAILED_JOB and j.allow_failure]
    # kept so that a later scan does not take this one's coverage as its baseline when it is incomplete
    tests["failed_jobs"] = failed_jobs + allowed_jobs
    coverage_baseline = (
        find_coverage_baseline(db, repo, scan, len(upload.coverage)) if scan.coverage_overall is not None else None
    )
    new_dicts = [
        {
            "fingerprint": f.fingerprint,
            "severity": f.severity,
            "category": f.category,
            "kpi": f.kpi,
            "on_changed_lines": on_changed.get(f.fingerprint, True),
        }
        for f in new_findings
    ]
    gate_status, gate_results = evaluate_scan_gates(
        profile,
        new_dicts,
        changed_lines_known=bool(changed),
        coverage_changed=scan.coverage_changed,
        coverage_overall=scan.coverage_overall,
        failed_tests=tests["failed"],
        has_tests=bool(upload.junit),
        coverage_baseline=coverage_baseline.coverage_overall if coverage_baseline else None,
        skipped_tests=tests["skipped"],
        run_categories={entry["category"] for entry in runs},
        failed_test_jobs=failed_jobs,
        allowed_test_jobs=allowed_jobs,
    )
    if first_contact and baseline is None:
        gate_results.insert(
            0,
            {
                "id": "baseline",
                "name": "Baseline",
                "type": "info",
                "passed": True,
                "advisory": True,
                "message": "First scan of this repository: existing findings are marked Legacy.",
            },
        )
    scan.gate_status = gate_status
    scan.gate_results = gate_results
    total_open = sum(1 for f in findings_in_scan.values() if f.status not in CLOSED_TRIAGE and not f.suppressed)
    scan.summary = {
        "new": {s: sum(1 for f in new_findings if f.severity == s) for s in SEVERITIES},
        "new_count": len(new_findings),
        "new_fingerprints": [f.fingerprint for f in new_findings],
        # what this scan reports under a new fingerprint that the baseline had under another: new -> old
        "carried": {fp: old for fp, (old, _legacy) in list(carried.items())[:CARRIED_SUMMARY]},
        "fixed": fixed_count,
        # closed without a run of their tool, by tool (``Finding.fixed_reason``): not counted as fixed
        "closed_inactive": closed_inactive,
        "total": len(findings_in_scan),
        "total_open": total_open,
        "suppressed": sum(1 for f in findings_in_scan.values() if f.suppressed),
        "tests": tests,
        "tools_ok": sorted(tools_ok),
        "license_violations": license_violations,
    }
    scan.status = "done"
    scan.processed_at = utcnow()
    db.flush()

    return scan
