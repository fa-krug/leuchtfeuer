from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import Select, false, func, or_, select
from sqlalchemy.orm import Session

from app.api.schemas import (
    AdvisoryOut,
    FileGroup,
    FindingDetail,
    FindingOut,
    OccurrenceOut,
    Page,
    RuleGroup,
    RuleOut,
    TriageIn,
    TriageOut,
    TriageResult,
)
from app.auth import access
from app.auth.deps import DbDep, Principal, PrincipalDep
from app.core.catalog import DYNAMIC_CATEGORIES, SEVERITIES
from app.core.db import ID_PREFIX_DESCRIPTION, ID_PREFIX_PATTERN, any_of, id_prefix_condition, utcnow
from app.core.errors import ApiError, not_found
from app.models import (
    Finding,
    FindingOccurrence,
    Repository,
    Rule,
    Scan,
    TriageDecision,
)
from app.services import audit, problems
from app.services.advisories import advisory_for, finding_vuln_condition, known_ids, vulnerability_id

router = APIRouter(tags=["findings"])
SORTS = {
    "severity": None,
    "file": Finding.file,
    "rule": Finding.rule_id,
    "first_seen": Finding.first_seen_at.desc(),
    "last_seen": Finding.last_seen_at.desc(),
}


def finding_query(
    *,
    project_id: uuid.UUID | None = None,
    repository_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    branch: str | None = None,
    kpi: str | None = None,
    category: str | None = None,
    tool: str | None = None,
    rule_id: str | None = None,
    vuln: str | None = None,
    file: str | None = None,
    route: str | None = None,
    severity: list[str] | None = None,
    status: list[str] | None = None,
    legacy: bool | None = None,
    suppressed: bool | None = None,
    new_only: bool = False,
    label: str | None = None,
    q: str | None = None,
    include_fixed: bool = False,
    id_prefix: str | None = None,
    db: Session | None = None,
) -> Select[Any]:
    stmt = select(Finding).join(Repository, Repository.id == Finding.repository_id)
    if id_prefix:
        # Resolving a short id: any branch and any status, unless asked for.
        stmt = stmt.where(id_prefix_condition(Finding.id, id_prefix))
        include_fixed = True
    if branch and not scan_id:
        if repository_id is None or db is None:
            raise ApiError(422, "invalid_filter", "branch needs repository_id.")
        scan_id = latest_branch_scan(db, repository_id, branch)
        if scan_id is None:
            return stmt.where(false())
    if scan_id:
        stmt = stmt.join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id).where(
            FindingOccurrence.scan_id == scan_id
        )
        if new_only and db is not None:
            scan = db.get(Scan, scan_id)
            fps = (scan.summary or {}).get("new_fingerprints", []) if scan else []
            stmt = stmt.where(Finding.fingerprint == any_of(fps))
    elif not id_prefix:
        if status and "fixed" in status:
            include_fixed = True
        stmt = stmt.where(
            or_(Finding.on_default_branch.is_(True), Finding.status == "fixed")
            if include_fixed
            else Finding.on_default_branch.is_(True)
        )
        if new_only:
            stmt = stmt.where(Finding.is_legacy.is_(False))
    if project_id:
        stmt = stmt.where(Repository.project_id == project_id)
    if repository_id:
        stmt = stmt.where(Finding.repository_id == repository_id)
    if kpi:
        stmt = stmt.where(Finding.kpi == kpi)
    if category:
        stmt = stmt.where(Finding.category == category)
    if tool:
        stmt = stmt.where(Finding.tool == tool)
    if rule_id:
        stmt = stmt.where(Finding.rule_id == rule_id)
    if vuln:
        # One vulnerability under any of its ids (CVE, GHSA …) and with Grype's package suffix.
        vid = vulnerability_id(vuln)
        if vid is None:
            stmt = stmt.where(func.upper(Finding.rule_id) == vuln.strip().upper())
        else:
            stmt = stmt.where(finding_vuln_condition(known_ids(db, vid) if db is not None else {vid}))
    if file:
        stmt = stmt.where(Finding.file == file) if not file.endswith("/") else stmt.where(Finding.file.startswith(file))
    if route:
        stmt = stmt.where(Finding.route == route)
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity))
    if status:
        stmt = stmt.where(Finding.status.in_(status))
    elif not include_fixed:
        stmt = stmt.where(Finding.status != "fixed")
    if legacy is not None:
        stmt = stmt.where(Finding.is_legacy.is_(legacy))
    if suppressed is not None:
        stmt = stmt.where(Finding.suppressed.is_(suppressed))
    if label:
        stmt = stmt.where(func.jsonb_exists(Finding.labels, label))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(
            or_(
                Finding.message.ilike(like),
                Finding.file.ilike(like),
                Finding.route.ilike(like),
                Finding.rule_id.ilike(like),
            )
        )
    return stmt


def latest_branch_scan(db: Session, repository_id: uuid.UUID, branch: str) -> uuid.UUID | None:
    """The latest finished pipeline scan of a branch of the repository."""
    return db.scalar(
        select(Scan.id)
        .where(
            Scan.repository_id == repository_id,
            Scan.branch == branch,
            Scan.kind == "ci",
            Scan.status == "done",
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


def _filters(
    project_id: uuid.UUID | None = None,
    repository_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    branch: Annotated[
        str | None,
        Query(
            max_length=255,
            description="With repository_id: the findings of the branch's latest pipeline scan (as scan_id; new_only:"
            " those new against its baseline); no scan of the branch: none",
        ),
    ] = None,
    kpi: str | None = None,
    category: str | None = None,
    tool: str | None = None,
    rule_id: str | None = None,
    vuln: str | None = Query(None, max_length=100, description="A vulnerability id (CVE, GHSA …) and its aliases"),
    file: str | None = None,
    route: str | None = Query(None, max_length=600, description="A dynamic finding's route, e.g. 'GET /users/{id}'"),
    severity: list[str] | None = Query(None),
    status: list[str] | None = Query(None),
    legacy: bool | None = None,
    suppressed: bool | None = None,
    new_only: bool = False,
    label: str | None = None,
    q: str | None = None,
    include_fixed: bool = False,
    id_prefix: str | None = Query(None, pattern=ID_PREFIX_PATTERN, description=ID_PREFIX_DESCRIPTION),
) -> dict[str, Any]:
    return dict(
        project_id=project_id,
        repository_id=repository_id,
        scan_id=scan_id,
        branch=branch,
        kpi=kpi,
        category=category,
        tool=tool,
        rule_id=rule_id,
        vuln=vuln,
        file=file,
        route=route,
        severity=severity,
        status=status,
        legacy=legacy,
        suppressed=suppressed,
        new_only=new_only,
        label=label,
        q=q,
        include_fixed=include_fixed,
        id_prefix=id_prefix,
    )


def finding_out(
    f: Finding,
    repo_path: str | None,
    project_id: uuid.UUID | None,
    rule_name: str | None,
) -> FindingOut:
    out = FindingOut.model_validate(f)
    out.repository_path = repo_path
    out.project_id = project_id
    out.rule_name = rule_name
    return out


#: What a dynamic finding's detail shows of its properties.
DYNAMIC_PROPERTIES = ("leuchtfeuer/parameter", "leuchtfeuer/parameterIn", "leuchtfeuer/handler")


def dynamic_properties(f: Finding) -> dict[str, Any]:
    """The route details of a dynamic finding; nothing of any other finding's SARIF properties."""
    if f.category not in DYNAMIC_CATEGORIES:
        return {}
    return {k: v for k, v in (f.properties or {}).items() if k in DYNAMIC_PROPERTIES}


from fastapi import Depends  # noqa: E402

FiltersDep = Depends(_filters)


def _visible(db: Session, principal: Principal, stmt: Select[Any]) -> Select[Any]:
    """Only findings of the projects the principal sees (``finding_query`` joins the repository)."""
    condition = access.project_condition(db, principal, Repository.project_id)
    return stmt if condition is None else stmt.where(condition)


@router.get("/findings")
def list_findings(
    principal: PrincipalDep,
    db: DbDep,
    filters: dict[str, Any] = FiltersDep,
    sort: str = Query("severity", pattern="^(severity|file|rule|first_seen|last_seen)$"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
) -> Page[FindingOut]:
    stmt = _visible(db, principal, finding_query(**filters, db=db))
    total = db.scalar(select(func.count()).select_from(stmt.with_only_columns(Finding.id).subquery())) or 0
    if sort == "severity":
        order = [func.array_position(SEVERITIES, Finding.severity), Finding.file, Finding.route, Finding.start_line]
    else:
        order = [SORTS[sort], *([Finding.route] if sort == "file" else []), Finding.id]
    rows = list(db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)))
    repos = {r.id: r for r in db.scalars(select(Repository).where(Repository.id.in_({f.repository_id for f in rows})))}
    rules = {
        (r.tool, r.rule_id): r.name for r in db.scalars(select(Rule).where(Rule.rule_id.in_({f.rule_id for f in rows})))
    }
    items = [
        finding_out(f, repos[f.repository_id].path, repos[f.repository_id].project_id, rules.get((f.tool, f.rule_id)))
        for f in rows
    ]
    return Page[FindingOut](items=items, total=total, page=page, page_size=page_size)


@router.get("/findings/files")
def findings_by_file(principal: PrincipalDep, db: DbDep, filters: dict[str, Any] = FiltersDep) -> list[FileGroup]:
    sub = _visible(db, principal, finding_query(**filters, db=db)).subquery()
    rows = db.execute(
        select(sub.c.file, sub.c.route, sub.c.repository_id, sub.c.severity, func.count()).group_by(
            sub.c.file, sub.c.route, sub.c.repository_id, sub.c.severity
        )
    ).all()
    acc: dict[tuple[str, str | None, Any], FileGroup] = {}
    for file, route, repo_id, sev, n in rows:
        g = acc.setdefault(
            (file, route, repo_id),
            FileGroup(file=file, route=route, repository_id=repo_id, counts={s: 0 for s in SEVERITIES}, total=0),
        )
        g.counts[sev] += n
        g.total += n
    return sorted(acc.values(), key=lambda g: (-g.counts["critical"], -g.counts["high"], -g.total, g.file))[:1000]


@router.get("/findings/rules")
def findings_by_rule(principal: PrincipalDep, db: DbDep, filters: dict[str, Any] = FiltersDep) -> list[RuleGroup]:
    sub = _visible(db, principal, finding_query(**filters, db=db)).subquery()
    rows = db.execute(
        select(sub.c.tool, sub.c.rule_id, sub.c.severity, func.count()).group_by(
            sub.c.tool, sub.c.rule_id, sub.c.severity
        )
    ).all()
    rules = {(r.tool, r.rule_id): r for r in db.scalars(select(Rule).where(Rule.rule_id.in_({r[1] for r in rows})))}
    acc: dict[tuple[str, str], RuleGroup] = {}
    for tool, rule_id, sev, n in rows:
        meta = rules.get((tool, rule_id))
        g = acc.setdefault(
            (tool, rule_id),
            RuleGroup(
                tool=tool,
                rule_id=rule_id,
                rule_name=meta.name if meta else None,
                help_uri=meta.help_uri if meta else None,
                counts={s: 0 for s in SEVERITIES},
                total=0,
            ),
        )
        g.counts[sev] += n
        g.total += n
    for g in acc.values():
        g.severity = next((s for s in SEVERITIES if g.counts[s]), None)  # type: ignore[assignment]
    return sorted(acc.values(), key=lambda g: (SEVERITIES.index(g.severity or "info"), -g.total))[:1000]


def _finding(db: Session, principal: Principal, finding_id: uuid.UUID) -> Finding:
    f = db.get(Finding, finding_id)
    repo = db.get(Repository, f.repository_id) if f else None
    if f is None or repo is None:
        raise not_found("finding")
    access.check_object(db, principal, repo.project_id, "finding")
    return f


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> FindingDetail:
    f = _finding(db, principal, finding_id)
    repo = db.get(Repository, f.repository_id)
    assert repo is not None
    rule = db.scalar(select(Rule).where(Rule.tool == f.tool, Rule.rule_id == f.rule_id))
    occ = db.execute(
        select(FindingOccurrence, Scan)
        .join(Scan, Scan.id == FindingOccurrence.scan_id)
        .where(FindingOccurrence.finding_id == f.id)
        .order_by(Scan.created_at.desc())
        .limit(50)
    ).all()
    triage = list(
        db.scalars(
            select(TriageDecision).where(TriageDecision.finding_id == f.id).order_by(TriageDecision.created_at.desc())
        )
    )
    base = finding_out(f, repo.path, repo.project_id, rule.name if rule else None)
    return FindingDetail(
        **base.model_dump(),
        properties=dynamic_properties(f),
        occurrences_pruned_until=f.occurrences_pruned_until,
        occurrences=[
            OccurrenceOut(
                scan_id=s.id,
                commit_sha=s.commit_sha,
                branch=s.branch,
                created_at=s.created_at,
                file=o.file,
                start_line=o.start_line,
            )
            for o, s in occ
        ],
        triage=[TriageOut.model_validate(t) for t in triage],
        rule=RuleOut(
            tool=rule.tool,
            rule_id=rule.rule_id,
            name=rule.name,
            short_description=rule.short_description,
            help_text=rule.help_text,
            help_uri=rule.help_uri,
            cwe=rule.cwe,
        )
        if rule
        else None,
        snippet=f.snippet,
        advisory=AdvisoryOut(**adv) if (adv := advisory_for(db, f.rule_id, repo.project_id, repo.id)) else None,
    )


@router.get("/findings/{finding_id}/triage-history", response_model=list[TriageOut])
def triage_history(finding_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[TriageDecision]:
    _finding(db, principal, finding_id)
    return list(
        db.scalars(
            select(TriageDecision)
            .where(TriageDecision.finding_id == finding_id)
            .order_by(TriageDecision.created_at.desc())
        )
    )


@router.post("/findings/triage")
def triage(body: TriageIn, principal: PrincipalDep, db: DbDep) -> TriageResult:
    """Triage findings (viewers of their projects may). The decision records the token's name and the person (the
    client's ``X-Leuchtfeuer-Actor``, or the user)."""
    if body.status == "accepted_risk" and (not body.justification or not body.expires_at):
        raise ApiError(422, "justification_required", "Accepted risk requires a justification and an expiry date.")
    if body.status == "accepted_risk" and body.expires_at and body.expires_at <= utcnow():
        raise ApiError(422, "invalid_expiry", "The expiry date must be in the future.")
    if body.status in {"false_positive", "wont_fix"} and not body.justification:
        raise ApiError(422, "justification_required", "Please give a justification for this decision.")
    if body.status in {"fixed", "branch_closed"}:
        raise ApiError(422, "invalid_status", "Fixed and Branch closed are set by scans and ended branches.")
    findings = list(db.scalars(select(Finding).where(Finding.id.in_(body.finding_ids))))
    repos = {
        r.id: r for r in db.scalars(select(Repository).where(Repository.id.in_({f.repository_id for f in findings})))
    }
    for project_id in {repos[f.repository_id].project_id for f in findings}:
        access.check_object(db, principal, project_id, "finding")
    for f in findings:
        prev = f.status
        labels = [lbl for lbl in (f.labels or []) if lbl not in set(body.labels_remove)]
        labels += [lbl.strip()[:50] for lbl in body.labels_add if lbl.strip() and lbl.strip() not in labels]
        f.labels = labels
        if body.status:
            f.status = body.status
            if body.status == "accepted_risk":
                f.accepted_until = body.expires_at
                f.accepted_by = principal.by.label
            else:
                f.accepted_until = None
                f.accepted_by = None
        db.add(
            TriageDecision(
                finding_id=f.id,
                status=f.status,
                previous_status=prev,
                labels=labels,
                justification=body.justification,
                expires_at=body.expires_at if body.status == "accepted_risk" else None,
                token_name=principal.name,
                actor=principal.actor,
            )
        )
        audit.record(
            db,
            "triage.updated",
            by=principal.by,
            object_type="finding",
            object_id=f.id,
            before={"status": prev},
            after={
                "status": f.status,
                "labels": labels,
                "justification": body.justification,
                "expires_at": body.expires_at,
            },
        )
    db.flush()
    problems.refresh_findings(db, {f.repository_id for f in findings})
    return TriageResult(updated=len(findings))
