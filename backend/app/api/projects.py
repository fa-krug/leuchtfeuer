from __future__ import annotations

import gzip
import io
import json
import uuid
import zipfile
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy import func, select

from app.api.schemas import (
    BreakdownRow,
    CiTokenCreate,
    KpiBreakdown,
    KpiBreakdownRelease,
    KpiBreakdownRepo,
    KpiValue,
    KpiWithTrend,
    NewFinding,
    PackageOut,
    Page,
    PipelineFile,
    PipelineIn,
    PipelineOut,
    ProjectIn,
    ProjectKpisOut,
    ProjectOut,
    ProjectProfileIn,
    ProjectProfileOut,
    ProjectUpdate,
    ProviderKind,
    RepositoryBreakdown,
    RepositoryIn,
    RepositoryOut,
    RepositoryRefs,
    RepositoryScanState,
    RepositoryUpdate,
    ScanDetail,
    ScannedCommitOut,
    ScanSummary,
    StagingScanInfo,
    TokenCreated,
    TokenOut,
    VulnerabilityOut,
)
from app.auth import access
from app.auth.deps import AdminDep, DbDep, PrincipalDep
from app.core import crypto
from app.core.catalog import KPI_LABELS, KPIS, SEVERITIES
from app.core.db import any_of, utcnow
from app.core.errors import ApiError, not_found
from app.models import (
    ApiToken,
    AuditEvent,
    Finding,
    KpiState,
    Package,
    ProfileVersion,
    Project,
    ProjectMember,
    Release,
    ReleaseImage,
    Repository,
    Rule,
    Scan,
    ScanArtifact,
    TriageDecision,
    VulnerabilityMatch,
)
from app.models.findings import OPEN_STATUSES
from app.services import (
    audit,
    instance_settings,
    kpis,
    kpistate,
    onboarding,
    pipeline_standard,
    pipelines,
    profiles,
    vex,
)

router = APIRouter(tags=["projects"])
#: The most new findings a scan's detail lists.
MAX_NEW_FINDINGS = 500
#: A commit given to filter scans: a full or abbreviated SHA.
COMMIT_PATTERN = r"^[0-9a-fA-F]{7,64}$"
STATUSES = ["open", "confirmed", "false_positive", "accepted_risk", "wont_fix", "fixed", "branch_closed"]


def _project(db: DbDep, project_id: uuid.UUID) -> Project:
    p = db.get(Project, project_id)
    if p is None:
        raise not_found("project")
    return p


def _repo(db: DbDep, repo_id: uuid.UUID) -> Repository:
    r = db.get(Repository, repo_id)
    if r is None:
        raise not_found("repository")
    return r


def scan_summary(s: Scan, repo_path: str | None = None) -> ScanSummary:
    out = ScanSummary.model_validate(s)
    out.repository_path = repo_path
    out.new_count = int((s.summary or {}).get("new_count", 0))
    out.fixed_count = int((s.summary or {}).get("fixed", 0))
    return out


def new_findings_of(db: DbDep, scan: Scan, base: str, limit: int = MAX_NEW_FINDINGS) -> tuple[list[NewFinding], int]:
    """The new findings of a scan (not in its baseline), most severe first, at most ``limit``, and how many there
    are."""
    fps = list((scan.summary or {}).get("new_fingerprints") or [])
    if not fps:
        return [], 0
    found = list(
        db.scalars(
            select(Finding).where(Finding.repository_id == scan.repository_id, Finding.fingerprint == any_of(fps))
        )
    )
    found.sort(key=lambda f: (SEVERITIES.index(f.severity), f.file, f.start_line or 0, f.fingerprint))
    items = [
        NewFinding(
            id=f.id,
            fingerprint=f.fingerprint,
            tool=f.tool,
            rule_id=f.rule_id,
            severity=f.severity,
            category=f.category,
            kpi=f.kpi,
            message=f.message,
            file=f.file,
            start_line=f.start_line,
            end_line=f.end_line,
            url=f"{base}/api/v1/findings/{f.id}",
        )
        for f in found[:limit]
    ]
    return items, len(found)


def _failed_images(db: DbDep, project_id: uuid.UUID) -> int:
    return int(
        db.scalar(
            select(func.count(ReleaseImage.id))
            .join(Release, Release.id == ReleaseImage.release_id)
            .where(Release.project_id == project_id, Release.is_active.is_(True), ReleaseImage.status == "failed")
        )
        or 0
    )


def _pipeline_diverged(db: DbDep, project_id: uuid.UUID) -> int:
    """Repositories of the project whose uploaded CI file diverges from the standard."""
    checks = db.scalars(
        select(Repository.pipeline_check).where(
            Repository.project_id == project_id, Repository.pipeline_check.is_not(None)
        )
    )
    return sum(pipeline_standard.diverged(c) for c in checks)


def _set_last_gate(db: DbDep, po: ProjectOut, project_id: uuid.UUID) -> None:
    """Gate status of the project's latest finished scan, with when, which scan and which repository."""
    row = db.execute(
        select(Scan.gate_status, Scan.created_at, Scan.id, Repository.path)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Repository.project_id == project_id, Scan.status == "done", Scan.kind == "ci")
        .order_by(Scan.created_at.desc())
        .limit(1)
    ).first()
    if row is not None:
        po.last_gate_status, po.last_gate_at, po.last_gate_scan_id, po.last_gate_repository_path = row


# --- projects -------------------------------------------------------------------------------------
@router.get("/projects")
def list_projects(principal: PrincipalDep, db: DbDep) -> list[ProjectOut]:
    """The projects the caller sees (admins: every project), by name."""
    out = []
    q = select(Project).order_by(Project.name)
    if (visible := access.project_condition(db, principal, Project.id)) is not None:
        q = q.where(visible)
    projects = list(db.scalars(q))
    states = kpistate.states(db, (p.id for p in projects))
    for p in projects:
        state = states.get(p.id)
        data = kpistate.current(db, p, state)
        po = ProjectOut.model_validate(p)
        po.repository_count = len(data["per_repo"])
        po.kpis = {k: KpiValue(**v) for k, v in data["kpis"].items()}
        po.kpi_version = state.version if state else 0
        _set_last_gate(db, po, p.id)
        po.failed_image_count = _failed_images(db, p.id)
        po.pipeline_diverged_count = _pipeline_diverged(db, p.id)
        out.append(po)
    return out


def _check_services(db: DbDep, services: list[str], project_id: uuid.UUID | None = None) -> list[str]:
    """A service name (or pattern) belongs to one project."""
    wanted = list(dict.fromkeys(s.strip() for s in services if s.strip()))
    for other_id, other_name, other_services in db.execute(select(Project.id, Project.name, Project.services)):
        if other_id == project_id:
            continue
        taken = sorted(set(wanted) & set(other_services or []))
        if taken:
            raise ApiError(409, "service_taken", f"The service {taken[0]} belongs to the project {other_name}.")
    return wanted


@router.post("/projects", status_code=201)
def create_project(body: ProjectIn, principal: PrincipalDep, db: DbDep) -> ProjectOut:
    """A new project; a user who is not an admin becomes its maintainer."""
    if db.scalar(select(Project).where(func.lower(Project.name) == body.name.lower())):
        raise ApiError(409, "exists", "A project with this name exists.")
    services = _check_services(db, body.services)
    p = Project(name=body.name, owner=body.owner, description=body.description, services=services)
    db.add(p)
    db.flush()
    if principal.user is not None and access.visible_project_ids(db, principal) is not None:
        db.add(
            ProjectMember(project_id=p.id, user_id=principal.user.id, role="maintainer", created_by=principal.by.label)
        )
        db.flush()
    audit.record(
        db,
        "project.created",
        by=principal.by,
        object_type="project",
        object_id=p.id,
        after=body.model_dump(mode="json"),
    )
    return ProjectOut.model_validate(p)


@router.get("/projects/{project_id}")
def get_project(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> ProjectOut:
    p = access.project(db, principal, project_id)
    state = db.get(KpiState, p.id)
    data = kpistate.current(db, p, state)
    po = ProjectOut.model_validate(p)
    po.repository_count = len(data["per_repo"])
    po.kpis = {k: KpiValue(**v) for k, v in data["kpis"].items()}
    po.kpi_version = state.version if state else 0
    _set_last_gate(db, po, p.id)
    po.failed_image_count = _failed_images(db, p.id)
    po.pipeline_diverged_count = _pipeline_diverged(db, p.id)
    return po


@router.patch("/projects/{project_id}")
def update_project(project_id: uuid.UUID, body: ProjectUpdate, principal: PrincipalDep, db: DbDep) -> ProjectOut:
    """Change the project (maintainers): name, owner, description, log services."""
    p = access.project(db, principal, project_id, "maintainer")
    before = {"name": p.name, "description": p.description, "owner": p.owner, "services": list(p.services or [])}
    changes = body.model_dump(exclude_unset=True)
    if changes.get("services") is not None:
        changes["services"] = _check_services(db, changes["services"], p.id)
    for k, v in changes.items():
        if v is not None:
            setattr(p, k, v)
    db.flush()
    audit.record(
        db,
        "project.updated",
        by=principal.by,
        object_type="project",
        object_id=p.id,
        before=before,
        after=body.model_dump(mode="json", exclude_unset=True),
    )
    return ProjectOut.model_validate(p)


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: uuid.UUID, admin: AdminDep, db: DbDep) -> Response:
    p = _project(db, project_id)
    db.delete(p)
    audit.record(
        db,
        "project.deleted",
        by=admin.by,
        object_type="project",
        object_id=project_id,
        before={"name": p.name},
    )
    return Response(status_code=204)


@router.get("/projects/{project_id}/kpis")
def project_kpis(
    project_id: uuid.UUID, principal: PrincipalDep, db: DbDep, days: int = Query(90, ge=1, le=730)
) -> ProjectKpisOut:
    p = access.project(db, principal, project_id)
    data = kpistate.current(db, p)
    tr = kpis.trend_to_now(db, p.id, data["kpis"], days)
    items = [KpiWithTrend(**data["kpis"][k], trend=tr.get(k, [])) for k in KPIS]
    scans = db.execute(
        select(Scan, Repository.path)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Repository.project_id == p.id)
        .order_by(Scan.created_at.desc())
        .limit(20)
    ).all()
    return ProjectKpisOut(
        kpis=items,
        recent_scans=[scan_summary(s, path) for s, path in scans],
        repositories=_scan_states(db, p.id),
        staging=_staging(db, p.id),
        dynamic=data["dynamic"],
        findings=data["findings"],
    )


def _scan_states(db: DbDep, project_id: uuid.UUID) -> list[RepositoryScanState]:
    """Every repository of the project with the time of its latest finished default-branch pipeline scan."""
    last = (
        select(Scan.repository_id, func.max(Scan.created_at).label("at"))
        .where(Scan.is_default_branch.is_(True), Scan.status == "done", Scan.kind == "ci")
        .group_by(Scan.repository_id)
        .subquery()
    )
    rows = db.execute(
        select(Repository, last.c.at)
        .outerjoin(last, last.c.repository_id == Repository.id)
        .where(Repository.project_id == project_id)
        .order_by(Repository.path)
    )
    return [
        RepositoryScanState(
            repository_id=r.id,
            path=r.path,
            default_branch=r.default_branch,
            default_branch_scanned=at is not None,
            last_default_branch_scan_at=at,
        )
        for r, at in rows
    ]


def _staging(db: DbDep, project_id: uuid.UUID) -> StagingScanInfo | None:
    """The latest staging scan of the project."""
    s = db.scalar(
        select(Scan)
        .join(Repository, Repository.id == Scan.repository_id)
        .where(Repository.project_id == project_id, Scan.kind == "staging", Scan.status == "done")
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    if s is None:
        return None
    return StagingScanInfo(
        scan_id=s.id,
        repository_id=s.repository_id,
        commit_sha=s.commit_sha,
        branch=s.branch,
        target_url=s.target_url,
        created_at=s.created_at,
    )


def _by_scan_type(db: DbDep, project_id: uuid.UUID, kpi: str) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for category, severity, n in db.execute(
        select(Finding.category, Finding.severity, func.count())
        .join(Repository, Repository.id == Finding.repository_id)
        .where(
            Repository.project_id == project_id,
            Finding.kpi == kpi,
            Finding.on_default_branch.is_(True),
            Finding.status.in_(OPEN_STATUSES),
            Finding.suppressed.is_(False),
        )
        .group_by(Finding.category, Finding.severity)
    ):
        out.setdefault(category, {s: 0 for s in SEVERITIES})[severity] = n
    return out


@router.get("/projects/{project_id}/kpis/{kpi}")
def kpi_breakdown(project_id: uuid.UUID, kpi: str, principal: PrincipalDep, db: DbDep) -> KpiBreakdown:
    if kpi not in KPIS:
        raise not_found("kpi")
    p = access.project(db, principal, project_id)
    data = kpistate.current(db, p)
    repos = {r.id: r for r in db.scalars(select(Repository).where(Repository.project_id == p.id))}
    by_repo = [
        KpiBreakdownRepo(
            repository_id=rid,
            path=repos[rid].path,
            grade=v[kpi]["grade"],
            value=v[kpi]["value"],
            counts=v[kpi]["counts"],
        )
        for rid, v in data["per_repo"].items()
    ]
    rels = {r.id: r for r in db.scalars(select(Release).where(Release.project_id == p.id))}
    by_release = []
    if kpi == "supply_chain":
        by_release = [
            KpiBreakdownRelease(
                release_id=rid,
                name=rels[rid].name,
                version=rels[rid].version,
                grade=v["grade"],
                value=v["value"],
                counts=v["counts"],
            )
            for rid, v in data["per_release"].items()
        ]
    k = data["kpis"][kpi]
    return KpiBreakdown(
        kpi=kpi,
        label=KPI_LABELS[kpi],
        grade=k["grade"],
        value=k["value"],  # type: ignore[arg-type]
        by_repository=by_repo,
        by_release=by_release,
        by_scan_type=_by_scan_type(db, p.id, kpi),
        staging=_staging(db, p.id),
        dynamic=data["dynamic"] if kpi == "security" else None,
    )


# --- project profile override ---------------------------------------------------------------------
@router.get("/projects/{project_id}/profile")
def project_profile(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> ProjectProfileOut:
    access.project(db, principal, project_id)
    glob = profiles.get_global(db)
    default = profiles.deep_merge(profiles.default_profile(), glob.content)
    over = profiles.get_project_override(db, project_id)
    override = over.content if over else {}
    effective, label = profiles.effective(db, project_id)
    return ProjectProfileOut(
        default=default,
        override=override,
        effective=effective,
        overridden_paths=profiles.overridden_paths(override),
        version=label,
    )


@router.put("/projects/{project_id}/profile")
def put_project_profile(
    project_id: uuid.UUID, body: ProjectProfileIn, principal: PrincipalDep, db: DbDep
) -> ProjectProfileOut:
    """Change the project's profile override (maintainers)."""
    access.project(db, principal, project_id, "maintainer")
    base, _ = profiles.effective(db, None)
    profiles.validate(body.override, base)
    # Only what differs from the global profile: the project keeps following the rest of it.
    override = profiles.differences(base, body.override)
    prof = profiles.save_project_override(db, project_id, override, principal.by.label)
    audit.record(
        db,
        "profile.override_updated",
        by=principal.by,
        object_type="project",
        object_id=project_id,
        after={"version": prof.version, "paths": profiles.overridden_paths(override)},
    )
    return project_profile(project_id, principal, db)


@router.get("/projects/{project_id}/profile/versions")
def project_profile_versions(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[dict[str, Any]]:
    access.project(db, principal, project_id)
    over = profiles.get_project_override(db, project_id)
    if over is None:
        return []
    rows = db.scalars(
        select(ProfileVersion).where(ProfileVersion.profile_id == over.id).order_by(ProfileVersion.version.desc())
    )
    return [{"version": r.version, "content": r.content, "created_at": r.created_at.isoformat()} for r in rows]


# --- repositories --------------------------------------------------------------------------------
def repo_out(db: DbDep, r: Repository, with_kpis: bool = True) -> RepositoryOut:
    out = RepositoryOut.model_validate(r)
    if with_kpis:
        stored = kpistate.repository(db, r.project, r.id)
        out.kpis = {
            k: KpiValue(key=k, **{kk: vv for kk, vv in v.items() if kk in {"grade", "value", "counts", "label"}})
            for k, v in (stored if stored is not None else kpis.repository_kpis(db, r)).items()
        }
    last = db.scalar(select(Scan).where(Scan.repository_id == r.id).order_by(Scan.created_at.desc()).limit(1))
    out.last_scan = scan_summary(last, r.path) if last else None
    return out


@router.get("/projects/{project_id}/repositories")
def list_repositories(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[RepositoryOut]:
    access.project(db, principal, project_id)
    return [
        repo_out(db, r)
        for r in db.scalars(select(Repository).where(Repository.project_id == project_id).order_by(Repository.path))
    ]


@router.post("/projects/{project_id}/repositories", status_code=201)
def create_repository(project_id: uuid.UUID, body: RepositoryIn, principal: PrincipalDep, db: DbDep) -> RepositoryOut:
    """Add a repository to the project (maintainers)."""
    access.project(db, principal, project_id, "maintainer")
    path = body.path.strip().strip("/")
    if db.scalar(select(Repository).where(Repository.project_id == project_id, Repository.path == path)):
        raise ApiError(409, "exists", "Repository already part of this project.")
    r = Repository(
        project_id=project_id,
        path=path,
        provider_kind=body.provider,
        url=body.url or "",
        default_branch=body.default_branch,
        languages=dict(body.languages or {}),
    )
    db.add(r)
    db.flush()
    audit.record(
        db,
        "repository.created",
        by=principal.by,
        object_type="repository",
        object_id=r.id,
        after={"path": path, "provider": r.provider_kind, "url": r.url, "default_branch": r.default_branch},
    )
    return repo_out(db, r, with_kpis=False)


@router.get("/repositories")
def find_repositories(
    principal: PrincipalDep,
    db: DbDep,
    path: Annotated[str, Query(min_length=1, max_length=500, description="group/sub/project or owner/repo")],
    provider: Annotated[ProviderKind | None, Query()] = None,
) -> list[RepositoryOut]:
    """The repositories with this provider path (case-insensitive), in every project: how ``leuchtfeuer init`` finds
    the repository of a clone."""
    q = select(Repository).where(func.lower(Repository.path) == path.strip().strip("/").lower())
    if provider is not None:
        q = q.where(Repository.provider_kind == provider)
    if (visible := access.project_condition(db, principal, Repository.project_id)) is not None:
        q = q.where(visible)
    return [repo_out(db, r, with_kpis=False) for r in db.scalars(q.order_by(Repository.created_at))]


@router.post("/repositories/{repo_id}/pipeline")
def generate_pipeline(
    repo_id: uuid.UUID, body: PipelineIn, principal: PrincipalDep, db: DbDep, request: Request
) -> PipelineOut:
    """Generate the repository's CI pipeline, ``.leuchtfeuer.yml``, pre-commit hook and agent skill from the detected
    stack and the project's profile (maintainers). 409 ``ci_file_unreadable`` when the current CI file can't be merged
    into: it is never replaced."""
    repo = access.repository(db, principal, repo_id, "maintainer")
    current = body.current
    try:
        out = onboarding.generate(
            db,
            repo,
            ci=body.ci,
            metadata=body.stack,
            current_path=current.path if current else None,
            current_content=current.content if current else None,
            config_text=body.config,
            server_url=instance_settings.public_url(db, request),
        )
    except pipelines.CiFileError as exc:
        raise ApiError(409, "ci_file_unreadable", str(exc)) from exc
    languages = onboarding.stack_from(body.stack)["languages"]
    if languages and languages != (repo.languages or {}):
        repo.languages = languages
    audit.record(
        db,
        "repository.pipeline_generated",
        by=principal.by,
        object_type="repository",
        object_id=repo.id,
        after={"ci": body.ci, "tools": out.tools, "files": [f["path"] for f in out.files]},
    )
    return PipelineOut(files=[PipelineFile(**f) for f in out.files], warnings=out.warnings, config=out.config)


@router.get("/repositories/{repo_id}")
def get_repository(repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> RepositoryOut:
    return repo_out(db, access.repository(db, principal, repo_id))


@router.patch("/repositories/{repo_id}")
def update_repository(repo_id: uuid.UUID, body: RepositoryUpdate, principal: PrincipalDep, db: DbDep) -> RepositoryOut:
    r = access.repository(db, principal, repo_id, "maintainer")
    data = body.model_dump(exclude_unset=True)
    fields = {"provider": "provider_kind"}
    before = {k: getattr(r, fields.get(k, k)) for k in data}
    for k, v in data.items():
        if v is not None:
            setattr(r, fields.get(k, k), v)
    audit.record(
        db,
        "repository.updated",
        by=principal.by,
        object_type="repository",
        object_id=r.id,
        before=before,
        after=data,
    )
    return repo_out(db, r)


@router.delete("/repositories/{repo_id}", status_code=204)
def delete_repository(repo_id: uuid.UUID, admin: AdminDep, db: DbDep) -> Response:
    r = _repo(db, repo_id)
    db.delete(r)
    audit.record(
        db,
        "repository.deleted",
        by=admin.by,
        object_type="repository",
        object_id=repo_id,
        before={"path": r.path},
    )
    return Response(status_code=204)


@router.get("/repositories/{repo_id}/breakdown")
def repository_breakdown(
    repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep, kpi: str | None = None, include_fixed: bool = False
) -> RepositoryBreakdown:
    r = access.repository(db, principal, repo_id)
    q = select(Finding.category, Finding.tool, Finding.rule_id, Finding.severity, Finding.status, func.count()).where(
        Finding.repository_id == r.id, Finding.on_default_branch.is_(True) | (Finding.status == "fixed")
    )
    if kpi:
        q = q.where(Finding.kpi == kpi)
    if not include_fixed:
        q = q.where(Finding.status != "fixed")
    rows = db.execute(
        q.group_by(Finding.category, Finding.tool, Finding.rule_id, Finding.severity, Finding.status)
    ).all()
    names = {
        (t, rid): n
        for t, rid, n in db.execute(
            select(Rule.tool, Rule.rule_id, Rule.name).where(Rule.tool.in_({row[1] for row in rows}))
        ).all()
    }

    def agg(kind: str) -> list[BreakdownRow]:
        acc: dict[str, BreakdownRow] = {}
        for cat, tool, rule, sev, status, n in rows:
            key = {"category": cat, "tool": tool, "rule": f"{tool}:{rule}"}[kind]
            row = acc.get(key)
            if row is None:
                row = BreakdownRow(
                    key=key,
                    tool=tool if kind != "category" else None,
                    rule_id=rule if kind == "rule" else None,
                    rule_name=names.get((tool, rule)) if kind == "rule" else None,
                    counts={s: 0 for s in SEVERITIES},
                    status_counts={s: 0 for s in STATUSES},
                    total=0,
                )
                acc[key] = row
            row.counts[sev] = row.counts.get(sev, 0) + n
            row.status_counts[status] = row.status_counts.get(status, 0) + n
            row.total += n
        return sorted(acc.values(), key=lambda x: (-x.counts.get("critical", 0), -x.counts.get("high", 0), -x.total))

    return RepositoryBreakdown(by_category=agg("category"), by_tool=agg("tool"), by_rule=agg("rule"))


@router.get("/repositories/{repo_id}/refs")
def repository_refs(repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> RepositoryRefs:
    """The scanned commits and branches of the repository, newest first."""
    r = access.repository(db, principal, repo_id)
    out = RepositoryRefs()
    latest = (
        select(Scan.commit_sha, Scan.branch, func.max(Scan.created_at).label("at"))
        .where(Scan.repository_id == r.id)
        .group_by(Scan.commit_sha, Scan.branch)
        .order_by(func.max(Scan.created_at).desc())
        .limit(100)
    )
    out.scanned = [ScannedCommitOut(commit_sha=sha, branch=branch, at=at) for sha, branch, at in db.execute(latest)]
    return out


@router.get("/repositories/{repo_id}/scans")
def repository_scans(
    repo_id: uuid.UUID,
    principal: PrincipalDep,
    db: DbDep,
    branch: str | None = None,
    commit: Annotated[
        str | None,
        Query(
            pattern=COMMIT_PATTERN,
            description="Only scans of this commit (full SHA, or a prefix of at least 7 characters); no item: no scan"
            " of it yet",
        ),
    ] = None,
    kind: Annotated[Literal["ci", "staging"] | None, Query(description="Only pipeline or staging scans")] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> Page[ScanSummary]:
    """The repository's scans, newest first. With ``commit``, the first item is the latest scan of that commit; its
    ``gate_status`` is the verdict, ``GET /scans/{id}`` has the gate details."""
    r = access.repository(db, principal, repo_id)
    q = select(Scan).where(Scan.repository_id == r.id)
    if branch:
        q = q.where(Scan.branch == branch)
    if commit:
        sha = commit.lower()
        q = q.where(Scan.commit_sha == sha if len(sha) >= 40 else Scan.commit_sha.startswith(sha))
    if kind:
        q = q.where(Scan.kind == kind)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(Scan.created_at.desc()).offset((page - 1) * page_size).limit(page_size))
    return Page[ScanSummary](items=[scan_summary(s, r.path) for s in rows], total=total, page=page, page_size=page_size)


def _scan(db: DbDep, principal: PrincipalDep, scan_id: uuid.UUID) -> Scan:
    s = db.get(Scan, scan_id)
    repo = db.get(Repository, s.repository_id) if s else None
    if s is None or repo is None:
        raise not_found("scan")
    access.check_object(db, principal, repo.project_id, "scan")
    return s


@router.get("/scans/{scan_id}")
def get_scan(scan_id: uuid.UUID, principal: PrincipalDep, db: DbDep, request: Request) -> ScanDetail:
    """A scan with its gate: ``gate_status`` (``passed``, ``failed``, ``not_evaluated`` while it is processed or for
    staging scans), ``gate_results`` (a failed ``new_findings`` gate lists the ``fingerprints`` it counted) and the
    ``new_findings`` with file, line, rule and message."""
    s = _scan(db, principal, scan_id)
    repo = db.get(Repository, s.repository_id)
    out = ScanDetail.model_validate(s)
    out.repository_path = repo.path if repo else None
    out.new_count = int((s.summary or {}).get("new_count", 0))
    out.fixed_count = int((s.summary or {}).get("fixed", 0))
    out.summary = {k: v for k, v in (s.summary or {}).items() if k not in {"new_fingerprints", "event_ids"}}
    out.new_findings, out.new_findings_total = new_findings_of(db, s, instance_settings.public_url(db, request))
    return out


@router.get("/scans/{scan_id}/sarif")
def scan_sarif(scan_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    s = _scan(db, principal, scan_id)
    runs = []
    for a in db.scalars(
        select(ScanArtifact)
        .where(ScanArtifact.scan_id == s.id, ScanArtifact.kind == "sarif")
        .order_by(ScanArtifact.tool)
    ):
        if a.content_gz is None:
            raise ApiError(410, "pruned", "Artifacts of this scan were removed by the retention policy.")
        doc = json.loads(gzip.decompress(a.content_gz))
        runs.extend(doc.get("runs", []))
    merged = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}
    return Response(
        json.dumps(merged, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f"attachment; filename=scan-{str(s.id)[:8]}.sarif"},
    )


# --- the source SBOM and its vulnerabilities ----------------------------------------------------------
def _sbom_scan(db: DbDep, repo: Repository) -> Scan | None:
    """The latest finished default-branch scan of the repository that brought a source SBOM."""
    return db.scalar(
        select(Scan)
        .where(
            Scan.repository_id == repo.id,
            Scan.kind == "ci",
            Scan.is_default_branch.is_(True),
            Scan.status == "done",
            select(ScanArtifact.id).where(ScanArtifact.scan_id == Scan.id, ScanArtifact.kind == "sbom").exists(),
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


@router.get("/repositories/{repo_id}/packages", response_model=list[PackageOut])
def repository_packages(
    repo_id: uuid.UUID,
    principal: PrincipalDep,
    db: DbDep,
    q: Annotated[str | None, Query(max_length=200, description="Part of the package name")] = None,
) -> list[Package]:
    """The packages of the repository's source SBOM: that of its latest default-branch scan with one (empty: none)."""
    r = access.repository(db, principal, repo_id)
    scan = _sbom_scan(db, r)
    if scan is None:
        return []
    stmt = select(Package).where(Package.scan_id == scan.id)
    if q:
        stmt = stmt.where(Package.name.ilike(f"%{q}%"))
    return list(db.scalars(stmt.order_by(Package.name, Package.version).limit(5000)))


@router.get(
    "/repositories/{repo_id}/sbom",
    response_class=Response,
    responses={200: {"content": {"application/json": {"schema": {"type": "object"}}}}},
)
def repository_sbom(repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    """The repository's source SBOM (CycloneDX JSON) of its latest default-branch scan with one; 404 ``no_sbom``
    when there is none, 410 ``pruned`` when retention removed it."""
    r = access.repository(db, principal, repo_id)
    scan = _sbom_scan(db, r)
    art = (
        db.scalar(select(ScanArtifact).where(ScanArtifact.scan_id == scan.id, ScanArtifact.kind == "sbom").limit(1))
        if scan
        else None
    )
    if art is None:
        raise ApiError(404, "no_sbom", "No source SBOM stored for this repository yet.")
    if art.content_gz is None:
        raise ApiError(410, "pruned", "The SBOM was removed by the retention policy.")
    name = r.path.rsplit("/", 1)[-1][:80] or "sbom"
    return Response(
        json.dumps(json.loads(gzip.decompress(art.content_gz)), indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={name}.cdx.json", "X-Leuchtfeuer-Scan": str(scan.id)},
    )


@router.get("/repositories/{repo_id}/vulnerabilities", response_model=list[VulnerabilityOut])
def repository_vulnerabilities(
    repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep, include_resolved: bool = False
) -> list[VulnerabilityMatch]:
    """The vulnerabilities of the repository's source SBOM (the scheduled check's Grype matches), most severe first;
    each carries its VEX state (``PATCH /vulnerabilities/{id}``)."""
    r = access.repository(db, principal, repo_id)
    stmt = select(VulnerabilityMatch).where(VulnerabilityMatch.repository_id == r.id)
    if not include_resolved:
        stmt = stmt.where(VulnerabilityMatch.resolved_at.is_(None))
    rows = list(db.scalars(stmt))
    return sorted(rows, key=lambda v: (SEVERITIES.index(v.severity), not v.kev, -(v.epss or 0), v.vuln_id))


# --- CI tokens ------------------------------------------------------------------------------------
@router.get("/repositories/{repo_id}/ci-tokens", response_model=list[TokenOut])
def list_ci_tokens(repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[ApiToken]:
    """The repository's CI tokens (maintainers)."""
    access.repository(db, principal, repo_id, "maintainer")
    return list(
        db.scalars(
            select(ApiToken)
            .where(ApiToken.repository_id == repo_id, ApiToken.kind == "ci")
            .order_by(ApiToken.created_at.desc())
        )
    )


@router.post("/repositories/{repo_id}/ci-tokens", status_code=201)
def create_ci_token(repo_id: uuid.UUID, body: CiTokenCreate, principal: PrincipalDep, db: DbDep) -> TokenCreated:
    """A CI token for the repository (maintainers); its value is returned once."""
    r = access.repository(db, principal, repo_id, "maintainer")
    raw = crypto.new_token("lfci")
    tok = ApiToken(
        kind="ci",
        name=body.name,
        token_hash=crypto.hash_token(raw),
        prefix=raw[:12],
        scopes=["ci:upload"],
        repository_id=r.id,
        created_by=principal.by.label,
        expires_at=body.expires_at or utcnow() + timedelta(days=365),
    )
    db.add(tok)
    db.flush()
    audit.record(
        db,
        "ci_token.created",
        by=principal.by,
        object_type="repository",
        object_id=r.id,
        after={"token_prefix": tok.prefix, "name": body.name},
    )
    return TokenCreated(**TokenOut.model_validate(tok).model_dump(), token=raw)


@router.delete("/ci-tokens/{token_id}", status_code=204)
def revoke_ci_token(token_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    tok = db.get(ApiToken, token_id)
    if tok is None or tok.kind != "ci" or tok.repository_id is None:
        raise not_found("token")
    repo = db.get(Repository, tok.repository_id)
    if repo is None:
        raise not_found("token")
    access.check_object(db, principal, repo.project_id, "token", "maintainer")
    tok.revoked_at = utcnow()
    audit.record(
        db,
        "ci_token.revoked",
        by=principal.by,
        object_type="repository",
        object_id=tok.repository_id,
        after={"token_prefix": tok.prefix},
    )
    return Response(status_code=204)


# --- VEX and evidence --------------------------------------------------------------------------------
@router.get("/projects/{project_id}/vex")
def project_vex(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    p = access.project(db, principal, project_id)
    rows = db.execute(
        select(VulnerabilityMatch, ReleaseImage)
        .join(ReleaseImage, ReleaseImage.id == VulnerabilityMatch.release_image_id)
        .join(Release, Release.id == ReleaseImage.release_id)
        .where(Release.project_id == p.id)
    ).all()
    items: list[tuple[vex.Assessed, ReleaseImage | None, str]] = [(m, img, f"pkg:generic/{p.name}") for m, img in rows]
    # Repositories: the triage of their dependency findings, not the matches' own VEX status.
    items += vex.repository_items(db, p.id)
    doc = vex.document(f"Leuchtfeuer ({principal.by.label})", items)
    audit.record(
        db,
        "vex.exported",
        by=principal.by,
        object_type="project",
        object_id=p.id,
        after={"statements": len(doc["statements"])},
    )
    return Response(
        json.dumps(doc, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={p.name}-openvex.json"},
    )


@router.get("/projects/{project_id}/evidence")
def project_evidence(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    """ISO 9001 / ISO 27001 evidence package: scans with hashes and versions, triage, profiles, audit log."""
    p = access.project(db, principal, project_id)
    repos = list(db.scalars(select(Repository).where(Repository.project_id == p.id)))
    repo_ids = [r.id for r in repos]
    scans = (
        list(db.scalars(select(Scan).where(Scan.repository_id.in_(repo_ids)).order_by(Scan.created_at)))
        if repo_ids
        else []
    )
    triage = (
        db.execute(
            select(TriageDecision, Finding)
            .join(Finding, Finding.id == TriageDecision.finding_id)
            .where(Finding.repository_id.in_(repo_ids))
            .order_by(TriageDecision.created_at)
        ).all()
        if repo_ids
        else []
    )
    object_ids = {str(p.id), *(str(r) for r in repo_ids)}
    audit_rows = list(
        db.scalars(select(AuditEvent).where(AuditEvent.object_id.in_(object_ids)).order_by(AuditEvent.id))
    )
    suppressed = (
        list(db.scalars(select(Finding).where(Finding.repository_id.in_(repo_ids), Finding.suppressed.is_(True))))
        if repo_ids
        else []
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "README.txt",
            (
                f"Leuchtfeuer evidence export for project {p.name}\n"
                f"Generated {utcnow().isoformat()} by {principal.by.label}\n\n"
                "scans.json        every scan with commit, normalized SARIF hash, tool and DB versions,\n"
                "                  profile version and gate result\n"
                "triage.json       every triage decision with token, actor, justification and expiry\n"
                "suppressions.json findings suppressed inline or via .leuchtfeuer.yml, with reason\n"
                "profiles.json     effective measurement profile and project override\n"
                "audit.json        audit events concerning this project and its repositories\n"
            ),
        )
        z.writestr(
            "scans.json",
            json.dumps(
                [
                    {
                        "id": str(s.id),
                        "repository": next((r.path for r in repos if r.id == s.repository_id), None),
                        "commit_sha": s.commit_sha,
                        "branch": s.branch,
                        "target_branch": s.target_branch,
                        "mr_id": s.mr_id,
                        "pipeline_id": s.pipeline_id,
                        "created_at": s.created_at.isoformat(),
                        "sarif_hash": s.sarif_hash,
                        "tool_versions": s.tool_versions,
                        "db_versions": s.db_versions,
                        "scanner_image": s.scanner_image,
                        "catalog_version": s.catalog_version,
                        "profile_version": s.profile_version,
                        "baseline_scan_id": str(s.baseline_scan_id) if s.baseline_scan_id else None,
                        "gate_status": s.gate_status,
                        "gate_results": s.gate_results,
                    }
                    for s in scans
                ],
                indent=2,
            ),
        )
        z.writestr(
            "triage.json",
            json.dumps(
                [
                    {
                        "finding": f.fingerprint,
                        "tool": f.tool,
                        "rule": f.rule_id,
                        "file": f.file,
                        "status": t.status,
                        "previous_status": t.previous_status,
                        "justification": t.justification,
                        "expires_at": t.expires_at.isoformat() if t.expires_at else None,
                        "token": t.token_name,
                        "actor": t.actor,
                        "at": t.created_at.isoformat(),
                        "labels": t.labels,
                    }
                    for t, f in triage
                ],
                indent=2,
            ),
        )
        z.writestr(
            "suppressions.json",
            json.dumps(
                [
                    {
                        "finding": f.fingerprint,
                        "tool": f.tool,
                        "rule": f.rule_id,
                        "file": f.file,
                        "line": f.start_line,
                        "kind": f.suppression_kind,
                        "reason": f.suppression_reason,
                    }
                    for f in suppressed
                ],
                indent=2,
            ),
        )
        eff, label = profiles.effective(db, p.id)
        over = profiles.get_project_override(db, p.id)
        z.writestr(
            "profiles.json",
            json.dumps({"version": label, "effective": eff, "override": over.content if over else {}}, indent=2),
        )
        z.writestr(
            "audit.json",
            json.dumps(
                [
                    {
                        "id": a.id,
                        "at": a.at.isoformat(),
                        "token": a.token_name,
                        "actor": a.actor,
                        "action": a.action,
                        "object_type": a.object_type,
                        "object_id": a.object_id,
                        "before": a.before,
                        "after": a.after,
                    }
                    for a in audit_rows
                ],
                indent=2,
            ),
        )
    audit.record(
        db,
        "evidence.exported",
        by=principal.by,
        object_type="project",
        object_id=p.id,
        after={"scans": len(scans)},
    )
    return Response(
        buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename={p.name}-evidence.zip"},
    )
