"""Endpoints for the Leuchtfeuer CLI in CI (the repository's CI token only): upload scans and SBOMs, read the gate,
fetch the generated pipeline and compare the repository's CI file with it, and report what the scheduled checks
found (vulnerabilities, outdated dependencies, dynamic tests) and failed pipelines. What is new raises events
(:mod:`app.services.sources`)."""

from __future__ import annotations

import gzip
import io
import json
import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Request
from pydantic import ValidationError
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from app import __version__
from app.api.projects import new_findings_of
from app.api.schemas import (
    CiBranchesIn,
    CiBranchesOut,
    CiConfig,
    CiDastIn,
    CiDastOut,
    CiDependenciesIn,
    CiDependenciesOut,
    CiDependencyHold,
    CiFailureIn,
    CiFailureOut,
    CiPipeline,
    CiPipelineCheckIn,
    CiPipelineCheckOut,
    CiSbomIn,
    CiSbomOut,
    CiScanResult,
    CiVulnerabilitiesIn,
    CiVulnerabilitiesOut,
    GateOut,
    GateResult,
    JobDiagnosis,
    RaisedEvent,
    ScanAccepted,
    WhoAmI,
)
from app.auth.deps import CiDep, DbDep
from app.core.catalog import DYNAMIC_CATEGORIES, catalog_version
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.core.ratelimit import ci_limiter
from app.models import Event, Project, Release, ReleaseImage, Scan, ScanArtifact
from app.services import (
    audit,
    branchfindings,
    depholds,
    instance_settings,
    pipeline_standard,
    pipelines,
    profiles,
    repoconfig,
    sources,
)
from app.services import sbom as sbom_svc
from app.services.dast.ingest import ingest_staging, unmasked
from app.services.ingest import ScanUpload, ingest
from app.services.releases import images_for, parse_grype, store_image_sbom, upsert_matches

router = APIRouter(prefix="/ci", tags=["ci"])
MAX_BODY = 200 * 1024 * 1024  # decompressed


def _base(db: DbDep, request: Request) -> str:
    return instance_settings.public_url(db, request)


def _limit(ctx: CiDep) -> None:
    if not ci_limiter.allow(str(ctx.token.id)):
        raise ApiError(429, "rate_limited", "Too many uploads for this token.")


def _ids(events: list) -> list[RaisedEvent]:  # type: ignore[type-arg]
    """The raised events with their texts (events of one problem raised twice appear once)."""
    out: dict[uuid.UUID, RaisedEvent] = {}
    for e in events:
        if e is not None and e.id not in out:
            out[e.id] = RaisedEvent(id=e.id, type=e.type, summary=e.summary, handoff=e.handoff, prompt=e.prompt)
    return list(out.values())


def _gate_prompt(events: list[RaisedEvent]) -> str | None:
    return next((e.prompt for e in events if e.type == "gate_failed"), None)


@router.get("/whoami")
def whoami(ctx: CiDep, db: DbDep) -> WhoAmI:
    repo = ctx.repository
    project = db.get(Project, repo.project_id)
    assert project is not None
    return WhoAmI(
        project_id=project.id,
        project_name=project.name,
        repository_id=repo.id,
        repository_path=repo.path,
        provider=repo.provider_kind,
        default_branch=repo.default_branch,
        server_version=__version__,
        scopes=list(ctx.token.scopes or []),
    )


@router.get("/config")
def ci_config(ctx: CiDep, db: DbDep) -> CiConfig:
    profile, label = profiles.effective(db, ctx.repository.project_id)
    holds = [
        CiDependencyHold(ecosystem=h.ecosystem, name=h.name, below=h.below, reason=h.reason, expires_at=h.expires_at)
        for h in depholds.holds_of(db, ctx.repository.id, active_only=True)
    ]
    return CiConfig(
        profile_version=label,
        catalog_version=catalog_version(),
        tools=profile.get("tools", {}),
        dependency_holds=holds,
        image_mirror=instance_settings.load(db).image_mirror or "",
    )


@router.get("/pipeline")
def ci_pipeline(
    ctx: CiDep,
    db: DbDep,
    system: Annotated[str, Query(pattern="^(github|gitlab)$")],
    languages: Annotated[str, Query(description="Comma-separated detected languages (leuchtfeuer init --json)")] = "",
    dast: Annotated[bool, Query(description="With the DAST job (.leuchtfeuer.yml names a dast.target)")] = False,
) -> CiPipeline:
    """The generated pipeline for this repository: the scans the project's profile enables for its languages."""
    profile, _ = profiles.effective(db, ctx.repository.project_id)
    stack = repoconfig.stack_of([lang for lang in languages.split(",") if lang.strip()])
    tools = repoconfig.propose_tools(profile, stack)
    if system == "github":
        return CiPipeline(
            path=".github/workflows/leuchtfeuer.yml",
            tools=tools,
            content=pipelines.render_github(
                tools, ctx.repository.default_branch, dast=dast, schedule_key=str(ctx.repository.id)
            ),
        )
    return CiPipeline(path=".gitlab-ci.yml", tools=tools, content=pipelines.render_gitlab(tools, None, dast=dast))


async def _read_json(request: Request) -> dict:  # type: ignore[type-arg]
    raw = await request.body()
    if request.headers.get("content-encoding", "").lower() == "gzip":
        try:
            d = gzip.GzipFile(fileobj=io.BytesIO(raw))
            raw = d.read(MAX_BODY + 1)
        except OSError as exc:
            raise ApiError(400, "invalid_body", "Body is not valid gzip.") from exc
    if len(raw) > MAX_BODY:
        raise ApiError(413, "too_large", "Upload exceeds 200 MB.")
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise ApiError(400, "invalid_body", "Body is not valid JSON.") from exc


@router.post(
    "/scans",
    status_code=202,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ScanUpload"}}},
        }
    },
)
async def upload_scan(request: Request, ctx: CiDep, db: DbDep) -> ScanAccepted:
    if not ci_limiter.allow(str(ctx.token.id)):
        raise ApiError(429, "rate_limited", "Too many uploads for this token.")
    body = await _read_json(request)
    try:
        upload = ScanUpload.model_validate(body)
    except ValidationError as exc:
        raise ApiError(422, "invalid_upload", exc.json()[:4000]) from exc
    scan = await run_in_threadpool(ingest, db, ctx.repository, upload, ctx.token.id)
    raised = await run_in_threadpool(sources.on_scan, db, ctx.repository, scan)
    audit.record(
        db,
        "scan.uploaded",
        by=ctx.by,
        object_type="repository",
        object_id=ctx.repository.id,
        after={
            "scan_id": str(scan.id),
            "commit": scan.commit_sha,
            "branch": scan.branch,
            "sarif_hash": scan.sarif_hash,
            "gate": scan.gate_status,
        },
    )
    events = _ids(raised)
    # The scan's result (GET /ci/scans/{id}) returns them too.
    scan.summary = {**(scan.summary or {}), "event_ids": [str(e.id) for e in events]}
    return ScanAccepted(
        scan_id=scan.id,
        status=scan.status,
        url=f"{_base(db, request)}/api/v1/scans/{scan.id}",
        events=events,
        prompt=_gate_prompt(events),
    )


@router.get("/scans/{scan_id}")
def scan_result(scan_id: uuid.UUID, request: Request, ctx: CiDep, db: DbDep) -> CiScanResult:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.repository_id != ctx.repository.id:
        raise not_found("scan")
    base = _base(db, request)
    new, _total = new_findings_of(db, scan, base, limit=len((scan.summary or {}).get("new_fingerprints") or []))
    event_ids = [uuid.UUID(i) for i in (scan.summary or {}).get("event_ids", [])]
    events = _ids(list(db.scalars(select(Event).where(Event.id.in_(event_ids))))) if event_ids else []
    return CiScanResult(
        events=events,
        prompt=_gate_prompt(events),
        scan_id=scan.id,
        status=scan.status,
        error=scan.error,
        url=f"{base}/api/v1/scans/{scan.id}",
        sarif_hash=scan.sarif_hash,
        baseline_scan_id=scan.baseline_scan_id,
        gate=GateOut(status=scan.gate_status, results=[GateResult(**g) for g in scan.gate_results or []]),
        summary={k: v for k, v in (scan.summary or {}).items() if k not in {"new_fingerprints", "event_ids"}},
        new_findings=new,
    )


@router.post("/sbom")
def upload_sbom(body: CiSbomIn, ctx: CiDep, db: DbDep) -> CiSbomOut:
    """Attach an SBOM generated in CI (``leuchtfeuer sbom --upload``) to the project's matching release images."""
    _limit(ctx)
    images = images_for(db, ctx.repository.project_id, body.image_ref, body.digest)
    if not images:
        return CiSbomOut(release_image_id=None, stored=False)
    for img in images:
        if body.digest:
            img.digest = body.digest
        if body.format == "cyclonedx":
            store_image_sbom(db, img, body.content, None)
        else:
            img.sbom_spdx_gz = sbom_svc.gz_json(body.content)
    audit.record(
        db,
        "sbom.uploaded",
        by=ctx.by,
        object_type="release_image",
        object_id=images[0].id,
        after={"ref": body.image_ref, "format": body.format},
    )
    return CiSbomOut(release_image_id=images[0].id, stored=True)


@router.post("/pipeline-check")
def pipeline_check(body: CiPipelineCheckIn, ctx: CiDep, db: DbDep) -> CiPipelineCheckOut:
    """Compare the repository's CI file (and its ``.leuchtfeuer.yml``) with the pipeline Leuchtfeuer generates for
    its scans. The result is stored on the repository; ``diff`` brings the file back to the standard."""
    _limit(ctx)
    repo = ctx.repository
    if body.languages is not None:
        repo.languages = repoconfig.stack_of(body.languages)["languages"]
    result = pipeline_standard.check_upload(
        db, repo, system=body.system, ci_text=body.ci_content, config_text=body.config_content, ci_path=body.ci_path
    )
    event = sources.on_pipeline_check(db, repo, result, body.system)
    audit.record(
        db,
        "repository.pipeline_checked",
        by=ctx.by,
        object_type="repository",
        object_id=repo.id,
        after={"state": result["state"], "differences": len(result["differences"])},
    )
    return CiPipelineCheckOut.model_validate({**result, "events": _ids([event])})


@router.post("/branches")
def report_branches(body: CiBranchesIn, ctx: CiDep, db: DbDep) -> CiBranchesOut:
    """The branches of the repository that live (with an open merge request, or existing): findings seen only on
    other branches end as ``branch_closed``."""
    _limit(ctx)
    closed = branchfindings.close_ended(db, ctx.repository, set(body.branches), by=ctx.by)
    sources.on_branches(db, ctx.repository, set(body.branches))
    return CiBranchesOut(closed=closed)


@router.post("/dependencies")
def report_dependencies(body: CiDependenciesIn, ctx: CiDep, db: DbDep) -> CiDependenciesOut:
    """The scheduled dependency check: the repository's outdated dependencies (none left fixes the problem) and those
    an active dependency hold keeps back. A package with an active hold counts as held (also when an older CLI lists
    it as outdated), one whose hold expired as outdated again; held packages never raise an event."""
    _limit(ctx)
    event, outdated, held = sources.on_dependencies(
        db,
        ctx.repository,
        [p.model_dump() for p in body.packages],
        [p.model_dump() for p in body.held],
        branch=body.branch,
        commit=body.commit_sha and body.commit_sha.lower(),
    )
    audit.record(
        db,
        "dependencies.reported",
        by=ctx.by,
        object_type="repository",
        object_id=ctx.repository.id,
        after={"outdated": outdated, "held": held},
    )
    return CiDependenciesOut(outdated=outdated, held=held, events=_ids([event]))


@router.post("/failures")
def report_failure(body: CiFailureIn, ctx: CiDep, db: DbDep) -> CiFailureOut:
    """A failed pipeline (``leuchtfeuer report-failure``): each failed job is diagnosed from its name, the CI file
    and its log tail (masked, cut). A pipeline that failed only on the quality gate raises nothing here."""
    _limit(ctx)
    event, diagnosis = sources.on_failure(
        db,
        ctx.repository,
        system=body.system,
        jobs=[j.model_dump() for j in body.jobs],
        ci_text=body.ci_content,
        ci_path=body.ci_path,
        branch=body.branch,
        commit=body.commit_sha and body.commit_sha.lower(),
        pipeline_id=body.pipeline_id,
        pipeline_url=body.pipeline_url,
        scan_received=body.scan_received,
    )
    audit.record(
        db,
        "pipeline.failure_reported",
        by=ctx.by,
        object_type="repository",
        object_id=ctx.repository.id,
        after={"branch": body.branch, "jobs": [j.name for j in body.jobs], "pipeline_id": body.pipeline_id},
    )
    return CiFailureOut(
        diagnosis=[
            JobDiagnosis.model_validate({k: d.get(k) or "" for k in JobDiagnosis.model_fields}) for d in diagnosis
        ],
        events=_ids([event]),
    )


def _project_images(db: DbDep, project_id: uuid.UUID) -> list[ReleaseImage]:
    q = (
        select(ReleaseImage)
        .join(Release, Release.id == ReleaseImage.release_id)
        .where(Release.project_id == project_id)
    )
    return list(db.scalars(q))


@router.post("/vulnerabilities")
def report_vulnerabilities(body: CiVulnerabilitiesIn, ctx: CiDep, db: DbDep) -> CiVulnerabilitiesOut:
    """Vulnerability matches (Grype JSON) for an SBOM the server already has: a release image's, named by its digest
    or id, or a scan's source SBOM. Matches that are gone are resolved; new vulnerable packages raise cve_new. The
    first check of a target (the repository's source SBOM, or an image) is its baseline: its matches open their
    problems without events or notifications."""
    _limit(ctx)
    repo = ctx.repository
    given = [x for x in (body.image_digest, body.release_image_id, body.scan_id) if x]
    if len(given) != 1:
        raise ApiError(422, "invalid_target", "Name exactly one of image_digest, release_image_id or scan_id.")
    try:
        matches = parse_grype(body.grype)
    except (AttributeError, TypeError) as exc:
        raise ApiError(422, "invalid_report", "The report is not Grype JSON.") from exc
    raised: list = []  # type: ignore[type-arg]
    new = 0
    if body.scan_id:
        scan = db.get(Scan, body.scan_id)
        if scan is None or scan.repository_id != repo.id:
            raise not_found("scan")
        has_sbom = db.scalar(
            select(ScanArtifact.id).where(ScanArtifact.scan_id == scan.id, ScanArtifact.kind == "sbom")
        )
        if has_sbom is None:
            raise ApiError(409, "no_sbom", "This scan has no SBOM.")
        baseline = repo.vulnerabilities_checked_at is None
        new += len(upsert_matches(db, matches, repository_id=repo.id))
        repo.vulnerabilities_checked_at = utcnow()
        raised += sources.on_vulnerabilities(
            db,
            project_id=repo.project_id,
            repository_id=repo.id,
            scope=f"repo:{repo.id}",
            target=sources.repository_target(repo),
            branch=scan.branch,
            commit=scan.commit_sha,
            baseline=baseline,
        )
    else:
        images = [
            i
            for i in _project_images(db, repo.project_id)
            if i.id == body.release_image_id or (body.image_digest and i.digest == body.image_digest)
        ]
        if not images:
            raise not_found("release image")
        if not any(i.sbom_cyclonedx_gz or i.sbom_spdx_gz for i in images):
            raise ApiError(409, "no_sbom", "The image has no SBOM yet: upload it first (POST /ci/sbom).")
        for img in images:
            if not (img.sbom_cyclonedx_gz or img.sbom_spdx_gz):
                continue
            baseline = img.vulnerabilities_checked_at is None
            new += len(upsert_matches(db, matches, release_image_id=img.id))
            img.last_scanned_at = img.vulnerabilities_checked_at = utcnow()
            raised += sources.on_vulnerabilities(
                db,
                project_id=repo.project_id,
                repository_id=img.repository_id,
                scope=f"img:{img.id}",
                target=sources.image_target(img),
                baseline=baseline,
            )
    audit.record(
        db,
        "vulnerabilities.reported",
        by=ctx.by,
        object_type="repository",
        object_id=repo.id,
        after={"matches": len(matches), "new": new, "target": str(given[0])},
    )
    return CiVulnerabilitiesOut(matches=len(matches), new=new, events=_ids(raised))


@router.post("/dast")
def upload_dast(body: CiDastIn, ctx: CiDep, db: DbDep) -> CiDastOut:
    """The scheduled dynamic test of the staging target: stored as a staging scan (advisory, no gate); new findings
    raise dast_findings. Recorded traffic must arrive masked."""
    _limit(ctx)
    runs = []
    for i, entry in enumerate(body.runs):
        tool, category, sarif = entry.get("tool"), entry.get("category"), entry.get("sarif")
        if not isinstance(tool, str) or not tool or not isinstance(sarif, dict):
            raise ApiError(422, "invalid_upload", f"runs[{i}] needs tool and sarif.")
        if category not in DYNAMIC_CATEGORIES:
            raise ApiError(422, "invalid_upload", f"runs[{i}]: dynamic tests upload category dast only.")
        why = unmasked(sarif)
        if why:
            raise ApiError(422, "unmasked", f"runs[{i}] carries an unmasked credential ({why}).")
        runs.append({"tool": tool[:100], "category": category, "sarif": sarif})
    scan, new = ingest_staging(
        db,
        ctx.repository,
        target_url=body.target_url.rstrip("/"),
        branch=body.branch,
        commit_sha=body.commit_sha,
        runs=runs,
        modes=body.modes,
    )
    event = sources.on_staging_scan(db, ctx.repository, scan, new)
    audit.record(
        db,
        "scan.staging_uploaded",
        by=ctx.by,
        object_type="repository",
        object_id=ctx.repository.id,
        after={"scan_id": str(scan.id), "target": scan.target_url, "new": len(new)},
    )
    return CiDastOut(scan_id=scan.id, new_count=len(new), events=_ids([event]))
