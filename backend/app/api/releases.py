from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Query, Response
from sqlalchemy import func, select

from app.api.schemas import (
    GateResult,
    ImageIn,
    ImageSourceUpdate,
    KpiValue,
    PackageOut,
    ReleaseDiff,
    ReleaseImageIn,
    ReleaseImageOut,
    ReleaseIn,
    ReleaseOut,
    ReleaseUpdate,
    SearchHit,
    VexUpdate,
    VulnerabilityOut,
)
from app.auth import access
from app.auth.deps import DbDep, Principal, PrincipalDep
from app.core.catalog import SEVERITIES
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.models import Finding, Package, Project, Release, ReleaseImage, Repository, Scan, VulnerabilityMatch
from app.services import audit, kpis, profiles, sbom, sources, vex
from app.services.advisories import advisory_for, finding_vuln_condition, known_ids, vulnerability_id
from app.services.gates import evaluate_release_gates
from app.services.releases import add_image

router = APIRouter(tags=["releases"])


def _release(db: DbDep, principal: Principal, release_id: uuid.UUID, role: access.Role = "viewer") -> Release:
    r = db.get(Release, release_id)
    if r is None:
        raise not_found("release")
    access.check_object(db, principal, r.project_id, "release", role)
    return r


def _image(db: DbDep, principal: Principal, image_id: uuid.UUID, role: access.Role = "viewer") -> ReleaseImage:
    i = db.get(ReleaseImage, image_id)
    rel = db.get(Release, i.release_id) if i else None
    if i is None or rel is None:
        raise not_found("release image")
    access.check_object(db, principal, rel.project_id, "release image", role)
    return i


def image_out(db: DbDep, img: ReleaseImage, profile: dict | None = None) -> ReleaseImageOut:  # type: ignore[type-arg]
    out = ReleaseImageOut.model_validate(img)
    out.sbom_formats = [f for f, d in (("cyclonedx", img.sbom_cyclonedx_gz), ("spdx", img.sbom_spdx_gz)) if d]
    repo = db.get(Repository, img.repository_id) if img.repository_id else None
    out.repository_path = repo.path if repo else None
    vulns = kpis.open_vulns_for_images(db, [img.id])
    out.vulnerability_counts = {s: sum(1 for v in vulns if v.severity == s) for s in SEVERITIES}
    if profile is not None:
        gates = evaluate_release_gates(
            profile,
            [{"severity": v.severity, "fixed_version": v.fixed_version, "vex_status": v.vex_status} for v in vulns],
            image_status=img.status,
        )
        out.gate_results = [GateResult(**g) for g in gates]
    return out


def release_out(db: DbDep, r: Release) -> ReleaseOut:
    profile, _ = profiles.effective(db, r.project_id)
    out = ReleaseOut.model_validate(r)
    out.images = [
        image_out(db, i, profile)
        for i in db.scalars(
            select(ReleaseImage).where(ReleaseImage.release_id == r.id).order_by(ReleaseImage.created_at)
        )
    ]
    out.kpi = KpiValue(
        key="supply_chain",
        label="Supply chain",
        **{k: v for k, v in kpis.release_kpi(db, r, profile).items() if k in {"grade", "value", "counts"}},
    )
    return out


@router.get("/projects/{project_id}/releases")
def list_releases(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[ReleaseOut]:
    access.project(db, principal, project_id)
    return [
        release_out(db, r)
        for r in db.scalars(
            select(Release).where(Release.project_id == project_id).order_by(Release.released_at.desc())
        )
    ]


@router.post("/projects/{project_id}/releases", status_code=201)
def create_release(project_id: uuid.UUID, body: ReleaseIn, principal: PrincipalDep, db: DbDep) -> ReleaseOut:
    """A release with its images (maintainers)."""
    project = access.project(db, principal, project_id, "maintainer")
    for item in body.images:
        if isinstance(item, ReleaseImageIn) and item.repository_id:
            repo = db.get(Repository, item.repository_id)
            if repo is None or repo.project_id != project_id:
                raise ApiError(422, "invalid", "Images must reference repositories of this project.")
    r = Release(
        project_id=project_id,
        name=(body.name or "").strip() or project.name,
        version=body.version.strip(),
        released_at=body.released_at or utcnow(),
    )
    db.add(r)
    db.flush()
    for item in body.images:
        if isinstance(item, str):
            if item.strip():
                add_image(db, r, item)
        else:
            add_image(db, r, item.ref, item.repository_id)
    audit.record(
        db,
        "release.created",
        by=principal.by,
        object_type="release",
        object_id=r.id,
        after=body.model_dump(mode="json"),
    )
    return release_out(db, r)


@router.get("/releases/{release_id}")
def get_release(release_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> ReleaseOut:
    return release_out(db, _release(db, principal, release_id))


@router.patch("/releases/{release_id}")
def update_release(release_id: uuid.UUID, body: ReleaseUpdate, principal: PrincipalDep, db: DbDep) -> ReleaseOut:
    r = _release(db, principal, release_id, "maintainer")
    data = body.model_dump(exclude_unset=True, mode="json")
    for k in ("name", "version", "is_active"):
        if data.get(k) is not None:
            setattr(r, k, data[k])
    if body.released_at:
        r.released_at = body.released_at
    audit.record(db, "release.updated", by=principal.by, object_type="release", object_id=r.id, after=data)
    return release_out(db, r)


@router.delete("/releases/{release_id}", status_code=204)
def delete_release(release_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    r = _release(db, principal, release_id, "maintainer")
    db.delete(r)
    audit.record(
        db,
        "release.deleted",
        by=principal.by,
        object_type="release",
        object_id=release_id,
        before={"name": r.name, "version": r.version},
    )
    return Response(status_code=204)


@router.post("/releases/{release_id}/images", status_code=201)
def add_release_image(release_id: uuid.UUID, body: ImageIn, principal: PrincipalDep, db: DbDep) -> ReleaseImageOut:
    r = _release(db, principal, release_id, "maintainer")
    img = add_image(db, r, body.ref)
    audit.record(
        db, "release.image_added", by=principal.by, object_type="release", object_id=r.id, after={"ref": body.ref}
    )
    return image_out(db, img)


@router.delete("/release-images/{image_id}", status_code=204)
def delete_release_image(image_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    img = _image(db, principal, image_id, "maintainer")
    db.delete(img)
    audit.record(
        db,
        "release.image_removed",
        by=principal.by,
        object_type="release",
        object_id=img.release_id,
        before={"ref": img.ref, "digest": img.digest},
    )
    return Response(status_code=204)


@router.get("/release-images/{image_id}")
def get_release_image(image_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> ReleaseImageOut:
    img = _image(db, principal, image_id)
    rel = db.get(Release, img.release_id)
    profile, _v = profiles.effective(db, rel.project_id if rel else None)
    return image_out(db, img, profile)


@router.patch("/release-images/{image_id}")
def update_image_source(
    image_id: uuid.UUID, body: ImageSourceUpdate, principal: PrincipalDep, db: DbDep
) -> ReleaseImageOut:
    """Set the repository an image is built from (null clears it; maintainers)."""
    img = _image(db, principal, image_id, "maintainer")
    rel = db.get(Release, img.release_id)
    if body.repository_id is not None:
        repo = db.get(Repository, body.repository_id)
        if repo is None or rel is None or repo.project_id != rel.project_id:
            raise ApiError(422, "invalid", "The repository must belong to the release's project.")
    before = {"repository_id": img.repository_id}
    img.repository_id = body.repository_id
    audit.record(
        db,
        "release.image_source_set",
        by=principal.by,
        object_type="release",
        object_id=img.release_id,
        before=before,
        after={"ref": img.ref, "repository_id": body.repository_id},
    )
    profile, _v = profiles.effective(db, rel.project_id if rel else None)
    return image_out(db, img, profile)


@router.get("/release-images/{image_id}/sbom")
def download_sbom(
    image_id: uuid.UUID,
    principal: PrincipalDep,
    db: DbDep,
    format: str = Query("cyclonedx", pattern="^(cyclonedx|spdx)$"),
) -> Response:
    img = _image(db, principal, image_id)
    data = img.sbom_cyclonedx_gz if format == "cyclonedx" else img.sbom_spdx_gz
    if not data:
        raise ApiError(404, "no_sbom", f"No {format} SBOM stored for this image yet.")
    doc = sbom.ungz_json(data)
    name = (img.ref.rsplit("/", 1)[-1].replace(":", "_").replace("@", "_"))[:80]
    ext = "cdx.json" if format == "cyclonedx" else "spdx.json"
    return Response(
        json.dumps(doc, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={name}.{ext}"},
    )


@router.get("/release-images/{image_id}/packages", response_model=list[PackageOut])
def image_packages(image_id: uuid.UUID, principal: PrincipalDep, db: DbDep, q: str | None = None) -> list[Package]:
    _image(db, principal, image_id)
    stmt = select(Package).where(Package.release_image_id == image_id)
    if q:
        stmt = stmt.where(Package.name.ilike(f"%{q}%"))
    return list(db.scalars(stmt.order_by(Package.name, Package.version).limit(5000)))


@router.get("/release-images/{image_id}/vulnerabilities", response_model=list[VulnerabilityOut])
def image_vulnerabilities(
    image_id: uuid.UUID, principal: PrincipalDep, db: DbDep, include_resolved: bool = False
) -> list[VulnerabilityMatch]:
    _image(db, principal, image_id)
    stmt = select(VulnerabilityMatch).where(VulnerabilityMatch.release_image_id == image_id)
    if not include_resolved:
        stmt = stmt.where(VulnerabilityMatch.resolved_at.is_(None))
    rows = list(db.scalars(stmt))
    return sorted(rows, key=lambda v: (SEVERITIES.index(v.severity), not v.kev, -(v.epss or 0), v.vuln_id))


def _vulnerability_project(db: DbDep, v: VulnerabilityMatch) -> uuid.UUID | None:
    """The project of a match: its release image's release, or its repository."""
    if v.release_image_id is not None:
        img = db.get(ReleaseImage, v.release_image_id)
        rel = db.get(Release, img.release_id) if img else None
        return rel.project_id if rel else None
    repo = db.get(Repository, v.repository_id) if v.repository_id else None
    return repo.project_id if repo else None


@router.get("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def get_vulnerability(vuln_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> VulnerabilityMatch:
    """One vulnerability match (of a release image or of a repository's source SBOM) with its VEX state."""
    v = db.get(VulnerabilityMatch, vuln_id)
    if v is None:
        raise not_found("vulnerability")
    access.check_object(db, principal, _vulnerability_project(db, v), "vulnerability")
    return v


@router.patch("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def update_vex(vuln_id: uuid.UUID, body: VexUpdate, principal: PrincipalDep, db: DbDep) -> VulnerabilityMatch:
    v = db.get(VulnerabilityMatch, vuln_id)
    if v is None:
        raise not_found("vulnerability")
    access.check_object(db, principal, _vulnerability_project(db, v), "vulnerability")
    if body.vex_status == "not_affected" and not body.justification:
        raise ApiError(422, "justification_required", "'Not affected' needs a justification.")
    before = {"vex_status": v.vex_status, "justification": v.vex_justification}
    v.vex_status, v.vex_justification, v.vex_by, v.vex_at = (
        body.vex_status,
        body.justification,
        principal.by.label,
        utcnow(),
    )
    audit.record(
        db,
        "vex.updated",
        by=principal.by,
        object_type="vulnerability",
        object_id=v.id,
        before=before,
        after={"vex_status": body.vex_status, "justification": body.justification, "cve": v.vuln_id},
    )
    db.flush()
    sources.refresh_vex(db, v)
    return v


def _release_pkgs(db: DbDep, r: Release) -> list[Package]:
    return list(
        db.scalars(
            select(Package)
            .join(ReleaseImage, ReleaseImage.id == Package.release_image_id)
            .where(ReleaseImage.release_id == r.id)
        )
    )


@router.get("/releases/{release_id}/diff")
def release_diff(release_id: uuid.UUID, against: uuid.UUID, principal: PrincipalDep, db: DbDep) -> ReleaseDiff:
    new, old = _release(db, principal, release_id), _release(db, principal, against)
    return ReleaseDiff(**sbom.diff(_release_pkgs(db, old), _release_pkgs(db, new)))


@router.get("/releases/{release_id}/vex")
def release_vex(release_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    r = _release(db, principal, release_id)
    rows = db.execute(
        select(VulnerabilityMatch, ReleaseImage)
        .join(ReleaseImage, ReleaseImage.id == VulnerabilityMatch.release_image_id)
        .where(ReleaseImage.release_id == r.id)
    ).all()
    doc = vex.document(
        f"Leuchtfeuer ({principal.by.label})", [(m, img, f"pkg:generic/{r.name}@{r.version}") for m, img in rows]
    )
    audit.record(
        db,
        "vex.exported",
        by=principal.by,
        object_type="release",
        object_id=r.id,
        after={"statements": len(doc["statements"])},
    )
    return Response(
        json.dumps(doc, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=release-{r.version}-openvex.json"},
    )


# --- cross-project search ------------------------------------------------------------------------
def _latest_default_scan_ids(db: DbDep) -> dict[uuid.UUID, uuid.UUID]:
    sub = (
        select(Scan.repository_id, func.max(Scan.created_at).label("m"))
        .where(Scan.is_default_branch.is_(True), Scan.status == "done")
        .group_by(Scan.repository_id)
        .subquery()
    )
    rows = db.execute(
        select(Scan.id, Scan.repository_id).join(
            sub, (sub.c.repository_id == Scan.repository_id) & (sub.c.m == Scan.created_at)
        )
    ).all()
    return {repo_id: scan_id for scan_id, repo_id in rows}


@router.get("/search/packages")
def search_packages(
    principal: PrincipalDep,
    db: DbDep,
    name: str = Query(min_length=1),
    version: str | None = None,
    exact: bool = False,
) -> list[SearchHit]:
    """Which projects, branches and releases contain package X (in version Y)? Answered from stored SBOMs, in the
    projects the caller sees."""
    cond = Package.name == name if exact else Package.name.ilike(f"%{name}%")
    if version:
        cond = cond & (Package.version == version)
    if (visible := access.project_condition(db, principal, Project.id)) is not None:
        cond = cond & visible
    hits: list[SearchHit] = []
    rows = db.execute(
        select(Package, ReleaseImage, Release, Project)
        .join(ReleaseImage, ReleaseImage.id == Package.release_image_id)
        .join(Release, Release.id == ReleaseImage.release_id)
        .join(Project, Project.id == Release.project_id)
        .where(cond)
        .limit(1000)
    ).all()
    for p, img, rel, proj in rows:
        hits.append(
            SearchHit(
                project_id=proj.id,
                project=proj.name,
                release_id=rel.id,
                release=f"{rel.name} {rel.version}",
                image=img.ref,
                package=p.name,
                version=p.version,
                type=p.type,
            )
        )
    latest = _latest_default_scan_ids(db)
    if latest:
        rows2 = db.execute(
            select(Package, Scan, Repository, Project)
            .join(Scan, Scan.id == Package.scan_id)
            .join(Repository, Repository.id == Scan.repository_id)
            .join(Project, Project.id == Repository.project_id)
            .where(cond, Package.scan_id.in_(list(latest.values())))
            .limit(1000)
        ).all()
        for p, scan, repo, proj in rows2:
            hits.append(
                SearchHit(
                    project_id=proj.id,
                    project=proj.name,
                    repository_id=repo.id,
                    repository=repo.path,
                    branch=scan.branch,
                    package=p.name,
                    version=p.version,
                    type=p.type,
                )
            )
    return hits


@router.get("/search/cves")
def search_cves(principal: PrincipalDep, db: DbDep, id: str = Query(min_length=3)) -> list[SearchHit]:
    """Where a vulnerability is open, in the projects the caller sees."""
    vid = id.strip().upper()
    cond = (func.upper(VulnerabilityMatch.vuln_id) == vid) | func.jsonb_exists(VulnerabilityMatch.aliases, vid)
    visible = access.project_condition(db, principal, Project.id)
    if visible is not None:
        cond = cond & visible
    hits: list[SearchHit] = []
    rows = db.execute(
        select(VulnerabilityMatch, ReleaseImage, Release, Project)
        .join(ReleaseImage, ReleaseImage.id == VulnerabilityMatch.release_image_id)
        .join(Release, Release.id == ReleaseImage.release_id)
        .join(Project, Project.id == Release.project_id)
        .where(cond, VulnerabilityMatch.resolved_at.is_(None))
    ).all()
    for v, img, rel, proj in rows:
        hits.append(
            SearchHit(
                project_id=proj.id,
                project=proj.name,
                release_id=rel.id,
                release=f"{rel.name} {rel.version}",
                image=img.ref,
                package=v.package_name,
                version=v.package_version,
                type=v.package_type,
                cve=v.vuln_id,
                severity=v.severity,
                fixed_version=v.fixed_version,
            )
        )
    # Repositories: their dependency findings (triage happens there), and matches of the daily Grype run that
    # no finding names yet because the vulnerability appeared after the last default-branch scan .
    with_findings: set[uuid.UUID] = set()
    if norm := vulnerability_id(id):
        frows = db.execute(
            select(Finding, Repository, Project)
            .join(Repository, Repository.id == Finding.repository_id)
            .join(Project, Project.id == Repository.project_id)
            .where(
                finding_vuln_condition(known_ids(db, norm)),
                *([visible] if visible is not None else []),
                Finding.category == "sca",
                Finding.on_default_branch.is_(True),
                Finding.status != "fixed",
            )
            .order_by(Project.name, Repository.path, Finding.file)
            .limit(1000)
        ).all()
        for f, repo, proj in frows:
            with_findings.add(repo.id)
            adv = advisory_for(db, f.rule_id, proj.id, repo.id) or {}
            hits.append(
                SearchHit(
                    project_id=proj.id,
                    project=proj.name,
                    repository_id=repo.id,
                    repository=repo.path,
                    branch=repo.default_branch,
                    package=adv.get("package") or "",
                    version=adv.get("version") or "",
                    cve=vulnerability_id(f.rule_id),
                    severity=f.severity,
                    fixed_version=", ".join(adv.get("fixed_versions") or []) or None,
                    finding_id=f.id,
                    file=f.file,
                    status=f.status,
                )
            )
    rows2 = db.execute(
        select(VulnerabilityMatch, Repository, Project)
        .join(Repository, Repository.id == VulnerabilityMatch.repository_id)
        .join(Project, Project.id == Repository.project_id)
        .where(cond, VulnerabilityMatch.resolved_at.is_(None))
    ).all()
    for v, repo, proj in rows2:
        if repo.id in with_findings:
            continue
        hits.append(
            SearchHit(
                project_id=proj.id,
                project=proj.name,
                repository_id=repo.id,
                repository=repo.path,
                branch=repo.default_branch,
                package=v.package_name,
                version=v.package_version,
                type=v.package_type,
                cve=v.vuln_id,
                severity=v.severity,
                fixed_version=v.fixed_version,
            )
        )
    return hits
