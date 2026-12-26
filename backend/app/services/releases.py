"""Releases, their images' SBOMs (uploaded from CI) and vulnerability matches against stored SBOMs.

Leuchtfeuer never pulls an image or downloads a vulnerability database: CI generates an image's SBOM
(``leuchtfeuer sbom``) and uploads it (``POST /ci/sbom``); matches arrive as Grype JSON (:func:`parse_grype`)
and are stored with :func:`upsert_matches`.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.catalog import SEVERITIES
from app.core.db import utcnow
from app.models import Package, Release, ReleaseImage, VulnerabilityMatch
from app.services import sbom as sbom_svc
from app.services.severity import cvss_to_severity


def store_image_sbom(
    db: Session, image: ReleaseImage, cdx_doc: dict[str, Any], spdx_doc: dict[str, Any] | None
) -> None:
    image.sbom_cyclonedx_gz = sbom_svc.gz_json(cdx_doc)
    image.sbom_spdx_gz = sbom_svc.gz_json(spdx_doc) if spdx_doc else None
    db.query(Package).filter(Package.release_image_id == image.id).delete()
    pkgs = sbom_svc.parse_any(cdx_doc)
    for p in pkgs:
        db.add(
            Package(
                release_image_id=image.id,
                name=p.name[:500],
                version=p.version[:200],
                type=p.type[:50],
                purl=p.purl,
                licenses=list(p.licenses),
            )
        )
    image.package_count = len(pkgs)
    image.status = "ready"
    image.last_scanned_at = utcnow()


_GRYPE_SEVERITIES: Final = {"negligible": "info"}
MAX_VULN_ID: Final = 100
MAX_ALIASES: Final = 50
MAX_FIXED: Final = 200
MAX_DESCRIPTION: Final = 2000


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _grype_text(value: Any, limit: int) -> str:
    """A string field of a Grype report, cut to ``limit``; ``""`` for anything that is not a string."""
    return value.strip()[:limit] if isinstance(value, str) else ""


def _score(value: Any, high: float) -> float | None:
    """A number between 0 and ``high``; ``None`` for anything else."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if 0 <= value <= high else None


def _cvss(vuln: dict[str, Any]) -> float | None:
    """The highest CVSS base score of a Grype vulnerability entry."""
    scores = []
    for entry in _list(vuln.get("cvss")):
        metrics = entry.get("metrics") if isinstance(entry, dict) else None
        score = _score(metrics.get("baseScore"), 10.0) if isinstance(metrics, dict) else None
        if score is not None:
            scores.append(score)
    return max(scores, default=None)


def _epss(vuln: dict[str, Any]) -> float | None:
    """The EPSS probability Grype attached to the vulnerability (the first valid entry)."""
    for entry in _list(vuln.get("epss")):
        score = _score(entry.get("epss"), 1.0) if isinstance(entry, dict) else None
        if score is not None:
            return score
    return None


def _severity(value: Any, cvss: float | None) -> str:
    """Grype's severity on Leuchtfeuer's scale; an unknown or missing one follows the CVSS score."""
    sev = value.strip().lower() if isinstance(value, str) else ""
    sev = _GRYPE_SEVERITIES.get(sev, sev)
    if sev in SEVERITIES:
        return sev
    return cvss_to_severity(cvss) if cvss is not None else "medium"


def parse_grype(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """The matches of a Grype JSON report as rows for :func:`upsert_matches`.

    ``TypeError`` when ``doc`` is not a Grype report. Matches without a vulnerability id or a package are left
    out, strings are cut to what the database stores, and the severity of a vulnerability Grype rates unknown
    follows the highest CVSS score of the vulnerability and its related ones.
    """
    if not isinstance(doc, dict):
        raise TypeError("a Grype report is a JSON object")
    matches = doc.get("matches")
    if matches is not None and not isinstance(matches, list):
        raise TypeError("Grype matches must be a list")
    out = []
    for m in _list(matches):
        if not isinstance(m, dict):
            continue
        v = m.get("vulnerability")
        a = m.get("artifact")
        if not isinstance(v, dict) or not isinstance(a, dict):
            continue
        vuln_id = _grype_text(v.get("id"), MAX_VULN_ID)
        package_name = _grype_text(a.get("name"), sbom_svc.MAX_NAME)
        if not vuln_id or not package_name:
            continue
        related = [r for r in _list(m.get("relatedVulnerabilities")) if isinstance(r, dict)]
        aliases = sorted({alias for r in related if (alias := _grype_text(r.get("id"), MAX_VULN_ID))})
        scores = [s for s in (_cvss(e) for e in [v, *related]) if s is not None]
        cvss = max(scores, default=None)
        fix = v.get("fix")
        versions = _list(fix.get("versions")) if isinstance(fix, dict) else []
        fixed = ", ".join(x.strip() for x in versions if isinstance(x, str) and x.strip())
        purl = _grype_text(a.get("purl"), sbom_svc.MAX_PURL + 1)
        out.append(
            {
                "vuln_id": vuln_id,
                "aliases": aliases[:MAX_ALIASES],
                "package_name": package_name,
                "package_version": _grype_text(a.get("version"), sbom_svc.MAX_VERSION),
                "package_type": _grype_text(a.get("type"), sbom_svc.MAX_TYPE),
                "purl": purl if purl and len(purl) <= sbom_svc.MAX_PURL else None,
                "fixed_version": fixed[:MAX_FIXED] or None,
                "severity": _severity(v.get("severity"), cvss),
                "description": _grype_text(v.get("description"), MAX_DESCRIPTION) or None,
                "epss": _epss(v),
                "kev": bool(v.get("knownExploited")),
            }
        )
    return out


def upsert_matches(
    db: Session,
    matches: list[dict[str, Any]],
    *,
    release_image_id: uuid.UUID | None = None,
    repository_id: uuid.UUID | None = None,
) -> list[VulnerabilityMatch]:
    """Store matches; returns the newly seen ones. Matches that disappeared are marked resolved."""
    scope = f"img:{release_image_id}" if release_image_id else f"repo:{repository_id}"
    now = utcnow()
    existing = {
        v.target_key: v
        for v in db.scalars(
            select(VulnerabilityMatch).where(
                VulnerabilityMatch.release_image_id == release_image_id
                if release_image_id
                else VulnerabilityMatch.repository_id == repository_id
            )
        )
    }
    seen: set[str] = set()
    new: list[VulnerabilityMatch] = []
    for m in matches:
        key = f"{scope}|{m['vuln_id']}|{m['package_name']}|{m['package_version']}|{m['package_type']}"[:300]
        if key in seen:
            continue
        seen.add(key)
        row = existing.get(key)
        if row is None:
            row = VulnerabilityMatch(
                target_key=key,
                release_image_id=release_image_id,
                repository_id=repository_id,
                first_seen_at=now,
                **m,
            )
            db.add(row)
            new.append(row)
        else:
            for k, v in m.items():
                setattr(row, k, v)
            row.resolved_at = None
        row.last_seen_at = now
    for key, row in existing.items():
        if key not in seen and row.resolved_at is None:
            row.resolved_at = now
    db.flush()
    return new


def add_image(db: Session, release: Release, ref: str, repository_id: uuid.UUID | None = None) -> ReleaseImage:
    """Add an image to a release; its SBOM arrives from CI."""
    img = ReleaseImage(release_id=release.id, ref=ref.strip(), status="pending", repository_id=repository_id)
    db.add(img)
    db.flush()
    return img


def images_for(db: Session, project_id: uuid.UUID, ref: str, digest: str | None) -> list[ReleaseImage]:
    """The project's release images an uploaded SBOM belongs to: same reference, or same digest."""
    q = (
        select(ReleaseImage)
        .join(Release, Release.id == ReleaseImage.release_id)
        .where(Release.project_id == project_id)
    )
    return [i for i in db.scalars(q) if i.ref == ref or (digest and i.digest == digest)]


def version_tags(version: str) -> list[str]:
    """Tags a version is published under: ``1.2.0`` → ``[1.2.0, v1.2.0]``, ``v1.2.0`` → ``[v1.2.0, 1.2.0]``."""
    v = version.strip()
    if v.startswith("v") and v[1:2].isdigit():
        return [v, v[1:]]
    return [v, f"v{v}"] if v[:1].isdigit() else [v]
