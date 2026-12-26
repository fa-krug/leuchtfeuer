"""The five top-level KPIs with grades A to E and their daily trend.

Every KPI of a repository reads its latest finished default-branch scan and its open, unsuppressed findings on
the default branch. Dynamic findings (``DYNAMIC_CATEGORIES``) are on their staging target instead: they count
for the project's security once it has a finished staging scan (``dynamic_kpi``), next to its repositories'
static findings. A project's grade is the worst of its parts.
"""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.catalog import DYNAMIC_CATEGORIES, KPI_LABELS, KPIS, SEVERITIES, worst
from app.core.db import utcnow
from app.models import (
    Finding,
    KpiSnapshot,
    Package,
    Project,
    Release,
    ReleaseImage,
    Repository,
    Scan,
    VulnerabilityMatch,
)
from app.models.findings import OPEN_STATUSES
from app.services import advisories, profiles, sbom

GRADES = ["A", "B", "C", "D", "E"]
WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


def worst_grade(grades: list[str | None]) -> str | None:
    real = [g for g in grades if g]
    return max(real, key=GRADES.index) if real else None


def grade_by_severity(thresholds: dict[str, str], worst_sev: str | None) -> str:
    if worst_sev is None or worst_sev == "info":
        return "A"
    # thresholds: grade -> minimum severity that triggers it; pick the worst triggered grade.
    triggered = [g for g, sev in thresholds.items() if SEVERITIES.index(worst_sev) <= SEVERITIES.index(sev)]
    return worst_grade(triggered) or "A"


def grade_by_max(thresholds: dict[str, float], value: float) -> str:
    for g in ["A", "B", "C", "D"]:
        if value <= float(thresholds.get(g, float("inf"))):
            return g
    return "E"


def grade_by_min(thresholds: dict[str, float], value: float) -> str:
    for g in ["A", "B", "C", "D"]:
        if value >= float(thresholds.get(g, 0)):
            return g
    return "E"


def latest_default_scan(db: Session, repo_id: uuid.UUID) -> Scan | None:
    return db.scalar(
        select(Scan)
        .where(Scan.repository_id == repo_id, Scan.is_default_branch.is_(True), Scan.status == "done")
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


def _counts(items: list[str]) -> dict[str, int]:
    return {s: items.count(s) for s in SEVERITIES}


def open_vulns_for_images(db: Session, image_ids: list[uuid.UUID]) -> list[VulnerabilityMatch]:
    if not image_ids:
        return []
    return list(
        db.scalars(
            select(VulnerabilityMatch).where(
                VulnerabilityMatch.release_image_id.in_(image_ids),
                VulnerabilityMatch.resolved_at.is_(None),
                VulnerabilityMatch.vex_status.notin_(["not_affected", "fixed"]),
            )
        )
    )


def repository_kpis(db: Session, repo: Repository, profile: dict[str, Any] | None = None) -> dict[str, Any]:
    if profile is None:
        profile, _ = profiles.effective(db, repo.project_id)
    th = profile["thresholds"]
    scan = latest_default_scan(db, repo.id)
    if scan is None:
        return {k: {"grade": None, "value": None, "counts": _counts([]), "label": KPI_LABELS[k]} for k in KPIS}

    # Count in the database: only KPI and severity matter here, and loading the open findings as
    # rows (message, snippet, properties) costs memory and time per finding on every KPI request.
    by_kpi: dict[str, list[str]] = {k: [] for k in KPIS}
    for kpi, severity, n in db.execute(
        select(Finding.kpi, Finding.severity, func.count())
        .where(
            Finding.repository_id == repo.id,
            Finding.on_default_branch.is_(True),
            Finding.status.in_(OPEN_STATUSES),
            Finding.suppressed.is_(False),
            Finding.category.notin_(DYNAMIC_CATEGORIES),  # counted by dynamic_kpi
        )
        .group_by(Finding.kpi, Finding.severity)
    ):
        by_kpi.setdefault(kpi, []).extend([severity] * n)

    out: dict[str, Any] = {}

    sec = by_kpi["security"]
    out["security"] = {
        "grade": grade_by_severity(th["security"], worst(sec)),
        "value": len(sec),
        "counts": _counts(sec),
    }

    rel = list(by_kpi["reliability"])
    failed_tests = int((scan.summary or {}).get("tests", {}).get("failed", 0))
    rel_with_tests = rel + ["high"] * failed_tests
    out["reliability"] = {
        "grade": grade_by_severity(th["reliability"], worst(rel_with_tests)),
        "value": len(rel) + failed_tests,
        "counts": _counts(rel_with_tests),
        "failed_tests": failed_tests,
    }

    mnt = by_kpi["maintainability"]
    loc = max(int((scan.stats or {}).get("loc") or 1000), 1)
    density = round(sum(WEIGHTS.get(s, 0) for s in mnt) * 1000 / loc, 2)
    out["maintainability"] = {
        "grade": grade_by_max(th["maintainability"], density),
        "value": density,
        "counts": _counts(mnt),
        "loc": loc,
    }

    cov = scan.coverage_overall
    out["coverage"] = {
        "grade": grade_by_min(th["coverage"], cov) if cov is not None else None,
        "value": cov,
        "counts": _counts([]),
        "changed_lines": scan.coverage_changed,
    }

    # Supply chain on repository level: license violations and dependencies with a fix available
    # (from the default-branch SBOM, counted once at ingest, and the daily Grype match, unless their finding was
    # triaged away). A scan without a readable SBOM has no violations.
    lic = int((scan.summary or {}).get("license_violations") or 0)
    # A dependency finding of the same vulnerability decides through its triage.
    outdated = [m for m in advisories.repository_matches(db, repo.id, fixable_only=True) if m.counts]
    sc = ["high"] * lic + ["low"] * len(outdated)
    out["supply_chain"] = {
        "grade": grade_by_severity(th["supply_chain"], worst(sc)),
        "value": len(sc),
        "counts": _counts(sc),
        "license_violations": lic,
        "outdated_dependencies": len(outdated),
    }
    for k in KPIS:
        out[k]["label"] = KPI_LABELS[k]
    return out


def finding_counts(db: Session, repo_ids: list[uuid.UUID]) -> dict[str, dict[str, int]]:
    """The open findings of the repositories on their reference (not suppressed, not triaged away) by severity:
    ``open`` (all), ``new`` (not legacy) and ``legacy``."""
    out = {key: dict.fromkeys(SEVERITIES, 0) for key in ("open", "new", "legacy")}
    if not repo_ids:
        return out
    for severity, legacy, n in db.execute(
        select(Finding.severity, Finding.is_legacy, func.count())
        .where(
            Finding.repository_id.in_(repo_ids),
            Finding.on_default_branch.is_(True),
            Finding.status.in_(OPEN_STATUSES),
            Finding.suppressed.is_(False),
        )
        .group_by(Finding.severity, Finding.is_legacy)
    ):
        if severity not in out["open"]:
            continue
        out["open"][severity] += n
        out["legacy" if legacy else "new"][severity] += n
    return out


def dynamic_kpi(db: Session, repo_ids: list[uuid.UUID], profile: dict[str, Any]) -> dict[str, Any] | None:
    """The security of the running application: the open dynamic findings on the repositories' staging targets,
    graded like the security KPI; None before the first finished staging scan."""
    if not repo_ids:
        return None
    scanned = db.scalar(
        select(Scan.id).where(Scan.repository_id.in_(repo_ids), Scan.kind == "staging", Scan.status == "done").limit(1)
    )
    if scanned is None:
        return None
    severities: list[str] = []
    for severity, n in db.execute(
        select(Finding.severity, func.count())
        .where(
            Finding.repository_id.in_(repo_ids),
            Finding.category.in_(DYNAMIC_CATEGORIES),
            Finding.on_default_branch.is_(True),
            Finding.status.in_(OPEN_STATUSES),
            Finding.suppressed.is_(False),
        )
        .group_by(Finding.severity)
    ):
        severities.extend([severity] * n)
    return {
        "grade": grade_by_severity(profile["thresholds"]["security"], worst(severities)),
        "value": len(severities),
        "counts": _counts(severities),
    }


def release_kpi(db: Session, release: Release, profile: dict[str, Any]) -> dict[str, Any]:
    images = list(db.scalars(select(ReleaseImage).where(ReleaseImage.release_id == release.id)))
    vulns = open_vulns_for_images(db, [i.id for i in images])
    pkgs = (
        list(db.scalars(select(Package).where(Package.release_image_id.in_([i.id for i in images])))) if images else []
    )
    lic = sbom.license_violations(pkgs, profile["licenses"]["allow"], profile["licenses"]["deny"])
    sevs = [v.severity for v in vulns] + ["high"] * len(lic)
    return {
        # Only images with an SBOM say anything; a release whose images all failed (or are still
        # pending) has no data rather than a clean "A".
        "grade": grade_by_severity(profile["thresholds"]["supply_chain"], worst(sevs))
        if any(i.sbom_cyclonedx_gz is not None for i in images)
        else None,
        "value": len(sevs),
        "counts": _counts(sevs),
        "cves": len(vulns),
        "license_violations": len(lic),
    }


def project_kpis(db: Session, project: Project) -> dict[str, Any]:
    profile, _ = profiles.effective(db, project.id)
    repos = list(db.scalars(select(Repository).where(Repository.project_id == project.id)))
    per_repo = {r.id: repository_kpis(db, r, profile) for r in repos}
    releases = list(db.scalars(select(Release).where(Release.project_id == project.id, Release.is_active.is_(True))))
    per_release = {r.id: release_kpi(db, r, profile) for r in releases}
    dynamic = dynamic_kpi(db, list(per_repo), profile)
    out: dict[str, Any] = {}
    for k in KPIS:
        vals = [v[k] for v in per_repo.values()]
        if k == "supply_chain":
            vals += list(per_release.values())
        if k == "security" and dynamic is not None:
            vals.append(dynamic)
        grades = [v["grade"] for v in vals]
        numbers = [v["value"] for v in vals if v["value"] is not None]
        if k in {"coverage", "maintainability"}:
            value = round(sum(numbers) / len(numbers), 2) if numbers else None
        else:
            value = sum(numbers) if numbers else None
        counts = {s: sum(v["counts"].get(s, 0) for v in vals) for s in SEVERITIES}
        out[k] = {
            "key": k,
            "label": KPI_LABELS[k],
            "grade": worst_grade(grades),
            "value": value,
            "counts": counts,
        }
    return {
        "kpis": out,
        "per_repo": per_repo,
        "per_release": per_release,
        "dynamic": dynamic,
        "findings": finding_counts(db, list(per_repo)),
    }


def _upsert_snapshot(db: Session, project_id: uuid.UUID, scope: str, day: date, kpi: str, grade: Any, value: Any):
    stmt = pg_insert(KpiSnapshot).values(
        id=uuid.uuid4(), project_id=project_id, scope_key=scope, day=day, kpi=kpi, grade=grade, value=value
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=["project_id", "scope_key", "day", "kpi"], set_={"grade": grade, "value": value}
    )
    db.execute(stmt)


def write_history(db: Session, project_id: uuid.UUID, data: dict[str, Any]) -> None:
    """Today's point of the KPI history (``project_kpis`` output); a later one of the same day replaces it."""
    today = utcnow().date()
    for k, v in data["kpis"].items():
        _upsert_snapshot(db, project_id, "project", today, k, v["grade"], v["value"])
    for repo_id, kp in data["per_repo"].items():
        for k, v in kp.items():
            _upsert_snapshot(db, project_id, str(repo_id), today, k, v["grade"], v["value"])


def trend(
    db: Session, project_id: uuid.UUID, scope: str = "project", days: int = 90
) -> dict[str, list[dict[str, Any]]]:
    since = utcnow().date() - timedelta(days=days)
    rows = db.scalars(
        select(KpiSnapshot)
        .where(KpiSnapshot.project_id == project_id, KpiSnapshot.scope_key == scope, KpiSnapshot.day >= since)
        .order_by(KpiSnapshot.day)
    )
    out: dict[str, list[dict[str, Any]]] = {k: [] for k in KPIS}
    for r in rows:
        out.setdefault(r.kpi, []).append({"date": r.day.isoformat(), "grade": r.grade, "value": r.value})
    return out


def trend_to_now(
    db: Session, project_id: uuid.UUID, current: dict[str, dict[str, Any]], days: int = 90
) -> dict[str, list[dict[str, Any]]]:
    """The project's KPI history ending with ``current`` (its ``kpis``) as today's point."""
    out = trend(db, project_id, "project", days)
    today = utcnow().date().isoformat()
    for k, v in current.items():
        points = out.setdefault(k, [])
        if points and points[-1]["date"] == today:
            points.pop()
        points.append({"date": today, "grade": v["grade"], "value": v["value"]})
    return out
