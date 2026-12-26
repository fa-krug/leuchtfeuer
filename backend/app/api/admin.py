"""Administration: the settings areas ``scanners`` and ``schedules``, the test mail, the global measurement profile,
the audit log, scheduled jobs and the server's state. (The instance settings: :mod:`app.api.settings`.)"""

from __future__ import annotations

import csv
import io
import json
import smtplib
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Query, Response
from sqlalchemy import func, or_, select, text

from app import __version__
from app.api.schemas import (
    AuditFacets,
    AuditOut,
    CatalogOut,
    PackOut,
    Page,
    ProfileIn,
    ProfileOut,
    ProfileVersionOut,
    ScheduleName,
    ScheduleRunOut,
    SystemInfo,
    TestMailIn,
    TestResult,
    ToolOut,
    WorkerInfo,
)
from app.auth.deps import AdminDep, DbDep, PrincipalDep
from app.core.catalog import CATEGORIES, KPIS, catalog_version, load_catalog
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.models import AuditEvent, Job, ProfileVersion
from app.services import audit, instance_settings, notifications, profiles, settings_store
from app.workers.queue import enqueue
from app.workers.runner import worker_alive

router = APIRouter(tags=["admin"])


# --- settings -----------------------------------------------------------------------------------
@router.get("/admin/settings/{area}")
def get_settings_area(area: str, _: AdminDep, db: DbDep) -> dict[str, Any]:
    if area not in settings_store.AREAS:
        raise not_found("settings area")
    return settings_store.get_public(db, area)


@router.put("/admin/settings/{area}")
def put_settings_area(area: str, body: dict[str, Any], admin: AdminDep, db: DbDep) -> dict[str, Any]:
    if area not in settings_store.AREAS:
        raise not_found("settings area")
    _validate_area(area, body)
    before = settings_store.redact_for_audit(area, settings_store.get_public(db, area))
    out = settings_store.update(db, area, body, admin.by.label)
    audit.record(
        db,
        "settings.updated",
        by=admin.by,
        object_type="settings",
        object_id=area,
        before=before,
        after=settings_store.redact_for_audit(area, body),
    )
    return out


def _validate_area(area: str, body: dict[str, Any]) -> None:
    if area == "schedules" and "daily_time" in body:
        try:
            hh, mm = (int(x) for x in str(body["daily_time"]).split(":"))
            assert 0 <= hh < 24 and 0 <= mm < 60
        except (ValueError, AssertionError) as exc:
            raise ApiError(422, "invalid", "daily_time must be HH:MM (UTC)") from exc
    if area == "schedules" and "retention_days" in body:
        days = body["retention_days"]
        if isinstance(days, bool) or not isinstance(days, int) or days < 30:
            raise ApiError(422, "invalid", "retention_days must be an integer of at least 30")
    if area == "scanners":
        for t in body.get("custom_tools") or []:
            if t.get("category") not in CATEGORIES or t.get("kpi") not in KPIS or not t.get("id"):
                raise ApiError(422, "invalid", "custom tools need id, a valid category and kpi")


@router.post("/admin/notifications/test-mail")
def test_mail(body: TestMailIn, admin: AdminDep, db: DbDep) -> TestResult:
    """Send a test mail through the SMTP server of the instance settings (``/api/v1/settings``)."""
    try:
        ok = notifications.send_mail(
            instance_settings.load(db), [body.to], "[Leuchtfeuer] Test mail", "The SMTP settings work."
        )
    except (OSError, smtplib.SMTPException) as exc:
        return TestResult(ok=False, detail=str(exc)[:500])
    audit.record(db, "notifications.test_mail", by=admin.by, after={"sent": ok})
    return TestResult(ok=ok, detail="Test mail sent." if ok else "No SMTP host is configured (setting smtp_host).")


#: The schedules an admin can run now, and the job each one queues.
_SCHEDULE_JOBS: dict[str, str] = {
    "kpi_snapshots": "kpi_snapshots",
    "risk_expiry": "risk_expiry",
    "retention": "retention",
    "bugs_quiet": "bugs_quiet",
}


@router.post("/admin/schedules/{schedule}/run", status_code=202)
def run_schedule(schedule: ScheduleName, admin: AdminDep, db: DbDep) -> ScheduleRunOut:
    """Queue a daily job now instead of waiting for its time. One already queued or running is not queued twice."""
    kind, today = _SCHEDULE_JOBS[schedule], utcnow().date().isoformat()
    # The scheduled run's key: one of today's runs still queued or running is the same run.
    job_id = enqueue(db, kind, {"day": today, "manual": True}, dedupe_key=f"{kind}:{today}", priority=300)
    audit.record(
        db,
        "schedule.run",
        by=admin.by,
        object_type="schedule",
        object_id=schedule,
        after={"queued": job_id is not None},
    )
    return ScheduleRunOut(schedule=schedule, queued=job_id is not None)


# --- audit ---------------------------------------------------------------------------------------
def _audit_query(
    actor: str | None,
    action: str | None,
    object_type: str | None,
    since: datetime | None,
    until: datetime | None,
):  # type: ignore[no-untyped-def]
    q = select(AuditEvent)
    if actor:
        q = q.where(or_(AuditEvent.token_name.ilike(f"%{actor}%"), AuditEvent.actor.ilike(f"%{actor}%")))
    if action:
        q = q.where(AuditEvent.action.ilike(f"{action}%"))
    if object_type:
        q = q.where(AuditEvent.object_type == object_type)
    if since:
        q = q.where(AuditEvent.at >= since)
    if until:
        q = q.where(AuditEvent.at <= until)
    return q


@router.get("/admin/audit")
def list_audit(
    _: AdminDep,
    db: DbDep,
    actor: str | None = None,
    action: str | None = None,
    object_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
) -> Page[AuditOut]:
    q = _audit_query(actor, action, object_type, since, until)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(AuditEvent.id.desc()).offset((page - 1) * page_size).limit(page_size))
    return Page[AuditOut](items=[AuditOut.model_validate(r) for r in rows], total=total, page=page, page_size=page_size)


@router.get("/admin/audit/facets")
def audit_facets(_: AdminDep, db: DbDep) -> AuditFacets:
    def distinct(col):  # type: ignore[no-untyped-def]
        return [v for v in db.scalars(select(col).where(col.is_not(None)).distinct().order_by(col)) if v]

    return AuditFacets(
        actions=distinct(AuditEvent.action),
        object_types=distinct(AuditEvent.object_type),
        tokens=distinct(AuditEvent.token_name),
        actors=distinct(AuditEvent.actor),
    )


@router.get("/admin/audit/export")
def export_audit(
    admin: AdminDep,
    db: DbDep,
    format: str = Query("csv", pattern="^(csv|json)$"),
    actor: str | None = None,
    action: str | None = None,
    object_type: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Response:
    rows = list(db.scalars(_audit_query(actor, action, object_type, since, until).order_by(AuditEvent.id)))
    audit.record(db, "audit.exported", by=admin.by, after={"format": format, "rows": len(rows)})
    data = [AuditOut.model_validate(r).model_dump(mode="json") for r in rows]
    if format == "json":
        return Response(
            json.dumps(data, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=leuchtfeuer-audit.json"},
        )
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "at", "token_name", "actor", "action", "object_type", "object_id", "ip", "before", "after"])
    for d in data:
        w.writerow(
            [
                d["id"],
                d["at"],
                d["token_name"],
                d["actor"],
                d["action"],
                d["object_type"],
                d["object_id"],
                d["ip"],
                json.dumps(d["before"]),
                json.dumps(d["after"]),
            ]
        )
    return Response(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=leuchtfeuer-audit.csv"},
    )


# --- system ------------------------------------------------------------------------------------
@router.get("/system/info")
def system_info(_: PrincipalDep, db: DbDep) -> SystemInfo:
    alive, last = worker_alive(db)
    try:
        rev = db.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception:  # noqa: BLE001
        rev = None
    jobs = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all())  # type: ignore[arg-type]
    return SystemInfo(
        version=__version__,
        catalog_version=catalog_version(),
        db="ok",
        migrations=rev,
        worker=WorkerInfo(alive=alive, last_heartbeat=last),
        jobs={str(k): int(v) for k, v in jobs.items()},
        backup_hints=[
            "All state lives in PostgreSQL: back it up with `pg_dump -Fc leuchtfeuer > leuchtfeuer.dump` (daily).",
            "Keep LEUCHTFEUER_SECRET_KEY in your secret store: without it stored secrets cannot be decrypted"
            " and tokens no longer match.",
            "Restore with `pg_restore -d leuchtfeuer leuchtfeuer.dump`, then start the app; migrations run on start.",
            "The audit log is append-only; export it regularly (GET /api/v1/admin/audit/export).",
        ],
    )


# --- catalog & global profile ---------------------------------------------------------------------
@router.get("/catalog/tools")
def catalog(_: PrincipalDep, db: DbDep) -> CatalogOut:
    cat = load_catalog()
    plain = {
        "id",
        "name",
        "category",
        "kpi",
        "languages",
        "version",
        "version_policy",
        "sarif",
        "default_enabled",
        "license",
        "homepage",
        "notes",
    }
    tools = [
        ToolOut(
            **{k: t.get(k, "") for k in plain},
            ci_image=(t.get("ci") or {}).get("image", ""),
            ci_job=(t.get("ci") or {}).get("job", ""),
            in_upload_job=bool((t.get("ci") or {}).get("upload_job")),
            ci_script=list((t.get("ci") or {}).get("script") or []),
        )
        for t in cat["tools"]
    ]
    pack_keys = ("id", "name", "description", "languages", "tools")
    packs = [PackOut(**{k: p.get(k, "") for k in pack_keys}) for p in cat.get("packs", [])]
    custom: list[str] = []
    for t in settings_store.get_internal(db, "scanners").get("custom_tools") or []:
        custom.append(t["id"])
        tools.append(
            ToolOut(
                id=t["id"],
                name=t.get("name") or t["id"],
                category=t["category"],
                kpi=t["kpi"],
                languages=["generic"],
                version="custom",
                sarif="native",
                default_enabled=True,
                notes="Generic SARIF importer",
                custom=True,
            )
        )
    if custom:
        packs.append(
            PackOut(
                id="custom",
                name="Custom SARIF imports",
                description="Reports of tools outside the catalog, configured in the settings area scanners.",
                languages=["generic"],
                tools=custom,
            )
        )
    return CatalogOut(catalog_version=cat["catalog_version"], tools=tools, packs=packs)


@router.get("/admin/profile")
def get_profile(_: PrincipalDep, db: DbDep) -> ProfileOut:
    prof = profiles.get_global(db)
    content = profiles.deep_merge(profiles.default_profile(), prof.content)
    return ProfileOut(version=prof.version, content=content, updated_at=prof.updated_at, updated_by=prof.updated_by)


@router.put("/admin/profile")
def put_profile(body: ProfileIn, admin: AdminDep, db: DbDep) -> ProfileOut:
    _validate_profile(body.content)
    prof = profiles.get_global(db)
    old_version = prof.version
    profiles.save(db, prof, body.content, admin.by.label)
    audit.record(
        db,
        "profile.updated",
        by=admin.by,
        object_type="profile",
        object_id="global",
        before={"version": old_version},
        after={"version": prof.version},
    )
    return get_profile(admin, db)


@router.get("/admin/profile/versions", response_model=list[ProfileVersionOut])
def profile_versions(_: PrincipalDep, db: DbDep) -> list[ProfileVersion]:
    prof = profiles.get_global(db)
    return list(
        db.scalars(
            select(ProfileVersion).where(ProfileVersion.profile_id == prof.id).order_by(ProfileVersion.version.desc())
        )
    )


def _validate_profile(content: dict[str, Any]) -> None:
    """The global profile, checked against the code's default (422 ``invalid_profile``)."""
    profiles.validate(content, profiles.default_profile())
