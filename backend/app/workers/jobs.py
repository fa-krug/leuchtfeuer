"""Job handlers. Each handler gets its own DB session; the runner commits on success."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.models import Finding, Job, Project, ScanArtifact, TriageDecision
from app.services import (
    audit,
    kpichanges,
    notifications,
    occurrences,
    otlp,
    problems,
    release_tokens,
    settings_store,
    sources,
    users,
)
from app.workers.queue import enqueue

log = logging.getLogger(__name__)
Handler = Callable[[Session, dict[str, Any]], dict[str, Any] | None]
HANDLERS: dict[str, Handler] = {}
#: The jobs the scheduler queues once a day (``schedules.daily_time``).
DAILY = ("risk_expiry", "retention", "kpi_snapshots", "bugs_quiet")


def handler(kind: str) -> Callable[[Handler], Handler]:
    def deco(fn: Handler) -> Handler:
        HANDLERS[kind] = fn
        return fn

    return deco


@handler("risk_expiry")
def risk_expiry(db: Session, p: dict[str, Any]) -> dict[str, Any]:
    """Accepted risks whose date has passed count again: open, with a triage decision by the scheduler, and an
    ``accepted_risk_expired`` event per repository."""
    now = utcnow()
    reopened = 0
    expired = list(
        db.scalars(
            select(Finding).where(
                Finding.status == "accepted_risk", Finding.accepted_until.is_not(None), Finding.accepted_until <= now
            )
        )
    )
    for f in expired:
        f.status = "open"
        db.add(
            TriageDecision(
                finding_id=f.id,
                status="open",
                previous_status="accepted_risk",
                justification="Accepted risk expired",
                token_name=audit.SCHEDULER.token_name,
                labels=f.labels,
            )
        )
        audit.record(
            db,
            "triage.expired",
            by=audit.SCHEDULER,
            object_type="finding",
            object_id=f.id,
            before={"status": "accepted_risk", "accepted_until": f.accepted_until, "accepted_by": f.accepted_by},
            after={"status": "open"},
        )
        reopened += 1
    db.flush()
    events = sources.on_risks_expired(db, expired)
    return {"reopened": reopened, "events": len(events)}


@handler("bugs_quiet")
def bugs_quiet(db: Session, p: dict[str, Any]) -> dict[str, Any]:
    """Bug patterns not seen for a day since their service's new version, or for a week, count as fixed (a new
    occurrence raises them again); plain error patterns that left the 24-hour window are forgotten."""
    return {"fixed": otlp.quiet(db)}


@handler("retention")
def retention(db: Session, p: dict[str, Any]) -> dict[str, Any]:
    days = int(settings_store.get_internal(db, "schedules").get("retention_days", 365))
    cutoff = utcnow() - timedelta(days=days)
    # Keep scan rows (hashes, tool and DB versions are audit evidence); drop large blobs.
    res = db.execute(
        update(ScanArtifact)
        .where(ScanArtifact.created_at < cutoff, ScanArtifact.content_gz.is_not(None))
        .values(content_gz=None)
    )
    jobs = db.execute(delete(Job).where(Job.finished_at < utcnow() - timedelta(days=30)))
    out = {
        "artifacts_pruned": res.rowcount,
        "jobs_deleted": jobs.rowcount,
        "sessions_deleted": users.purge_sessions(db),
        "release_tokens_deleted": release_tokens.purge_expired(db),
    }
    # Occurrences of findings fixed more than a month ago (their span stays for baselines).
    pruned = occurrences.prune_fixed(db)
    if pruned["findings"]:
        audit.record(
            db,
            "retention.occurrences_pruned",
            by=audit.SCHEDULER,
            object_type="finding",
            after={**pruned, "fixed_before_days": occurrences.KEEP_FIXED.days},
        )
    return {**out, "fixed_findings_pruned": pruned["findings"], "occurrences_deleted": pruned["occurrences"]}


@handler("kpi_snapshots")
def kpi_snapshots(db: Session, p: dict[str, Any]) -> dict[str, Any]:
    """Daily: every project's KPI snapshot is refreshed by the KPI lane, which also writes the day's history
    point (on days without a change, too)."""
    kpichanges.request(db, kpichanges.Changes(everything=True))
    return {"projects": db.scalar(select(func.count()).select_from(Project)) or 0}


@handler(problems.DELIVERY_JOB)
def deliver_notification(db: Session, p: dict[str, Any]) -> dict[str, Any]:
    """One event to one subscription (webhook or e-mail); a failure is retried by the queue."""
    return notifications.deliver(db, p)


def enqueue_daily(db: Session) -> None:
    today = utcnow().date().isoformat()
    for kind in DAILY:
        enqueue(db, kind, {"day": today}, dedupe_key=f"{kind}:{today}", priority=300)
