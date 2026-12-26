"""Job queue on PostgreSQL. Workers claim jobs with ``FOR UPDATE SKIP LOCKED``; no Redis needed."""

from __future__ import annotations

import traceback
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.models import Job

#: A running job's worker renews ``locked_at`` this often; a job whose lock is older than ``STALE_MINUTES``
#: lost its worker (crash, restart during a deploy) and goes back to the queue.
HEARTBEAT_SECONDS = 60
STALE_MINUTES = 10


class RetryLater(Exception):
    """The job cannot run now (a shared resource is busy): it goes back to the queue after ``delay`` seconds
    without counting as an attempt. Handlers raise it before they change anything they cannot redo."""

    def __init__(self, reason: str, delay: int = 120):
        super().__init__(reason)
        self.delay = delay


def enqueue(
    db: Session,
    kind: str,
    payload: dict[str, Any] | None = None,
    *,
    dedupe_key: str | None = None,
    priority: int = 100,
    run_after: datetime | None = None,
    max_attempts: int = 3,
) -> int | None:
    """Insert a job. With ``dedupe_key`` an equal queued/running job is reused (returns None then)."""
    values = {
        "kind": kind,
        "payload": payload or {},
        "dedupe_key": dedupe_key,
        "priority": priority,
        "run_after": run_after or utcnow(),
        "max_attempts": max_attempts,
        "status": "queued",
        "attempts": 0,
        "created_at": utcnow(),
    }
    stmt = pg_insert(Job).values(**values)
    if dedupe_key:
        stmt = stmt.on_conflict_do_nothing(
            index_elements=["dedupe_key"],
            index_where=text("status IN ('queued','running') AND dedupe_key IS NOT NULL"),
        )
    row = db.execute(stmt.returning(Job.id)).first()
    return row[0] if row else None


def claim(db: Session, worker_id: str, kinds: list[str] | None = None) -> Job | None:
    q = (
        select(Job)
        .where(Job.status == "queued", Job.run_after <= utcnow())
        .order_by(Job.priority, Job.id)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if kinds:
        q = q.where(Job.kind.in_(kinds))
    job = db.scalar(q)
    if job is None:
        return None
    job.status = "running"
    job.locked_by = worker_id
    job.locked_at = utcnow()
    job.attempts += 1
    db.commit()
    return job


def complete(db: Session, job: Job, result: dict[str, Any] | None = None) -> None:
    job.status = "done"
    job.result = result
    job.finished_at = utcnow()
    db.commit()


def fail(db: Session, job: Job, exc: BaseException) -> None:
    job.error = "".join(traceback.format_exception_only(type(exc), exc))[-4000:]
    if job.attempts < job.max_attempts:
        job.status = "queued"
        job.run_after = utcnow() + timedelta(seconds=30 * 2 ** (job.attempts - 1))
        job.locked_by = None
    else:
        job.status = "failed"
        job.finished_at = utcnow()
    db.commit()


def postpone(db: Session, job: Job, exc: RetryLater) -> None:
    """``RetryLater``: back to the queue after its delay; the attempt does not count."""
    job.status = "queued"
    job.run_after = utcnow() + timedelta(seconds=max(1, exc.delay))
    job.attempts = max(0, job.attempts - 1)
    job.locked_by = None
    job.error = f"waiting: {exc}"[:4000]
    db.commit()


def touch(db: Session, job_id: int, worker_id: str) -> None:
    """The heartbeat of a running job: its worker still works on it."""
    db.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == "running", Job.locked_by == worker_id)
        .values(locked_at=utcnow())
    )
    db.commit()


def requeue_stale(db: Session, older_than_minutes: int = STALE_MINUTES) -> int:
    """Jobs stuck in ``running`` whose worker stopped renewing the lock (crash, restart) go back to the queue."""
    res = db.execute(
        update(Job)
        .where(Job.status == "running", Job.locked_at < utcnow() - timedelta(minutes=older_than_minutes))
        .values(status="queued", locked_by=None)
    )
    db.commit()
    return res.rowcount or 0
