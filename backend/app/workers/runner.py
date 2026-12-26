"""The ``worker`` process: claims jobs, runs the scheduler and writes a heartbeat."""

from __future__ import annotations

import logging
import os
import signal
import socket
import threading
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app import __version__
from app.core.db import session_scope, utcnow
from app.models import SchedulerState, WorkerHeartbeat
from app.services import kpistate, settings_store
from app.workers import queue
from app.workers.jobs import HANDLERS, enqueue_daily

log = logging.getLogger("leuchtfeuer.worker")
STOP = threading.Event()


def run_job_once(worker_id: str) -> bool:
    db = session_scope()
    try:
        job = queue.claim(db, worker_id)
        if job is None:
            return False
        fn = HANDLERS.get(job.kind)
        if fn is None:
            queue.fail(db, job, RuntimeError(f"unknown job kind {job.kind}"))
            return True
        log.info("job %s %s started", job.id, job.kind)
        alive = _keep_alive(job.id, worker_id)
        try:
            result = fn(db, dict(job.payload or {}))
            db.flush()
            queue.complete(db, job, result)
            log.info("job %s %s done: %s", job.id, job.kind, result)
        except queue.RetryLater as exc:
            log.info("job %s %s waits %ss: %s", job.id, job.kind, exc.delay, exc)
            db.rollback()
            job = db.merge(job)
            queue.postpone(db, job, exc)
        except Exception as exc:
            log.exception("job %s %s failed", job.id, job.kind)
            db.rollback()
            job = db.merge(job)
            queue.fail(db, job, exc)
        finally:
            alive.set()
        return True
    finally:
        db.close()


def _keep_alive(job_id: int, worker_id: str) -> threading.Event:
    """Renew the job's lock every minute while it runs, so it is never handed to a second worker; set the returned
    event to stop."""
    done = threading.Event()

    def beat() -> None:
        while not done.wait(queue.HEARTBEAT_SECONDS):
            db = session_scope()
            try:
                queue.touch(db, job_id, worker_id)
            # leuchtfeuer:ignore ruff:BLE001 any error is logged and the next beat tries again
            except Exception:
                log.warning("heartbeat of job %s failed", job_id, exc_info=True)
            finally:
                db.close()

    threading.Thread(target=beat, name=f"job-{job_id}-heartbeat", daemon=True).start()
    return done


def _due(db: Session, key: str, every: timedelta | None = None, at: str | None = None) -> bool:
    """Atomically check and mark a schedule as run (safe with several workers)."""
    db.execute(pg_insert(SchedulerState).values(key=key).on_conflict_do_nothing())
    row = db.scalar(select(SchedulerState).where(SchedulerState.key == key).with_for_update())
    assert row is not None
    now = utcnow()
    last: datetime | None = row.last_run_at
    if at is not None:
        hh, mm = (int(x) for x in at.split(":"))
        due_time = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        due = now >= due_time and (last is None or last < due_time)
    else:
        assert every is not None
        due = last is None or now - last >= every
    if due:
        row.last_run_at = now
    db.commit()
    return due


def scheduler_tick() -> None:
    db = session_scope()
    try:
        sched = settings_store.get_internal(db, "schedules")
        if _due(db, "daily", at=str(sched.get("daily_time") or "03:00")):
            enqueue_daily(db)
        if _due(db, "requeue_stale", every=timedelta(minutes=10)):
            queue.requeue_stale(db)
        db.commit()
    finally:
        db.close()


def heartbeat(worker_id: str, threads: int) -> None:
    db = session_scope()
    try:
        stmt = pg_insert(WorkerHeartbeat).values(
            worker_id=worker_id, last_seen=utcnow(), info={"version": __version__, "threads": threads}
        )
        db.execute(stmt.on_conflict_do_update(index_elements=["worker_id"], set_={"last_seen": utcnow()}))
        db.commit()
    finally:
        db.close()


def _loop(worker_id: str) -> None:
    while not STOP.is_set():
        try:
            if not run_job_once(worker_id):
                STOP.wait(2)
        except Exception:
            log.exception("worker loop error")
            STOP.wait(5)


def _kpi_lane(worker_id: str) -> None:
    """Refreshes the projects' KPI snapshots after changes, apart from the job threads: those can all be busy
    with long jobs, and a snapshot should follow its change within seconds."""
    while not STOP.is_set():
        try:
            if not kpistate.refresh_next(worker_id):
                STOP.wait(1)
        except Exception:
            log.exception("KPI snapshot refresh failed")
            STOP.wait(5)


def main(threads: int | None = None) -> None:
    threads = threads or int(os.environ.get("LEUCHTFEUER_WORKER_THREADS", "4"))
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    log.info("worker %s starting with %d threads", worker_id, threads)
    pool = [threading.Thread(target=_loop, args=(f"{worker_id}-{i}",), daemon=True) for i in range(threads)]
    pool.append(threading.Thread(target=_kpi_lane, args=(f"{worker_id}-kpi",), name="kpi-lane", daemon=True))
    for t in pool:
        t.start()
    while not STOP.is_set():
        try:
            heartbeat(worker_id, threads)
            scheduler_tick()
        except Exception:
            log.exception("scheduler error")
        STOP.wait(30)
    for t in pool:
        t.join(timeout=60)
    log.info("worker stopped")


def worker_alive(db: Session, within_seconds: int = 120) -> tuple[bool, datetime | None]:
    last = db.scalar(select(WorkerHeartbeat.last_seen).order_by(WorkerHeartbeat.last_seen.desc()).limit(1))
    return (last is not None and utcnow() - last < timedelta(seconds=within_seconds)), last


__all__ = ["main", "run_job_once", "scheduler_tick", "worker_alive"]
