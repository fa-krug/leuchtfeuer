"""Problems and their events: raise, re-raise, resolve and notify.

A problem is recognized by its key within the project. :func:`report` is called by every source (scan uploads,
CI checks, OTLP logs, the worker) whenever it sees the problem:

* not known yet: created ``open``, an event is raised;
* ``fixed`` before: open again, an event is raised (it came back);
* ``open``, ``triaged`` or ``dismissed``: counted (``occurrences``, ``last_seen_at``, latest details); an event is
  raised (and the problem opens again) only when the report has an item the problem did not have (a new finding,
  vulnerability, package or failed job).

:func:`resolve` closes it (``fixed`` when a later upload shows it gone, ``triaged``), :func:`dismiss` lets a person
close it. Raising an event builds its texts (:mod:`app.services.prompts`) and queues one delivery per matching
subscription. A problem raised again within the notification cooldown (setting ``notify_cooldown_hours``, default 6)
of a delivery of the same problem to the same subscription is not delivered there again: the delivery is recorded as
``suppressed`` (the event is still stored and listed in the inbox). The first event of a problem always goes out.

Every problem has one stable page in the web UI, ``<public URL>/problems/<problem id>`` (:func:`problem_url`): events
and notifications link there.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from fastapi import Request
from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.models import Delivery, Event, Finding, Problem, Project, ProjectMember, Repository, Subscription, User
from app.models.findings import CLOSED_TRIAGE, OPEN_STATUSES
from app.services import instance_settings, prompts
from app.workers.queue import enqueue

#: The job that delivers one event to one subscription.
DELIVERY_JOB = "deliver_notification"
#: Attempts per delivery (the queue waits 30 s, 1, 2, 4 ... minutes in between).
DELIVERY_ATTEMPTS = 6
#: Problems whose items are findings of their repository: they are fixed when the findings are, and triaged
#: when what is left of them is triaged.
FINDING_TYPES = ("findings_new", "dast_findings", "accepted_risk_expired")
#: Items kept on a problem at most.
MAX_ITEMS = 2_000


@dataclass
class Report:
    """What a source saw: the problem's key and type, where, its items and the details its prompt is built from."""

    project_id: uuid.UUID
    type: str
    key: str
    items: list[str]
    details: dict[str, Any]
    repository_id: uuid.UUID | None = None
    branch: str | None = None
    commit: str | None = None
    count: int = 1
    extra: dict[str, Any] = field(default_factory=dict)
    #: Record the problem (open, with its items) without raising an event: the first check of a target is its
    #: baseline, so what it finds is no news.
    silent: bool = False


def problem_url(base: str, problem_id: uuid.UUID | str) -> str:
    """The problem's page in the web UI (relative when no public URL is known)."""
    return f"{base}/problems/{problem_id}"


def prompt_url(base: str, event_id: uuid.UUID | str) -> str:
    """The event's prompt in the API (``GET /api/v1/events/{id}/prompt``)."""
    return f"{base}/api/v1/events/{event_id}/prompt"


def base_url(db: Session, request: Request | None = None) -> str:
    """The public URL links are built with (:func:`instance_settings.public_url`)."""
    return instance_settings.public_url(db, request)


# --- lifecycle ------------------------------------------------------------------------------------------------
def get(db: Session, project_id: uuid.UUID, key: str) -> Problem | None:
    return db.scalar(select(Problem).where(Problem.project_id == project_id, Problem.key == key))


def report(db: Session, r: Report) -> Event | None:
    """Record that a source saw the problem ``r.key``; returns the event when one was raised."""
    now = utcnow()
    key = r.key[:300]
    items = sorted(set(r.items))[:MAX_ITEMS]
    db.flush()  # pending changes of this session first: the row is read again below
    inserted = db.execute(
        pg_insert(Problem)
        .values(
            id=uuid.uuid4(),
            project_id=r.project_id,
            repository_id=r.repository_id,
            type=r.type,
            key=key,
            state="open",
            branch=r.branch,
            commit=r.commit,
            items=items,
            details=r.details,
            occurrences=r.count,
            first_seen_at=now,
            last_seen_at=now,
        )
        .on_conflict_do_nothing(index_elements=["project_id", "key"])
        .returning(Problem.id)
    ).first()
    problem = db.scalar(
        select(Problem)
        .where(Problem.project_id == r.project_id, Problem.key == key)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    assert problem is not None
    if inserted is not None:
        return None if r.silent else _raise(db, problem)
    new_items = set(items) - set(problem.items or [])
    raise_it = problem.state == "fixed" or bool(new_items)
    problem.occurrences += r.count
    problem.last_seen_at = now
    problem.items = items
    problem.details = r.details
    problem.branch = r.branch or problem.branch
    problem.commit = r.commit or problem.commit
    problem.repository_id = r.repository_id or problem.repository_id
    if not raise_it:
        return None
    problem.state = "open"
    problem.resolved_at = problem.resolution = problem.resolved_by = None
    return None if r.silent else _raise(db, problem)


def resolve(db: Session, problem: Problem | None, *, state: str = "fixed", resolution: str, by: str = "system") -> bool:
    """Close an open (or, for ``fixed``, triaged) problem; a dismissed one stays dismissed."""
    if problem is None:
        return False
    allowed = ("open", "triaged") if state == "fixed" else ("open",)
    if problem.state not in allowed or problem.state == state:
        return False
    problem.state = state
    problem.resolved_at = utcnow()
    problem.resolution = resolution[:500]
    problem.resolved_by = by
    return True


def resolve_key(db: Session, project_id: uuid.UUID, key: str, *, state: str = "fixed", resolution: str) -> bool:
    return resolve(db, get(db, project_id, key[:300]), state=state, resolution=resolution)


def mark_fixed(db: Session, problem: Problem, *, by: str, reason: str) -> None:
    """A person marks the problem fixed (a deployed fix): it is raised again when it comes back."""
    if problem.state == "fixed":
        return
    problem.state = "fixed"
    problem.resolved_at = utcnow()
    problem.resolution = reason[:500]
    problem.resolved_by = by


def dismiss(db: Session, problem: Problem, *, by: str, reason: str) -> None:
    """A person closes the problem: it stays closed until something new about it is reported."""
    problem.state = "dismissed"
    problem.resolved_at = utcnow()
    problem.resolution = reason[:500]
    problem.resolved_by = by


def reopen(db: Session, problem: Problem, *, by: str) -> None:
    problem.state = "open"
    problem.resolved_at = problem.resolution = None
    problem.resolved_by = by


def finding_state(findings: Iterable[Finding]) -> str:
    """``open`` while one of the findings counts, else ``triaged`` when one is triaged or suppressed, else
    ``fixed`` (all fixed, closed with their branch, or gone)."""
    from app.services.ingest import is_active_triage

    decided = False
    for f in findings:
        if f.suppressed or (f.status in CLOSED_TRIAGE and is_active_triage(f)):
            decided = True
        elif f.status in OPEN_STATUSES or f.status in CLOSED_TRIAGE:
            return "open"
    return "triaged" if decided else "fixed"


def live_items(db: Session, problem: Problem | None) -> list[str]:
    """The fingerprints of a finding problem that still count (open, not suppressed, not triaged)."""
    if problem is None or problem.state not in ("open", "triaged") or not problem.items:
        return []
    from app.core.db import any_of
    from app.services.ingest import is_active_triage

    found = db.scalars(
        select(Finding).where(
            Finding.repository_id == problem.repository_id, Finding.fingerprint == any_of(problem.items)
        )
    )
    return [
        f.fingerprint
        for f in found
        if not f.suppressed and (f.status in OPEN_STATUSES or (f.status in CLOSED_TRIAGE and not is_active_triage(f)))
    ]


def refresh_findings(db: Session, repository_ids: Iterable[uuid.UUID]) -> int:
    """Re-judge the open and triaged finding problems of the repositories after their findings changed (a scan,
    a triage decision): fixed when all their findings are gone, triaged when the rest is triaged. Returns how many
    changed state."""
    from app.core.db import any_of

    ids = list(set(repository_ids))
    if not ids:
        return 0
    changed = 0
    problems = db.scalars(
        select(Problem).where(
            Problem.repository_id.in_(ids), Problem.type.in_(FINDING_TYPES), Problem.state.in_(("open", "triaged"))
        )
    )
    for p in problems:
        findings = list(
            db.scalars(
                select(Finding).where(
                    Finding.repository_id == p.repository_id, Finding.fingerprint == any_of(p.items or [])
                )
            )
        )
        state = finding_state(findings)
        if state == p.state:
            continue
        if state == "open":  # a triage decision was taken back: it counts again
            reopen(db, p, by="system")
        else:
            fixed = "the findings are fixed"
            if any(f.status == "fixed" and f.fixed_reason == "tool_disabled" for f in findings):
                fixed = "no finding is left: some were closed because their scanner is disabled, not fixed"
            resolve(db, p, state=state, resolution=fixed if state == "fixed" else "the remaining findings are triaged")
        changed += 1
    return changed


# --- events ---------------------------------------------------------------------------------------------------
def _target(db: Session, problem: Problem, event_id: uuid.UUID) -> prompts.Target:
    project = db.get(Project, problem.project_id)
    repo = db.get(Repository, problem.repository_id) if problem.repository_id else None
    return prompts.Target(
        event_id=str(event_id),
        project=project.name if project else "?",
        repository=repo.path if repo else None,
        provider=repo.provider_kind if repo else None,
        web_url=(repo.url or None) if repo else None,
        branch=problem.branch,
        commit=problem.commit,
    )


def _raise(db: Session, problem: Problem) -> Event:
    first = problem.last_event_id is None
    event_id = uuid.uuid4()
    texts = prompts.build(problem.type, _target(db, problem, event_id), problem.details or {})
    event = Event(
        id=event_id,
        problem_id=problem.id,
        project_id=problem.project_id,
        repository_id=problem.repository_id,
        type=problem.type,
        branch=problem.branch,
        commit=problem.commit,
        summary=texts.summary[:500],
        details=problem.details or {},
        prompt=texts.prompt,
        handoff=texts.handoff,
        created_at=utcnow(),
    )
    db.add(event)
    problem.last_event_id = event.id
    db.flush()
    dispatch(db, event, first=first)
    return event


def payload(db: Session, event: Event, base: str | None = None) -> dict[str, Any]:
    """The event as notifications carry it; ``url`` is its problem's page (``base``: the public URL)."""
    project = db.get(Project, event.project_id)
    repo = db.get(Repository, event.repository_id) if event.repository_id else None
    base = base_url(db) if base is None else base
    return {
        "id": str(event.id),
        "type": event.type,
        "problem_id": str(event.problem_id),
        "project": {
            "id": str(event.project_id),
            "name": project.name if project else None,
            "repository": repo.path if repo else None,
            "provider": repo.provider_kind if repo else None,
            "web_url": (repo.url or None) if repo else None,
        },
        "repository": {
            "id": str(repo.id),
            "path": repo.path,
            "provider": repo.provider_kind,
            "web_url": repo.url or None,
        }
        if repo
        else None,
        "branch": event.branch,
        "commit": event.commit,
        "summary": event.summary,
        "details": event.details,
        "prompt": event.prompt,
        "handoff": event.handoff,
        "url": problem_url(base, event.problem_id),
        "created_at": event.created_at.isoformat(),
    }


def subscribers(db: Session, event: Event) -> list[Subscription]:
    subs = db.scalars(
        select(Subscription).where(
            Subscription.enabled.is_(True),
            or_(Subscription.project_id.is_(None), Subscription.project_id == event.project_id),
        )
    )
    return [
        s
        for s in subs
        if (not s.event_types or event.type in s.event_types)
        and (s.user_id is None or personal_recipient(db, s, event.project_id))
    ]


def personal_recipient(db: Session, sub: Subscription, project_id: uuid.UUID) -> str | None:
    """Where a personal subscription's mail about an event of ``project_id`` goes: its owner's e-mail address (the
    user record's, as it is now) while the owner is enabled and sees the project (an admin, or a member); else None
    (nothing is sent)."""
    user = db.get(User, sub.user_id) if sub.user_id else None
    if user is None or user.disabled or not user.email:
        return None
    if user.is_admin:
        return user.email
    member = db.scalar(
        select(ProjectMember.role).where(ProjectMember.project_id == project_id, ProjectMember.user_id == user.id)
    )
    return user.email if member else None


def cooldown(db: Session) -> timedelta:
    """How long a problem raised again is not delivered again to a subscription that got it (0: off)."""
    return timedelta(hours=instance_settings.load(db).notify_cooldown_hours)


def _recently_delivered(db: Session, sub: Subscription, problem_id: uuid.UUID, window: timedelta) -> bool:
    return (
        db.scalar(
            select(Delivery.id)
            .where(
                Delivery.subscription_id == sub.id,
                Delivery.problem_id == problem_id,
                Delivery.state.in_(("queued", "delivered")),
                Delivery.created_at >= utcnow() - window,
            )
            .limit(1)
        )
        is not None
    )


def dispatch(db: Session, event: Event, *, first: bool = True) -> int:
    """Queue one delivery per matching subscription. A problem raised again (``first`` false) skips the
    subscriptions it was delivered to within the cooldown; those deliveries are recorded as ``suppressed``. Returns
    how many were queued."""
    window = cooldown(db)
    queued = 0
    for sub in subscribers(db, event):
        if not first and window and _recently_delivered(db, sub, event.problem_id, window):
            db.add(
                Delivery(
                    event_id=event.id,
                    problem_id=event.problem_id,
                    subscription_id=sub.id,
                    state="suppressed",
                    created_at=utcnow(),
                    finished_at=utcnow(),
                )
            )
            continue
        delivery = Delivery(
            event_id=event.id, problem_id=event.problem_id, subscription_id=sub.id, state="queued", created_at=utcnow()
        )
        db.add(delivery)
        db.flush()
        job = {
            "subscription_id": str(sub.id),
            "event_id": str(event.id),
            "delivery_id": str(delivery.id),
        }
        enqueue(db, DELIVERY_JOB, job, max_attempts=DELIVERY_ATTEMPTS)
        queued += 1
    db.flush()
    return queued
