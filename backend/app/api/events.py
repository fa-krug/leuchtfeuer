"""The inbox (events and their problems' state) and problems.

``GET /api/v1/events`` lists events for clients that cannot receive webhooks (``leuchtfeuer inbox``): by default
the latest event of every open problem of the projects the caller sees. Every event carries ``url``, its problem's
page in the web UI (``<public URL>/problems/<problem id>``); ``GET /api/v1/problems/{id}`` is that problem's latest
event, ``GET /api/v1/problems`` lists problems (by repository, branch, commit, type and state). Viewers of a project
may change a problem's state (fixed, dismissed, open again) and get a one-time release token
(``POST /api/v1/problems/{id}/release-tokens``, ``lfo_...``) that marks the problem fixed once its fix is released
(``POST /api/v1/problems/{id}/release``, with that token only).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select

from app.api.schemas import (
    DeliveryOut,
    EventDetail,
    EventOut,
    EventProject,
    EventRepository,
    EventStateIn,
    Page,
    ProblemReleaseIn,
    ProblemReleaseOut,
    ReleaseTokenOut,
)
from app.auth import access
from app.auth.deps import DbDep, Principal, PrincipalDep, ReleaseTokenDep
from app.core.db import ID_PREFIX_DESCRIPTION, ID_PREFIX_PATTERN, id_prefix_condition
from app.core.errors import not_found
from app.core.masking import mask
from app.models import Delivery, Event, Problem, Project, Repository, Subscription
from app.services import audit, problems, release_tokens

router = APIRouter(prefix="/events", tags=["events"])
problems_router = APIRouter(prefix="/problems", tags=["events"])

StateFilter = Literal["open", "fixed", "triaged", "dismissed", "closed", "all"]
#: The states ``state=closed`` lists.
CLOSED_STATES = ("fixed", "triaged", "dismissed")


def _event_out(db: DbDep, event: Event, problem: Problem, base: str, cls: type[EventOut] = EventOut) -> EventOut:
    project = db.get(Project, event.project_id)
    repo = db.get(Repository, event.repository_id) if event.repository_id else None
    data = {
        "id": event.id,
        "type": event.type,
        "project": EventProject(
            id=event.project_id,
            name=project.name if project else None,
            repository=repo.path if repo else None,
            provider=repo.provider_kind if repo else None,
            web_url=(repo.url or None) if repo else None,
        ),
        "repository": EventRepository(id=repo.id, path=repo.path, provider=repo.provider_kind, web_url=repo.url or None)
        if repo
        else None,
        "branch": event.branch,
        "commit": event.commit,
        "summary": event.summary,
        "handoff": event.handoff,
        "details": event.details or {},
        "state": problem.state,
        "latest": problem.last_event_id == event.id,
        "problem_id": problem.id,
        "occurrences": problem.occurrences,
        "first_seen_at": problem.first_seen_at,
        "last_seen_at": problem.last_seen_at,
        "resolution": problem.resolution,
        "url": problems.problem_url(base, problem.id),
        "created_at": event.created_at,
    }
    if cls is EventDetail:
        data["prompt"] = event.prompt
        data["deliveries"] = [
            DeliveryOut(
                subscription_id=d.subscription_id,
                subscription_name=name,
                state=d.state,  # type: ignore[arg-type]
                created_at=d.created_at,
                finished_at=d.finished_at,
            )
            for d, name in db.execute(
                select(Delivery, Subscription.name)
                .join(Subscription, Subscription.id == Delivery.subscription_id)
                .where(Delivery.event_id == event.id)
                .order_by(Delivery.created_at, Delivery.id)
            )
        ]
    return cls.model_validate(data)


def _load(db: DbDep, principal: Principal, event_id: uuid.UUID) -> tuple[Event, Problem]:
    event = db.get(Event, event_id)
    problem = db.get(Problem, event.problem_id) if event else None
    if event is None or problem is None:
        raise not_found("event")
    access.check_object(db, principal, event.project_id, "event")
    return event, problem


@router.get("")
def list_events(
    principal: PrincipalDep,
    db: DbDep,
    request: Request,
    project_id: uuid.UUID | None = None,
    type: Annotated[list[str] | None, Query(description="One or more event types")] = None,
    state: Annotated[
        StateFilter,
        Query(
            description="open (default): the latest event of every open problem; fixed, triaged, dismissed: of every"
            " problem in that state; closed: of every fixed, triaged or dismissed problem; all: every event"
        ),
    ] = "open",
    since: Annotated[datetime | None, Query(description="Only events created after this time")] = None,
    id_prefix: Annotated[str | None, Query(pattern=ID_PREFIX_PATTERN, description=ID_PREFIX_DESCRIPTION)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Page[EventOut]:
    """Events, newest first. Without ``state=all`` only each problem's latest event is listed. ``id_prefix``
    resolves a short id (``state=all`` finds it whatever its state)."""
    q = select(Event, Problem).join(Problem, Problem.id == Event.problem_id)
    if (visible := access.project_condition(db, principal, Event.project_id)) is not None:
        q = q.where(visible)
    if state == "closed":
        q = q.where(Problem.state.in_(CLOSED_STATES), Problem.last_event_id == Event.id)
    elif state != "all":
        q = q.where(Problem.state == state, Problem.last_event_id == Event.id)
    if project_id:
        q = q.where(Event.project_id == project_id)
    if type:
        q = q.where(Event.type.in_(type))
    if since:
        q = q.where(Event.created_at > since)
    if id_prefix:
        q = q.where(id_prefix_condition(Event.id, id_prefix))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.execute(q.order_by(Event.created_at.desc(), Event.id).offset((page - 1) * page_size).limit(page_size))
    base = problems.base_url(db, request)
    items = [_event_out(db, e, p, base) for e, p in rows]
    return Page[EventOut](items=items, total=total, page=page, page_size=page_size)


def event_detail(db: DbDep, event: Event, problem: Problem, base: str) -> EventDetail:
    out = _event_out(db, event, problem, base, EventDetail)
    assert isinstance(out, EventDetail)
    return out


@router.get("/{event_id}")
def get_event(event_id: uuid.UUID, principal: PrincipalDep, db: DbDep, request: Request) -> EventDetail:
    """One event with its prompt."""
    event, problem = _load(db, principal, event_id)
    return event_detail(db, event, problem, problems.base_url(db, request))


@router.get(
    "/{event_id}/prompt",
    response_class=PlainTextResponse,
    responses={200: {"content": {"text/markdown": {"schema": {"type": "string"}}}}},
)
def get_prompt(event_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> PlainTextResponse:
    """The event's prompt (Markdown), as ``leuchtfeuer prompt <id>`` prints it."""
    event, _problem = _load(db, principal, event_id)
    return PlainTextResponse(event.prompt, media_type="text/markdown; charset=utf-8")


def change_state(db: DbDep, principal: Principal, event: Event, problem: Problem, body: EventStateIn) -> None:
    """Set the problem's state as a person (``fixed``, ``dismissed``, ``open``), audited. The web UI's problem page
    and the inbox's bulk actions use it too."""
    before = {"state": problem.state, "resolution": problem.resolution}
    by = principal.by.label
    if body.state == "dismissed":
        problems.dismiss(db, problem, by=by, reason=body.reason or "dismissed")
    elif body.state == "fixed":
        problems.mark_fixed(db, problem, by=by, reason=body.reason or "marked fixed")
    else:
        problems.reopen(db, problem, by=by)
    audit.record(
        db,
        "problem.state_changed",
        by=principal.by,
        object_type="problem",
        object_id=problem.id,
        before=before,
        after={"state": problem.state, "resolution": problem.resolution, "event_id": str(event.id)},
    )


@router.post("/{event_id}/state")
def set_state(
    event_id: uuid.UUID, body: EventStateIn, principal: PrincipalDep, db: DbDep, request: Request
) -> EventOut:
    """Change the state of the event's problem (viewers of the project may): ``fixed`` (a fix is deployed, e.g. of a
    bug; it is raised again when it comes back), ``dismissed`` (nothing to do; it is raised again only when a new item
    is reported, a bug's error pattern never) or ``open``."""
    event, problem = _load(db, principal, event_id)
    change_state(db, principal, event, problem, body)
    return _event_out(db, event, problem, problems.base_url(db, request))


def load_problem(db: DbDep, principal: Principal, problem_id: uuid.UUID) -> tuple[Event, Problem]:
    """A problem the principal may see and its latest event (404 otherwise)."""
    problem = db.get(Problem, problem_id)
    event = db.get(Event, problem.last_event_id) if problem and problem.last_event_id else None
    if problem is None or event is None:
        raise not_found("problem")
    access.check_object(db, principal, problem.project_id, "problem")
    return event, problem


@problems_router.get("")
def list_problems(
    principal: PrincipalDep,
    db: DbDep,
    request: Request,
    project_id: uuid.UUID | None = None,
    repository_id: uuid.UUID | None = None,
    branch: Annotated[str | None, Query(max_length=255)] = None,
    commit: Annotated[
        str | None,
        Query(pattern=r"^[0-9a-fA-F]{7,64}$", description="The commit the problem was last seen at (or a prefix)"),
    ] = None,
    type: Annotated[list[str] | None, Query(description="One or more event types")] = None,
    state: Annotated[
        StateFilter,
        Query(description="open (default), fixed, triaged, dismissed; closed: fixed, triaged or dismissed; all"),
    ] = "open",
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Page[EventOut]:
    """Problems, each as its latest event (``problem_id``, ``state``, texts as last raised), most recently seen first.
    ``repository_id``, ``branch`` and ``commit`` narrow it to one repository, branch or commit."""
    q = select(Event, Problem).join(Event, Event.id == Problem.last_event_id)
    if (visible := access.project_condition(db, principal, Problem.project_id)) is not None:
        q = q.where(visible)
    if state == "closed":
        q = q.where(Problem.state.in_(CLOSED_STATES))
    elif state != "all":
        q = q.where(Problem.state == state)
    if project_id:
        q = q.where(Problem.project_id == project_id)
    if repository_id:
        q = q.where(Problem.repository_id == repository_id)
    if branch:
        q = q.where(Problem.branch == branch)
    if commit:
        sha = commit.lower()
        commit_col = func.lower(Problem.commit)
        q = q.where(commit_col == sha if len(sha) >= 40 else commit_col.startswith(sha))
    if type:
        q = q.where(Problem.type.in_(type))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.execute(
        q.order_by(Problem.last_seen_at.desc(), Problem.id).offset((page - 1) * page_size).limit(page_size)
    )
    base = problems.base_url(db, request)
    items = [_event_out(db, e, p, base) for e, p in rows]
    return Page[EventOut](items=items, total=total, page=page, page_size=page_size)


@problems_router.get("/{problem_id}")
def get_problem(problem_id: uuid.UUID, principal: PrincipalDep, db: DbDep, request: Request) -> EventDetail:
    """A problem as its latest event, with the prompt (what ``url`` in events and notifications opens)."""
    event, problem = load_problem(db, principal, problem_id)
    return event_detail(db, event, problem, problems.base_url(db, request))


@problems_router.post("/{problem_id}/state")
def set_problem_state(
    problem_id: uuid.UUID, body: EventStateIn, principal: PrincipalDep, db: DbDep, request: Request
) -> EventOut:
    """Change the problem's state, like ``POST /events/{id}/state`` for its latest event."""
    event, problem = load_problem(db, principal, problem_id)
    change_state(db, principal, event, problem, body)
    return _event_out(db, event, problem, problems.base_url(db, request))


def release_url(base: str, problem_id: uuid.UUID) -> str:
    """Where a release token is sent: ``<public URL>/api/v1/problems/<id>/release``."""
    return f"{base}/api/v1/problems/{problem_id}/release"


@problems_router.post(
    "/{problem_id}/release-tokens",
    status_code=201,
    responses={409: {"description": "The problem is not open (code problem_closed)"}},
)
def create_release_token(
    problem_id: uuid.UUID, principal: PrincipalDep, db: DbDep, request: Request
) -> ReleaseTokenOut:
    """A one-time release token (``lfo_...``) for an open problem, for whoever may change its state (viewers of the
    project may): sent to ``url``, it marks the problem fixed once its fix is released. It works once, only for this
    problem, and expires 14 days after it was created. Its value is returned only now; tokens lists never show it.
    The web UI's problem page makes one for the fix prompt's release step."""
    _event, problem = load_problem(db, principal, problem_id)
    issued = release_tokens.issue(db, problem, by=principal.by, user_id=principal.user.id if principal.user else None)
    return ReleaseTokenOut(
        token=issued.token,
        problem_id=problem.id,
        expires_at=issued.expires_at,
        url=release_url(problems.base_url(db, request), problem.id),
    )


@problems_router.post(
    "/{problem_id}/release",
    responses={401: {"description": "The token is not this problem's release token, used or expired"}},
)
def release_problem(
    problem_id: uuid.UUID, token: ReleaseTokenDep, db: DbDep, body: ProblemReleaseIn | None = None
) -> ProblemReleaseOut:
    """Mark the problem fixed after its fix was released, authenticated only by its one-time release token
    (``Authorization: Bearer lfo_...``; no session, no other token). The token is used up. A problem that a scan or
    check closed already stays as it is (200 with its state). ``reason`` becomes the resolution (default
    ``released``)."""
    reason = " ".join(mask(body.reason).split())[:500] if body and body.reason else ""
    problem = release_tokens.use(db, problem_id, token, reason=reason or None)
    return ProblemReleaseOut(problem_id=problem.id, state=problem.state, resolution=problem.resolution)
