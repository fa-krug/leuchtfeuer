"""The problem page (what every notification links to: ``/problems/<id>``) and the inbox (filters by project, type
and state; bulk Mark fixed, Dismiss and Reopen).

An open problem's page shows its prompt with a release step (:func:`app.services.prompts.release_section`): once the
fix is released, the coding agent marks the problem fixed with a one-time token. The page shows a placeholder; the
script creates the token (``POST /problems/<id>/release-token``) when the prompt is copied, shared or downloaded. The
stored prompt (webhooks, e-mail, ``leuchtfeuer prompt``) never has this step."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import select

from app.api import events as events_api
from app.api.schemas import EventStateIn
from app.auth import access
from app.auth.deps import DbDep, Principal
from app.core.errors import ApiError
from app.models import Delivery, Event, Project, Subscription
from app.models.problems import EVENT_TYPES
from app.services import problems, prompts
from app.web.ui import UserDep, attempt, parse_uuid, redirect, render

router = APIRouter(include_in_schema=False)

#: What a closed problem's page says. A dismissed problem comes back only with a new item (services/problems.py
#: ``report``); a bug's only item is its error pattern, so a dismissed bug never comes back by itself.
CLOSED = {
    "fixed": "This problem is fixed. Leuchtfeuer raises it again if it comes back.",
    "dismissed": "This problem is dismissed. Leuchtfeuer raises it again only when a new item of it is reported.",
    "triaged": "What is left of this problem is triaged.",
}
CLOSED_BUG = {
    "dismissed": "This problem is dismissed. Leuchtfeuer does not raise this error pattern again; reopen it to be"
    " told when it occurs.",
}
DONE = {"fixed": "Marked fixed.", "dismissed": "Dismissed.", "open": "Reopened."}
#: The inbox's state filter: label per value of ``GET /api/v1/events?state=``.
INBOX_STATES = {
    "open": "Open",
    "closed": "Closed",
    "fixed": "Fixed",
    "dismissed": "Dismissed",
    "triaged": "Triaged",
    "all": "All events",
}
#: Bulk actions: the flash per state.
BULK_DONE = {"fixed": "marked fixed", "dismissed": "dismissed", "open": "reopened"}


def visible_projects(db: DbDep, principal: Principal) -> list[tuple[uuid.UUID, str]]:
    """The projects the user sees, by name (for filters)."""
    q = select(Project.id, Project.name).order_by(Project.name)
    if (visible := access.project_condition(db, principal, Project.id)) is not None:
        q = q.where(visible)
    return [(pid, name) for pid, name in db.execute(q)]


@router.get("/problems/{problem_id}")
def problem_page(request: Request, db: DbDep, principal: UserDep, problem_id: uuid.UUID) -> Response:
    event, problem = events_api.load_problem(db, principal, problem_id)
    base = problems.base_url(db, request)
    detail = events_api.event_detail(db, event, problem, base)
    release_prompt = (
        prompts.with_release(detail.prompt, prompts.release_section(base, problem.id))
        if problem.state == "open"
        else None
    )
    history = list(db.scalars(select(Event).where(Event.problem_id == problem.id).order_by(Event.created_at.desc())))
    deliveries: dict[uuid.UUID, list[tuple[Delivery, str]]] = {}
    if principal.is_admin:
        for d, name in db.execute(
            select(Delivery, Subscription.name)
            .join(Subscription, Subscription.id == Delivery.subscription_id)
            .where(Delivery.event_id.in_([e.id for e in history]))
            .order_by(Delivery.created_at)
        ):
            deliveries.setdefault(d.event_id, []).append((d, name))
    return render(
        request,
        "problem.html",
        principal,
        section="inbox",
        event=detail,
        problem=problem,
        history=history,
        deliveries=deliveries,
        closed_note=(CLOSED_BUG if problem.type == "bug" else {}).get(problem.state)
        or CLOSED.get(problem.state, f"This problem is {problem.state}."),
        release_prompt=release_prompt,
        placeholder=prompts.TOKEN_PLACEHOLDER,
    )


@router.post("/problems/{problem_id}/release-token")
def release_token(request: Request, db: DbDep, principal: UserDep, problem_id: uuid.UUID) -> Response:
    """A one-time release token for the prompt's release step (the page's script asks for it, with the session's CSRF
    token in ``X-CSRF-Token``): ``{"token", "expires_at"}``, through ``POST /api/v1/problems/{id}/release-tokens``.
    Errors answer as JSON ``{"detail", "code"}`` with their status."""
    headers = {"Cache-Control": "no-store"}
    try:
        out = events_api.create_release_token(problem_id, principal, db, request)
    except ApiError as exc:
        db.rollback()
        return JSONResponse({"detail": exc.detail, "code": exc.code}, status_code=exc.status_code, headers=headers)
    return JSONResponse({"token": out.token, "expires_at": out.expires_at.isoformat()}, headers=headers)


@router.post("/problems/{problem_id}/state")
def set_state(
    request: Request,
    db: DbDep,
    principal: UserDep,
    problem_id: uuid.UUID,
    state: Annotated[str, Form(pattern="^(fixed|dismissed|open)$")],
    reason: Annotated[str, Form(max_length=500)] = "",
) -> Response:
    """Fixed, Dismiss or Reopen; audited like ``POST /api/v1/problems/{id}/state``."""
    event, problem = events_api.load_problem(db, principal, problem_id)
    body = EventStateIn(state=state, reason=reason.strip())  # type: ignore[arg-type]
    _, error = attempt(db, lambda: events_api.change_state(db, principal, event, problem, body))
    return redirect(request, f"/problems/{problem_id}", ok=None if error else DONE[state], error=error)


@router.get("/inbox")
def inbox(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project: Annotated[str, Query(max_length=40)] = "",
    type: Annotated[str, Query(max_length=40)] = "",
    state: Annotated[str, Query(max_length=20)] = "open",
    page: Annotated[int, Query(ge=1, le=10000)] = 1,
) -> Response:
    project_id = parse_uuid(project)
    types = [type] if type in EVENT_TYPES else None
    state = state if state in INBOX_STATES else "open"
    events = events_api.list_events(
        principal,
        db,
        request,
        project_id=project_id,
        type=types,
        state=state,  # type: ignore[arg-type]
        page=page,
        page_size=50,
    )
    filters = (
        ("project", project_id or ""),
        ("type", type if types else ""),
        ("state", "" if state == "open" else state),
    )
    query = "&".join(f"{k}={v}" for k, v in filters if v)

    def url(n: int) -> str:
        return "/inbox?" + (query + "&" if query else "") + f"page={n}"

    return render(
        request,
        "inbox.html",
        principal,
        section="inbox",
        events=events,
        projects=visible_projects(db, principal),
        event_types=EVENT_TYPES,
        project_id=project_id,
        type=type if types else "",
        state=state,
        states=INBOX_STATES,
        here=url(page),
        prev_url=url(page - 1) if page > 1 else None,
        next_url=url(page + 1) if page * 50 < events.total else None,
    )


def _inbox_back(back: str) -> str:
    """Back to the inbox page the form came from (only an inbox URL of this server)."""
    return back if back.startswith("/inbox") and "//" not in back and "\\" not in back else "/inbox"


@router.post("/inbox/state")
def set_states(
    request: Request,
    db: DbDep,
    principal: UserDep,
    state: Annotated[str, Form(pattern="^(fixed|dismissed|open)$")],
    problem_ids: Annotated[list[str] | None, Form()] = None,
    back: Annotated[str, Form(max_length=500)] = "/inbox",
) -> Response:
    """Mark fixed, dismiss or reopen the ticked problems: per problem the access check and the audited state change
    of ``POST /api/v1/problems/{id}/state``; problems the user does not see are skipped. One flash with the count."""
    to = _inbox_back(back)
    ids = list(dict.fromkeys(pid for pid in (parse_uuid(v) for v in (problem_ids or [])[:200]) if pid))
    if not ids:
        return redirect(request, to, error="Tick at least one problem.")
    changed = skipped = 0
    body = EventStateIn(state=state)  # type: ignore[arg-type]
    for problem_id in ids:
        try:
            event, problem = events_api.load_problem(db, principal, problem_id)
        except ApiError:
            skipped += 1
            continue
        if problem.state == state:
            continue
        events_api.change_state(db, principal, event, problem, body)
        changed += 1
    noun = "problem" if changed == 1 else "problems"
    text = f"{changed} {noun} {BULK_DONE[state]}."
    if skipped:
        text += f" {skipped} not found."
    return redirect(request, to, ok=text)
