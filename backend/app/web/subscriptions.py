"""Subscriptions in the UI: a project's (its maintainers, on the project page), the instance-wide ones (admins,
on ``/admin/notifications``) and every user's personal e-mail subscriptions (on the profile page, created by
:func:`app.web.account.create_notification`). Secrets and headers are write-only: the pages show only whether they
are set."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import Response

from app.api import subscriptions as subscriptions_api
from app.api.schemas import SubscriptionIn, SubscriptionUpdate
from app.auth.deps import DbDep, Principal
from app.core.errors import not_found
from app.models import Subscription
from app.models.problems import EVENT_TYPES
from app.web.ui import UserDep, attempt, parse_uuid, redirect

router = APIRouter(include_in_schema=False)

FORMATS = {
    "json": "JSON (Home Assistant, n8n, any receiver)",
    "github-dispatch": "GitHub repository_dispatch",
    "gitlab-trigger": "GitLab pipeline trigger",
}


def subscription_form_context() -> dict[str, Any]:
    return {"event_types": EVENT_TYPES, "formats": FORMATS}


def _back(project_id: uuid.UUID | None) -> str:
    return f"/projects/{project_id}/settings#subscriptions" if project_id else "/admin/notifications"


def _back_for(principal: Principal, s: Subscription) -> str:
    """Where a change of ``s`` returns to: the profile for one's own personal subscription, else its list."""
    if s.user_id is not None and principal.user is not None and s.user_id == principal.user.id:
        return "/profile#notifications"
    return _back(s.project_id)


def parse_headers(text: str) -> dict[str, str]:
    """``Name: value`` per line."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise ValueError(f"Write each header as Name: value ({line.strip()[:40]})")
        out[name.strip()] = value.strip()
    return out


@router.post("/subscriptions")
def create_subscription(
    request: Request,
    db: DbDep,
    principal: UserDep,
    kind: Annotated[str, Form(pattern="^(webhook|email)$")],
    project_id: Annotated[str, Form(max_length=40)] = "",
    name: Annotated[str, Form(max_length=200)] = "",
    url: Annotated[str, Form(max_length=2000)] = "",
    format: Annotated[str, Form(max_length=20)] = "json",
    secret: Annotated[str, Form(max_length=1000)] = "",
    headers: Annotated[str, Form(max_length=8000)] = "",
    ref: Annotated[str, Form(max_length=255)] = "",
    email: Annotated[str, Form(max_length=320)] = "",
    event_types: Annotated[list[str] | None, Form()] = None,
) -> Response:
    pid = parse_uuid(project_id)
    back = _back(pid)
    try:
        header_values = parse_headers(headers) if kind == "webhook" else {}
    except ValueError as exc:
        return redirect(request, back, error=str(exc))
    webhook = kind == "webhook"

    def create() -> Any:
        body = SubscriptionIn(
            project_id=pid,
            name=name.strip(),
            kind=kind,  # type: ignore[arg-type]
            url=url.strip() or None if webhook else None,
            format=format if webhook else "json",  # type: ignore[arg-type]
            secret=secret or None if webhook else None,
            headers=header_values or None,
            ref=ref.strip() or None if webhook else None,
            email=email.strip() or None if not webhook else None,
            event_types=[t for t in event_types or [] if t in EVENT_TYPES],  # type: ignore[misc]
        )
        return subscriptions_api.create_subscription(body, principal, db)

    _, error = attempt(db, create)
    return redirect(request, back, ok=None if error else "Subscription added.", error=error)


def _subscription(db: DbDep, subscription_id: uuid.UUID) -> Subscription:
    s = db.get(Subscription, subscription_id)
    if s is None:
        raise not_found("subscription")
    return s


@router.post("/subscriptions/{subscription_id}/toggle")
def toggle_subscription(request: Request, db: DbDep, principal: UserDep, subscription_id: uuid.UUID) -> Response:
    s = _subscription(db, subscription_id)
    back, enable = _back_for(principal, s), not s.enabled
    _, error = attempt(
        db,
        lambda: subscriptions_api.update_subscription(
            subscription_id, SubscriptionUpdate(enabled=enable), principal, db
        ),
    )
    ok = "Subscription enabled." if enable else "Subscription paused."
    return redirect(request, back, ok=None if error else ok, error=error)


@router.post("/subscriptions/{subscription_id}/delete")
def delete_subscription(request: Request, db: DbDep, principal: UserDep, subscription_id: uuid.UUID) -> Response:
    s = _subscription(db, subscription_id)
    back = _back_for(principal, s)
    _, error = attempt(db, lambda: subscriptions_api.delete_subscription(subscription_id, principal, db))
    return redirect(request, back, ok=None if error else "Subscription deleted.", error=error)
