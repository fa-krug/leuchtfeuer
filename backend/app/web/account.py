"""Login, logout, password change and the user's profile (projects, roles, the CLI's install and login commands,
personal tokens and the user's own e-mail notifications)."""

from __future__ import annotations

import shlex
import uuid
from datetime import UTC, datetime, time
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import Response

from app.api import auth as auth_api
from app.api import subscriptions as subscriptions_api
from app.api.schemas import ApiTokenCreated, MyTokenCreate, PasswordChangeIn, SubscriptionIn
from app.auth.deps import DbDep
from app.models.problems import EVENT_TYPES
from app.services import instance_settings, users
from app.web.problems import visible_projects
from app.web.ui import MaybeUserDep, UserDep, attempt, parse_uuid, redirect, render

router = APIRouter(include_in_schema=False)

LOGIN_ERRORS = {
    "invalid_credentials": "The user name or the password is wrong.",
    "account_locked": "Too many failed logins: the account is locked for 15 minutes.",
    "rate_limited": "Too many login attempts from this address. Wait a minute and try again.",
    "csrf_failed": "The login form came from another site.",
}


def end_of_day(value: str | None) -> datetime | None:
    """A date field (``YYYY-MM-DD``) as the end of that day in UTC; empty: None. Raises ValueError."""
    if not value:
        return None
    return datetime.combine(datetime.strptime(value, "%Y-%m-%d").date(), time(23, 59, 59), UTC)


@router.get("/login")
def login_page(
    request: Request, db: DbDep, principal: MaybeUserDep, next: str = "/", error: str | None = None
) -> Response:
    if principal is not None:
        return redirect(request, auth_api.safe_next(next))
    return render(
        request,
        "login.html",
        None,
        next=auth_api.safe_next(next),
        error=LOGIN_ERRORS.get(error or "", "The login failed." if error else ""),
        first_login=users.first_login_pending(db),
    )


@router.get("/logout")
def logout_page(request: Request, principal: MaybeUserDep) -> Response:
    """A confirmation with the logout form (logging out changes state, so it is a POST)."""
    if principal is None:
        return redirect(request, "/login")
    return render(request, "logout.html", principal)


def _password_url(next: str) -> str:
    return "/password" + ("?next=" + quote(next, safe="/") if next != "/" else "")


@router.get("/password")
def password_page(request: Request, principal: UserDep, next: str = "/") -> Response:
    """The password change; ``next``: where to go afterwards (a page that sent a user with a forced change here)."""
    assert principal.user is not None
    return render(
        request,
        "password.html",
        principal,
        forced=principal.user.must_change_password,
        from_env=users.password_from_env(principal.user),
        next=auth_api.safe_next(next),
    )


@router.post("/password")
def change_password(
    request: Request,
    db: DbDep,
    principal: UserDep,
    current_password: Annotated[str, Form(max_length=256)],
    new_password: Annotated[str, Form(max_length=256)],
    confirm_password: Annotated[str, Form(max_length=256)],
    next: Annotated[str, Form(max_length=2000)] = "/",
) -> Response:
    target = auth_api.safe_next(next)
    if new_password != confirm_password:
        return redirect(request, _password_url(target), error="The new passwords do not match.")

    def change() -> None:
        auth_api.change_password(
            PasswordChangeIn(current_password=current_password, new_password=new_password), request, db, principal
        )

    _, error = attempt(db, change)
    if error:
        return redirect(request, _password_url(target), error=error)
    return redirect(request, target, ok="Password changed. Your other sessions ended.")


# --- profile --------------------------------------------------------------------------------------------------
def cli_commands(server: str) -> dict[str, str]:
    """The commands that install the CLI from this server and log it in (shell-quoted)."""
    return {
        "install": f"curl -fsSL {shlex.quote(server + '/install.sh')} | sh -s -- --from {shlex.quote(server)}",
        "login": f"leuchtfeuer login --url {shlex.quote(server)}",
    }


def _profile(request: Request, db: DbDep, principal: UserDep, created: ApiTokenCreated | None = None) -> Response:
    assert principal.user is not None
    return render(
        request,
        "profile.html",
        principal,
        summary=auth_api.user_summary(db, principal.user),
        tokens=auth_api.my_tokens(principal, db, include_revoked=False),
        created=created,
        from_env=users.password_from_env(principal.user),
        cli=cli_commands(instance_settings.public_url(db, request)),
        my_subscriptions=subscriptions_api.my_subscriptions(principal, db),
        subscribable=visible_projects(db, principal),
        mail_configured=instance_settings.load(db).mail_configured,
        event_types=EVENT_TYPES,
    )


@router.get("/profile")
def profile(request: Request, db: DbDep, principal: UserDep) -> Response:
    return _profile(request, db, principal)


@router.post("/profile/tokens")
def create_token(
    request: Request,
    db: DbDep,
    principal: UserDep,
    name: Annotated[str, Form(max_length=200)],
    scopes: Annotated[list[str] | None, Form()] = None,
    expires: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    """A personal token, shown once on the page this answers with."""

    def create() -> ApiTokenCreated:
        return auth_api.create_my_token(
            MyTokenCreate(name=name, scopes=scopes or ["read"], expires_at=end_of_day(expires)),  # type: ignore[arg-type]
            principal,
            db,
        )

    try:
        created, error = attempt(db, create)
    except ValueError:
        created, error = None, "The expiry date is not a date."
    if error or created is None:
        return redirect(request, "/profile#tokens", error=error)
    return _profile(request, db, principal, created)


@router.post("/profile/tokens/{token_id}/revoke")
def revoke_token(request: Request, db: DbDep, principal: UserDep, token_id: uuid.UUID) -> Response:
    _, error = attempt(db, lambda: auth_api.revoke_my_token(token_id, principal, db))
    return redirect(request, "/profile#tokens", ok=None if error else "Token revoked.", error=error)


# --- my notifications -----------------------------------------------------------------------------------------
@router.post("/profile/notifications")
def create_notification(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: Annotated[str, Form(max_length=40)] = "",
    name: Annotated[str, Form(max_length=200)] = "",
    event_types: Annotated[list[str] | None, Form()] = None,
) -> Response:
    """A personal e-mail subscription (``POST /api/v1/subscriptions`` with ``personal``): mails to the user's own
    address about one project they are a member of (admins: any, or every project)."""

    def create() -> object:
        body = SubscriptionIn(
            project_id=parse_uuid(project_id),
            name=name.strip(),
            kind="email",
            personal=True,
            event_types=[t for t in event_types or [] if t in EVENT_TYPES],  # type: ignore[misc]
        )
        return subscriptions_api.create_subscription(body, principal, db)

    _, error = attempt(db, create)
    return redirect(
        request, "/profile#notifications", ok=None if error else "You get e-mails for this subscription.", error=error
    )
