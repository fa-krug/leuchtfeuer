"""The admin pages: users, instance-wide notifications, tokens and the instance settings."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import Response

from app.api import admin as admin_api
from app.api import settings as settings_api
from app.api import subscriptions as subscriptions_api
from app.api import tokens as tokens_api
from app.api import users as users_api
from app.api.schemas import (
    ApiTokenCreate,
    ApiTokenCreated,
    PasswordReset,
    SettingsUpdate,
    TestMailIn,
    UserCreate,
    UserUpdate,
)
from app.auth.deps import DbDep
from app.services import audit, instance_settings
from app.web.account import end_of_day
from app.web.subscriptions import subscription_form_context
from app.web.ui import AdminUserDep, attempt, redirect, render

router = APIRouter(prefix="/admin", include_in_schema=False)

#: The settings form: key, label, kind (text, number, bool, secret), help.
SETTINGS_FIELDS: list[tuple[str, str, str, str]] = [
    ("public_url", "Public URL", "text", "Where people and pipelines reach this server. Empty: the request's address."),
    ("smtp_host", "SMTP host", "text", "Empty: no e-mail is sent."),
    ("smtp_port", "SMTP port", "number", "587 with STARTTLS, 465 with implicit TLS."),
    ("smtp_username", "SMTP user name", "text", ""),
    ("smtp_password", "SMTP password", "secret", "Write-only. Leave empty to keep it."),
    ("smtp_from", "Sender address", "text", ""),
    ("smtp_starttls", "Use STARTTLS", "bool", "Off: port 465 uses implicit TLS, any other port none."),
    (
        "notify_cooldown_hours",
        "Notification cooldown (hours)",
        "number",
        "A problem raised again within this time is not sent to the same subscription again. 0: always.",
    ),
    ("image_mirror", "Image mirror", "text", "Registry prefix generated pipelines pull every image through."),
    ("download_mirror", "Download mirror", "text", "An https URL prefix replacing https://github.com in downloads."),
]


@router.get("")
def admin_home(request: Request, _: AdminUserDep) -> Response:
    return redirect(request, "/admin/users")


# --- first-run checklist --------------------------------------------------------------------------------------
@router.post("/setup/finish")
def finish_setup(request: Request, db: DbDep, principal: AdminUserDep) -> Response:
    """Confirm the setup: hides the overview's first-run checklist for every admin, open steps included."""
    if instance_settings.finish_setup(db, updated_by=principal.by.label):
        audit.record(
            db, "setup.finished", by=principal.by, object_type="settings", object_id="setup", after={"finished": True}
        )
    return redirect(request, "/", ok="Setup finished. Everything on the list stays available under Admin and Projects.")


# --- users ----------------------------------------------------------------------------------------------------
@router.get("/users")
def users_page(request: Request, db: DbDep, principal: AdminUserDep) -> Response:
    return render(
        request,
        "admin/users.html",
        principal,
        section="admin",
        tab="users",
        users=users_api.list_users(principal, db),
    )


@router.post("/users")
def create_user(
    request: Request,
    db: DbDep,
    principal: AdminUserDep,
    username: Annotated[str, Form(max_length=100)],
    password: Annotated[str, Form(max_length=256)],
    display_name: Annotated[str, Form(max_length=200)] = "",
    email: Annotated[str, Form(max_length=320)] = "",
    is_admin: Annotated[bool, Form()] = False,
) -> Response:
    def create() -> Any:
        body = UserCreate(
            username=username.strip(),
            display_name=display_name,
            email=email.strip() or None,
            password=password,
            is_admin=is_admin,
        )
        return users_api.create_user(body, principal, db)

    _, error = attempt(db, create)
    ok = f"User {username.strip()} created. They change the password at the first login."
    return redirect(request, "/admin/users", ok=None if error else ok, error=error)


@router.post("/users/{user_id}/password")
def reset_password(
    request: Request,
    db: DbDep,
    principal: AdminUserDep,
    user_id: uuid.UUID,
    password: Annotated[str, Form(max_length=256)],
) -> Response:
    _, error = attempt(db, lambda: users_api.reset_password(user_id, PasswordReset(password=password), principal, db))
    ok = "Password set. The user changes it at the next login."
    return redirect(request, "/admin/users", ok=None if error else ok, error=error)


@router.post("/users/{user_id}/update")
def update_user(
    request: Request,
    db: DbDep,
    principal: AdminUserDep,
    user_id: uuid.UUID,
    change: Annotated[str, Form(pattern="^(make_admin|revoke_admin|disable|enable)$")],
) -> Response:
    body = {
        "make_admin": UserUpdate(is_admin=True),
        "revoke_admin": UserUpdate(is_admin=False),
        "disable": UserUpdate(disabled=True),
        "enable": UserUpdate(disabled=False),
    }[change]
    done = {
        "make_admin": "is an admin now.",
        "revoke_admin": "is no admin any more.",
        "disable": "is disabled; their sessions ended.",
        "enable": "is enabled.",
    }[change]
    user, error = attempt(db, lambda: users_api.update_user(user_id, body, principal, db))
    return redirect(
        request, "/admin/users", ok=None if error or user is None else f"{user.username} {done}", error=error
    )


@router.post("/users/{user_id}/profile")
def update_user_profile(
    request: Request,
    db: DbDep,
    principal: AdminUserDep,
    user_id: uuid.UUID,
    display_name: Annotated[str, Form(max_length=200)] = "",
    email: Annotated[str, Form(max_length=320)] = "",
) -> Response:
    """Display name and e-mail address (personal notifications go there); empty clears them. Only admins change a
    user's address."""
    user, error = attempt(
        db,
        lambda: users_api.update_user(
            user_id, UserUpdate(display_name=display_name, email=email.strip() or None), principal, db
        ),
    )
    ok = None if error or user is None else f"Saved the name and e-mail address of {user.username}."
    return redirect(request, "/admin/users", ok=ok, error=error)


# --- notifications --------------------------------------------------------------------------------------------
@router.get("/notifications")
def notifications_page(request: Request, db: DbDep, principal: AdminUserDep) -> Response:
    subs = [s for s in subscriptions_api.list_subscriptions(principal, db) if s.project_id is None]
    return render(
        request,
        "admin/notifications.html",
        principal,
        section="admin",
        tab="notifications",
        subscriptions=subs,
        public_url=instance_settings.public_url(db, request),
        **subscription_form_context(),
    )


# --- tokens ---------------------------------------------------------------------------------------------------
def _tokens(request: Request, db: DbDep, principal: AdminUserDep, created: ApiTokenCreated | None = None) -> Response:
    return render(
        request,
        "admin/tokens.html",
        principal,
        section="admin",
        tab="tokens",
        ingest=tokens_api.list_tokens(principal, db, kind="ingest", user_id=None, include_revoked=False),
        personal=tokens_api.list_tokens(principal, db, kind="personal", user_id=None, include_revoked=False),
        created=created,
    )


@router.get("/tokens")
def tokens_page(request: Request, db: DbDep, principal: AdminUserDep) -> Response:
    return _tokens(request, db, principal)


@router.post("/tokens")
def create_ingest_token(
    request: Request,
    db: DbDep,
    principal: AdminUserDep,
    name: Annotated[str, Form(max_length=200)],
    expires: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    """An ingest token for log relays, shown once on the page this answers with."""
    try:
        expires_at = end_of_day(expires)
    except ValueError:
        return redirect(request, "/admin/tokens", error="The expiry date is not a date.")
    created, error = attempt(
        db,
        lambda: tokens_api.create_token(ApiTokenCreate(name=name, kind="ingest", expires_at=expires_at), principal, db),
    )
    if error or created is None:
        return redirect(request, "/admin/tokens", error=error)
    return _tokens(request, db, principal, created)


@router.post("/tokens/{token_id}/revoke")
def revoke_token(request: Request, db: DbDep, principal: AdminUserDep, token_id: uuid.UUID) -> Response:
    _, error = attempt(db, lambda: tokens_api.revoke_token(token_id, principal, db))
    return redirect(request, "/admin/tokens", ok=None if error else "Token revoked.", error=error)


# --- settings -------------------------------------------------------------------------------------------------
@router.get("/settings")
def settings_page(request: Request, db: DbDep, principal: AdminUserDep) -> Response:
    return render(
        request,
        "admin/settings.html",
        principal,
        section="admin",
        tab="settings",
        settings=settings_api.settings_out(db, request),
        fields=SETTINGS_FIELDS,
    )


def _changes(form: dict[str, Any], current: Any) -> dict[str, Any]:
    """The settings the form changes: only keys the environment does not manage, only changed values."""
    changes: dict[str, Any] = {}
    for key, _label, kind, _help in SETTINGS_FIELDS:
        item = getattr(current, key)
        if item.source == "env":
            continue
        if kind == "secret":
            if form.get("clear_" + key):
                changes[key] = ""
            elif form.get(key):
                changes[key] = form[key]
            continue
        if kind == "bool":
            value: Any = bool(form.get(key))
        elif kind == "number":
            raw = str(form.get(key) or "").strip()
            if not raw:
                value = None
            else:
                try:
                    value = int(raw) if key == "smtp_port" else float(raw)
                except ValueError as exc:
                    raise ValueError(f"{key.replace('_', ' ')} must be a number") from exc
        else:
            value = str(form.get(key) or "").strip()
        if value != item.value:
            changes[key] = value
    return changes


@router.post("/settings")
async def save_settings(request: Request, db: DbDep, principal: AdminUserDep) -> Response:
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    current = settings_api.settings_out(db, request)
    try:
        changes = _changes(form, current)
    except ValueError as exc:
        return redirect(request, "/admin/settings", error=str(exc))
    if not changes:
        return redirect(request, "/admin/settings", ok="Nothing changed.")
    _, error = attempt(db, lambda: settings_api.update_settings(SettingsUpdate(**changes), principal, db, request))
    return redirect(request, "/admin/settings", ok=None if error else "Settings saved.", error=error)


@router.post("/settings/test-mail")
def test_mail(
    request: Request, db: DbDep, principal: AdminUserDep, to: Annotated[str, Form(max_length=320)]
) -> Response:
    result, error = attempt(db, lambda: admin_api.test_mail(TestMailIn(to=to.strip()), principal, db))
    if error or result is None:
        return redirect(request, "/admin/settings#mail", error=error)
    if result.ok:
        return redirect(request, "/admin/settings#mail", ok=f"Test mail sent to {to.strip()}.")
    return redirect(request, "/admin/settings#mail", error=result.detail or "The test mail failed.")
