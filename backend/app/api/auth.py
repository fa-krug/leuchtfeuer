"""Logins, sessions, password changes, the CLI's token login, whoami and the caller's own tokens.

* ``POST /login`` / ``POST /logout`` (HTML forms of the web UI; not in the schema) and ``POST /api/v1/auth/login`` /
  ``POST /api/v1/auth/logout`` (JSON): a session in the cookie ``lf_session``.
* ``POST /api/v1/auth/password``: the user changes the password (also while a change is required); the user's other
  sessions end.
* ``POST /api/v1/auth/token``: user name and password for a new personal token of that user (``leuchtfeuer login``).
  While the user must change the password it answers 403 ``password_change_required`` unless the request carries
  ``new_password``: then the password is changed first and the token issued.
* ``POST /api/v1/auth/cli/token``, ``POST /api/v1/auth/cli/device`` and ``POST /api/v1/auth/cli/device/token``: a
  personal token for a login the user allowed in the browser (:mod:`app.services.cli_login`; the pages are
  ``/cli/login`` and ``/cli/device``).

Every login (web, JSON, token) is limited to 10 attempts a minute per client address (429 ``rate_limited``) and
counts towards the account's lockout (5 failures in a row: 15 minutes).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Form, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.api.schemas import (
    ApiTokenCreated,
    ApiTokenOut,
    CliDeviceIn,
    CliDeviceOut,
    CliDeviceTokenIn,
    CliTokenIn,
    LoginIn,
    LoginOut,
    MembershipSummary,
    MyTokenCreate,
    PasswordChangeIn,
    TokenLoginIn,
    WhoAmIOut,
    WhoAmIUser,
)
from app.auth import passwords
from app.auth.deps import (
    DbDep,
    PendingPrincipalDep,
    Principal,
    PrincipalDep,
    clear_session_cookie,
    client_ip,
    csrf_token_for,
    same_origin,
    session_cookie,
    set_session_cookie,
)
from app.core import crypto
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.core.ratelimit import RateLimiter, cli_login_limiter, device_poll_limiter, login_limiter
from app.models import ApiToken, Project, ProjectMember, User
from app.models.tokens import TOKEN_PREFIXES
from app.services import audit, cli_login, instance_settings, users

router = APIRouter(tags=["auth"])
forms = APIRouter(include_in_schema=False)

#: Names the audit log uses for the server itself and other kinds of tokens; a named token cannot take them.
RESERVED_NAMES = {"admin", audit.CI.token_name, audit.SCHEDULER.token_name, audit.SYSTEM.token_name}


# --- helpers shared with the web UI -------------------------------------------------------------------------
def user_summary(db: DbDep, user: User) -> WhoAmIUser:
    rows = db.execute(
        select(ProjectMember.project_id, Project.name, ProjectMember.role)
        .join(Project, Project.id == ProjectMember.project_id)
        .where(ProjectMember.user_id == user.id)
        .order_by(Project.name)
    )
    return WhoAmIUser(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        email=user.email,
        is_admin=user.is_admin,
        must_change_password=user.must_change_password,
        memberships=[MembershipSummary(project_id=pid, project_name=name, role=role) for pid, name, role in rows],
    )


def token_out(db: DbDep, tok: ApiToken) -> ApiTokenOut:
    out = ApiTokenOut.model_validate(tok)
    if tok.user_id is not None:
        owner = db.get(User, tok.user_id)
        out.username = owner.username if owner else None
    return out


def check_rate(request: Request) -> None:
    if not login_limiter.allow(client_ip(request) or "unknown"):
        raise ApiError(429, "rate_limited", "Too many login attempts from this address; wait a minute.")


def login(db: DbDep, request: Request, username: str, password: str) -> User:
    """Check a login (rate limit, lockout, password). A failure is committed before the error is raised, so the
    failure counter and the lockout stick."""
    check_rate(request)
    try:
        user = users.authenticate(db, username, password)
    except users.LoginFailed as failed:
        if failed.newly_locked:
            locked = users.by_username(db, username)
            if locked is not None:
                audit.record(
                    db,
                    "user.locked",
                    by=audit.Actor(locked.username),
                    object_type="user",
                    object_id=locked.id,
                    after={"until": failed.until},
                    ip=client_ip(request),
                )
        db.commit()
        raise failed.error() from None
    return user


def start_session(db: DbDep, request: Request, response: Response, user: User) -> str:
    """Create a session for ``user``, set its cookie on ``response`` and return its CSRF token."""
    old = session_cookie(request)
    if old is not None:
        users.end_session(db, old)
    raw, _ = users.create_session(db, user, ip=client_ip(request), user_agent=request.headers.get("user-agent"))
    set_session_cookie(response, request, raw)
    instance_settings.remember_origin(db, request)
    audit.record(
        db, "user.login", by=audit.Actor(user.username), object_type="user", object_id=user.id, ip=client_ip(request)
    )
    return csrf_token_for(raw)


def end_session(db: DbDep, request: Request, response: Response, principal: Principal | None) -> None:
    raw = session_cookie(request)
    if raw is not None:
        users.end_session(db, raw)
    clear_session_cookie(response, request)
    if principal is not None and principal.user is not None and principal.kind == "session":
        audit.record(
            db,
            "user.logout",
            by=principal.by,
            object_type="user",
            object_id=principal.user.id,
            ip=client_ip(request),
        )


def safe_next(target: str | None) -> str:
    """A redirect target after a login: a path of this server, never another host."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _origin_check(request: Request) -> None:
    if not same_origin(request):
        raise ApiError(403, "csrf_failed", "Cross-site request refused.")


# --- web forms ------------------------------------------------------------------------------------------------
@forms.post("/login")
def login_form(
    request: Request,
    db: DbDep,
    username: Annotated[str, Form(max_length=100)],
    password: Annotated[str, Form(max_length=256)],
    next: Annotated[str, Form(max_length=2000)] = "/",
) -> RedirectResponse:
    """The login form: 303 to ``next`` with the session cookie, or back to ``/login?error=<code>``."""
    _origin_check(request)
    target = safe_next(next)
    try:
        user = login(db, request, username, password)
    except ApiError as exc:
        return RedirectResponse(f"/login?error={exc.code}&next={quote(target, safe='/')}", status_code=303)
    response = RedirectResponse(target, status_code=303)
    start_session(db, request, response, user)
    return response


@forms.post("/logout")
def logout_form(request: Request, db: DbDep) -> RedirectResponse:
    """End the session (the form carries the CSRF token) and go to the login page."""
    response = RedirectResponse("/login", status_code=303)
    found = users.session_user(db, raw) if (raw := session_cookie(request)) else None
    principal = Principal(name=found[1].username, kind="session", user=found[1]) if found else None
    end_session(db, request, response, principal)
    return response


# --- JSON -----------------------------------------------------------------------------------------------------
@router.post("/auth/login")
def login_json(body: LoginIn, request: Request, response: Response, db: DbDep) -> LoginOut:
    """Log in: sets the session cookie ``lf_session`` and returns the session's CSRF token."""
    _origin_check(request)
    user = login(db, request, body.username, body.password)
    csrf = start_session(db, request, response, user)
    return LoginOut(csrf_token=csrf, user=user_summary(db, user))


@router.post("/auth/logout", status_code=204)
def logout_json(request: Request, db: DbDep, principal: PendingPrincipalDep) -> Response:
    """End the session (with a token: nothing to end)."""
    response = Response(status_code=204)
    end_session(db, request, response, principal)
    return response


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordChangeIn, request: Request, db: DbDep, principal: PendingPrincipalDep) -> Response:
    """Change your password (the current one is checked). Your other sessions end; this one stays."""
    user = principal.user
    if user is None or principal.kind == "admin":
        raise ApiError(403, "user_required", "Only a user can change a password; the admin token has none.")
    check_rate(request)
    if not passwords.verify(user.password_hash, body.current_password):
        raise ApiError(403, "invalid_credentials", "The current password is wrong.")
    users.set_password(db, user, body.new_password, keep_session=principal.session.id if principal.session else None)
    audit.record(db, "user.password_changed", by=principal.by, object_type="user", object_id=user.id)
    return Response(status_code=204)


def issue_token(
    db: DbDep,
    user: User,
    *,
    name: str,
    scopes: list[str],
    expires_at: datetime | None,
    by: audit.Actor,
    via: str | None = None,
    replace: bool = False,
) -> ApiTokenCreated:
    """A new personal token of ``user``, returned once. An active token of the user with the same name answers 409
    ``exists``, unless ``replace`` (a CLI logging in again on the same machine): then that token is revoked.
    ``via`` (how it was issued) goes into the audit log."""
    name = name.strip()
    if not name or name.lower() in RESERVED_NAMES or name.lower().startswith("ci:"):
        raise ApiError(422, "reserved_name", f"The name {name} is reserved.")
    if "admin" in scopes and not user.is_admin:
        raise ApiError(422, "invalid_scope", "Only admins can have tokens with the admin scope.")
    if expires_at is not None and expires_at <= utcnow():
        raise ApiError(422, "invalid_expiry", "The expiry date must be in the future.")
    active = db.scalar(
        select(ApiToken).where(
            ApiToken.kind == "personal",
            ApiToken.user_id == user.id,
            ApiToken.name == name,
            ApiToken.revoked_at.is_(None),
        )
    )
    if active is not None and not replace:
        raise ApiError(409, "exists", "An active token with this name exists; revoke it first.")
    if active is not None:
        active.revoked_at = utcnow()
        audit.record(
            db,
            "token.revoked",
            by=by,
            object_type="token",
            object_id=active.id,
            after={"name": active.name, "kind": active.kind, "prefix": active.prefix, "replaced": True},
        )
        db.flush()
    raw = crypto.new_token(TOKEN_PREFIXES["personal"])
    tok = ApiToken(
        kind="personal",
        name=name,
        token_hash=crypto.hash_token(raw),
        prefix=raw[:12],
        scopes=sorted(set(scopes)),
        user_id=user.id,
        created_by=by.label,
        expires_at=expires_at,
    )
    db.add(tok)
    db.flush()
    audit.record(
        db,
        "token.created",
        by=by,
        object_type="token",
        object_id=tok.id,
        after={
            "name": name,
            "kind": "personal",
            "scopes": tok.scopes,
            "prefix": tok.prefix,
            "user": user.username,
            **({"via": via} if via else {}),
        },
    )
    return ApiTokenCreated(**token_out(db, tok).model_dump(), token=raw)


def cli_scopes(user: User) -> list[str]:
    return ["read", "write", "admin"] if user.is_admin else ["read", "write"]


@router.post("/auth/token", status_code=201)
def token_login(body: TokenLoginIn, request: Request, db: DbDep) -> ApiTokenCreated:
    """User name and password for a new personal token of that user, returned once (``leuchtfeuer login``). Scopes
    ``read`` and ``write`` (plus ``admin`` for admins). While the user must change the password: 403
    ``password_change_required``, unless ``new_password`` is sent; the password is then changed first."""
    _origin_check(request)
    user = login(db, request, body.username, body.password)
    by = audit.Actor(user.username)
    if user.must_change_password:
        if not body.new_password:
            db.commit()  # the successful login resets the failure counter
            raise ApiError(
                403,
                "password_change_required",
                "The password must be changed first: send new_password with the login, or change it in the web UI.",
            )
        users.set_password(db, user, body.new_password)
        audit.record(db, "user.password_changed", by=by, object_type="user", object_id=user.id)
    return issue_token(db, user, name=body.name, scopes=cli_scopes(user), expires_at=body.expires_at, by=by)


# --- browser-approved CLI logins ------------------------------------------------------------------------------
def _limited(request: Request, limiter: RateLimiter) -> None:
    if not limiter.allow(client_ip(request) or "unknown"):
        raise ApiError(429, "rate_limited", "Too many requests from this address; wait a minute.")


def _commit_on_error(db: DbDep, error: ApiError) -> ApiError:
    """Keep what a failed exchange changed (a used code, the last poll) although the request fails."""
    db.commit()
    return error


@router.post("/auth/cli/token", status_code=201)
def cli_token(body: CliTokenIn, request: Request, db: DbDep) -> ApiTokenCreated:
    """Exchange the browser login's one-time code (``/cli/login``) with its PKCE ``code_verifier`` for a personal
    token, returned once: scopes ``read`` and ``write`` (plus ``admin`` for admins), named as the login asked; an
    active token of the user with that name is replaced. A code works once, for 2 minutes: 400 ``invalid_grant``
    otherwise (also for a wrong verifier or redirect_uri)."""
    _limited(request, cli_login_limiter)
    try:
        user, name = cli_login.exchange(
            db, code=body.code, code_verifier=body.code_verifier, redirect_uri=body.redirect_uri
        )
    except ApiError as exc:
        raise _commit_on_error(db, exc) from None
    return issue_token(
        db,
        user,
        name=name,
        scopes=cli_scopes(user),
        expires_at=None,
        by=audit.Actor(user.username),
        via="browser login",
        replace=True,
    )


@router.post("/auth/cli/device", status_code=201)
def cli_device(body: CliDeviceIn, request: Request, db: DbDep) -> CliDeviceOut:
    """Start a device login: show ``user_code`` and ``verification_uri`` (``<public URL>/cli/device``) to the user,
    then poll ``POST /auth/cli/device/token`` every ``interval`` seconds until it answers with the token."""
    _limited(request, cli_login_limiter)
    device_code, user_code = cli_login.start_device(db, body.name)
    shown = cli_login.format_user_code(user_code)
    uri = instance_settings.public_url(db, request) + "/cli/device"
    return CliDeviceOut(
        device_code=device_code,
        user_code=shown,
        verification_uri=uri,
        verification_uri_complete=f"{uri}?code={shown}",
        expires_in=int(cli_login.DEVICE_TTL.total_seconds()),
        interval=cli_login.INTERVAL,
    )


@router.post("/auth/cli/device/token", status_code=201)
def cli_device_token(body: CliDeviceTokenIn, request: Request, db: DbDep) -> ApiTokenCreated:
    """Poll a device login: the personal token once the user allowed it (like ``POST /auth/cli/token``), else 400
    ``authorization_pending`` (wait ``interval`` seconds), ``slow_down`` (polled too fast), ``access_denied``,
    ``expired_token`` or ``invalid_grant`` (unknown or already used)."""
    _limited(request, device_poll_limiter)
    try:
        user, name = cli_login.poll_device(db, body.device_code)
    except ApiError as exc:
        raise _commit_on_error(db, exc) from None
    return issue_token(
        db,
        user,
        name=name,
        scopes=cli_scopes(user),
        expires_at=None,
        by=audit.Actor(user.username),
        via="device code",
        replace=True,
    )


@router.get("/whoami")
def whoami(principal: PendingPrincipalDep, db: DbDep) -> WhoAmIOut:
    """Who is behind this request: the session or token, its scopes and its user (projects and roles)."""
    tok = principal.token
    return WhoAmIOut(
        name=principal.name,
        kind=principal.kind,
        scopes=list(principal.scopes),
        actor=principal.actor,
        expires_at=tok.expires_at if tok else (principal.session.expires_at if principal.session else None),
        user=user_summary(db, principal.user) if principal.user is not None else None,
    )


# --- the caller's own tokens ----------------------------------------------------------------------------------
def _user_of(principal: Principal) -> User:
    if principal.user is None:
        raise ApiError(403, "user_required", "The bootstrap admin user does not exist; tokens belong to users.")
    return principal.user


@router.get("/tokens")
def my_tokens(principal: PrincipalDep, db: DbDep, include_revoked: bool = False) -> list[ApiTokenOut]:
    """Your personal tokens (values are never shown again), newest first."""
    user = _user_of(principal)
    q = select(ApiToken).where(ApiToken.user_id == user.id, ApiToken.kind == "personal")
    if not include_revoked:
        q = q.where(ApiToken.revoked_at.is_(None))
    return [token_out(db, t) for t in db.scalars(q.order_by(ApiToken.created_at.desc()))]


@router.post("/tokens", status_code=201)
def create_my_token(body: MyTokenCreate, principal: PrincipalDep, db: DbDep) -> ApiTokenCreated:
    """A new personal token acting as you; a token can only create tokens with its own scopes or fewer."""
    user = _user_of(principal)
    if principal.kind == "personal" and not set(body.scopes) <= set(principal.scopes):
        raise ApiError(422, "invalid_scope", "A token can only create tokens with its own scopes or fewer.")
    return issue_token(db, user, name=body.name, scopes=list(body.scopes), expires_at=body.expires_at, by=principal.by)


@router.delete("/tokens/{token_id}", status_code=204)
def revoke_my_token(token_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    """Revoke one of your personal tokens."""
    user = _user_of(principal)
    tok = db.get(ApiToken, token_id)
    if tok is None or tok.user_id != user.id or tok.kind != "personal":
        raise not_found("token")
    if tok.revoked_at is None:
        tok.revoked_at = utcnow()
        audit.record(
            db,
            "token.revoked",
            by=principal.by,
            object_type="token",
            object_id=tok.id,
            after={"name": tok.name, "kind": tok.kind, "prefix": tok.prefix},
        )
    return Response(status_code=204)
