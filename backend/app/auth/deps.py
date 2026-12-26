"""Request authentication: user sessions (web UI) and bearer tokens.

* A **session** (cookie ``lf_session``, set by ``POST /login`` or ``POST /api/v1/auth/login``): the user, with all
  of the user's access. Unsafe requests with a session cookie need its CSRF token, in the header ``X-CSRF-Token`` or
  the form field ``csrf_token`` (:func:`csrf_protect`); requests with an ``Authorization`` header never use the
  cookie and need no CSRF token.
* ``Authorization: Bearer <token>`` with one of

  * a personal token ``lfp_...``: acts as its owner; its scopes (``read``: safe methods only, ``write``: every
    method, ``admin``: admin endpoints, only for an admin owner) can only narrow the owner's access;
  * the token from ``LEUCHTFEUER_ADMIN_TOKEN`` (automation): acts as the bootstrap admin user with every scope;
  * a CI token ``lfci_...``: only the ``/ci`` endpoints of its repository (:func:`ci_context`);
  * an ingest token ``lfi_...``: only log ingest (:func:`ingest_context`);
  * a release token ``lfo_...``: only marking its one problem fixed (:func:`release_token`).

What a user may do in a project follows the project's members (:mod:`app.auth.access`). While a user must change
the password (``must_change_password``), every request but changing it, logout and whoami answers 403
``password_change_required``; the ``LEUCHTFEUER_ADMIN_TOKEN`` is exempt.

A client acting for a person names them in the header ``X-Leuchtfeuer-Actor``; the audit log and triage decisions
record it next to the token's name. It is informational: the token decides what is allowed.
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import get_settings
from app.core.db import get_db, utcnow
from app.core.errors import ApiError
from app.models import ApiToken, Repository, User, UserSession
from app.services import instance_settings, users
from app.services.audit import Actor

ACTOR_HEADER = "X-Leuchtfeuer-Actor"
ADMIN_NAME = "admin"
ALL_SCOPES = ("read", "write", "admin")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_ACTOR = 200
SESSION_COOKIE = "lf_session"
CSRF_HEADER = "X-CSRF-Token"
CSRF_FIELD = "csrf_token"
#: Login endpoints: no session yet, so no CSRF token; they check the Origin header instead.
CSRF_EXEMPT = frozenset(
    {
        "/login",
        "/api/v1/auth/login",
        "/api/v1/auth/token",
        "/api/v1/auth/cli/token",
        "/api/v1/auth/cli/device",
        "/api/v1/auth/cli/device/token",
    }
)
# The request's database session commits before the response is sent ("function" scope): with the default
# ("request") a client could get its answer before the change is committed.
DbDep = Annotated[Session, Depends(get_db, scope="function")]

PrincipalKind = Literal["session", "personal", "admin"]


@dataclass
class Principal:
    """Who is behind a request (not a CI or ingest token): a user with a session or a personal token, or the
    ``LEUCHTFEUER_ADMIN_TOKEN``."""

    name: str
    kind: PrincipalKind = "personal"
    scopes: list[str] = field(default_factory=lambda: list(ALL_SCOPES))
    user: User | None = None
    token: ApiToken | None = None
    session: UserSession | None = None
    actor: str | None = None
    _roles: dict[uuid.UUID, str] | None = field(default=None, repr=False)

    @property
    def is_admin(self) -> bool:
        if "admin" not in self.scopes:
            return False
        return self.kind == "admin" or (self.user is not None and self.user.is_admin)

    @property
    def can_write(self) -> bool:
        return "write" in self.scopes or "admin" in self.scopes

    @property
    def by(self) -> Actor:
        """Who the audit log records: the token's name (a session: the user name) and the person."""
        return Actor(self.name, self.actor)

    def roles(self, db: Session) -> dict[uuid.UUID, str]:
        """The user's role per project (empty for the admin token: it sees everything as an admin)."""
        if self._roles is None:
            self._roles = users.memberships(db, self.user.id) if self.user is not None else {}
        return self._roles


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def actor_of(request: Request) -> str | None:
    """The person a client names in ``X-Leuchtfeuer-Actor``: printable, at most 200 characters."""
    raw = request.headers.get(ACTOR_HEADER, "")
    value = "".join(ch for ch in raw if ch.isprintable()).strip()[:MAX_ACTOR]
    return value or None


def _bearer(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip() or None
    return None


@lru_cache
def _admin_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _is_admin_token(raw: str) -> bool:
    configured = get_settings().admin_token
    if not configured:
        return False
    return hmac.compare_digest(hashlib.sha256(raw.encode()).hexdigest(), _admin_hash(configured))


def _lookup_token(db: Session, raw: str, kind: str) -> ApiToken | None:
    tok = db.scalar(select(ApiToken).where(ApiToken.token_hash == crypto.hash_token(raw), ApiToken.kind == kind))
    if tok is None or tok.revoked_at is not None:
        return None
    if tok.expires_at and tok.expires_at < utcnow():
        return None
    tok.last_used_at = utcnow()
    return tok


def _invalid() -> ApiError:
    return ApiError(401, "invalid_token", "The token is unknown, expired or revoked.")


# --- sessions and CSRF ----------------------------------------------------------------------------------------
def csrf_token_for(session_value: str) -> str:
    """The CSRF token of a session: derived from the cookie's value with the secret key (forms carry it in the field
    ``csrf_token``, scripts in the header ``X-CSRF-Token``)."""
    return crypto.mac(b"csrf", session_value)


def session_cookie(request: Request) -> str | None:
    return request.cookies.get(SESSION_COOKIE) or None


def set_session_cookie(response: Response, request: Request, value: str) -> None:
    """``lf_session``: HttpOnly, SameSite=Lax, Path=/, Secure when the request came over https, 30 days."""
    response.set_cookie(
        SESSION_COOKIE,
        value,
        max_age=users.SESSION_DAYS * 86400,
        path="/",
        secure=request.url.scheme == "https",
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        SESSION_COOKIE, path="/", secure=request.url.scheme == "https", httponly=True, samesite="lax"
    )


def same_origin(request: Request) -> bool:
    """False when the request names another host in ``Origin`` (a cross-site form or script). Only the host is
    compared: behind a TLS proxy whose forwarded headers are not trusted the request's scheme is http."""
    origin = request.headers.get("origin")
    if origin is None:
        return True
    try:
        host = urlsplit(origin).netloc.lower()
    except ValueError:
        return False
    return bool(host) and host == request.url.netloc.lower()


async def csrf_protect(request: Request) -> None:
    """Every unsafe request authenticated by the session cookie must carry the session's CSRF token (header
    ``X-CSRF-Token`` or form field ``csrf_token``) and must not come from another origin. Requests with an
    ``Authorization`` header are authenticated by it alone and skip this check."""
    if request.method in SAFE_METHODS or request.headers.get("authorization"):
        return
    raw = session_cookie(request)
    if raw is None or request.url.path in CSRF_EXEMPT:
        return
    if not same_origin(request):
        raise ApiError(403, "csrf_failed", "Cross-site request refused.")
    sent = request.headers.get(CSRF_HEADER)
    content_type = request.headers.get("content-type", "")
    if not sent and content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
        form = await request.form()
        value = form.get(CSRF_FIELD)
        sent = value if isinstance(value, str) else None
    if not sent or not hmac.compare_digest(sent, csrf_token_for(raw)):
        raise ApiError(403, "csrf_failed", "The CSRF token is missing or wrong; reload the page and try again.")


# --- principals -----------------------------------------------------------------------------------------------
def _from_bearer(request: Request, db: Session, raw: str) -> Principal:
    if _is_admin_token(raw):
        return Principal(
            name=ADMIN_NAME,
            kind="admin",
            user=users.by_username(db, users.bootstrap_username()),
            actor=actor_of(request),
        )
    if raw.startswith("lfp_"):
        tok = _lookup_token(db, raw, "personal")
        owner = db.get(User, tok.user_id) if tok is not None and tok.user_id else None
        if tok is None or owner is None or owner.disabled:
            raise _invalid()
        return Principal(
            name=tok.name,
            kind="personal",
            scopes=list(tok.scopes or ["read"]),
            user=owner,
            token=tok,
            actor=actor_of(request) or owner.username,
        )
    if raw.startswith(("lfci_", "lfi_")):
        raise ApiError(403, "insufficient_scope", "This token is limited to its own endpoints.")
    # Anything else, release tokens (lfo_) included: unknown here.
    raise _invalid()


def authenticate(request: Request, db: Session) -> Principal | None:
    """The principal behind the request, or None when it carries no credential. The ``Authorization`` header wins:
    with one the session cookie is ignored. Raises 401 for an invalid token."""
    header = request.headers.get("authorization")
    if header is not None:
        raw = _bearer(request)
        if raw is None:
            raise ApiError(401, "not_authenticated", "Send a token: Authorization: Bearer <token>.")
        return _from_bearer(request, db, raw)
    value = session_cookie(request)
    if value is None:
        return None
    found = users.session_user(db, value)
    if found is None:
        return None
    sess, user, renewed = found
    if renewed:
        request.state.renew_session = value
    instance_settings.remember_origin(db, request)
    return Principal(name=user.username, kind="session", user=user, session=sess, actor=actor_of(request))


def _principal(request: Request, db: Session, *, pending_ok: bool) -> Principal:
    principal = authenticate(request, db)
    if principal is None:
        raise ApiError(401, "not_authenticated", "Log in, or send a token: Authorization: Bearer <token>.")
    user = principal.user
    if not pending_ok and principal.kind != "admin" and user is not None and user.must_change_password:
        raise ApiError(
            403,
            "password_change_required",
            "Change your password first (web UI, or POST /api/v1/auth/password).",
        )
    if request.method not in SAFE_METHODS and not principal.can_write:
        raise ApiError(403, "insufficient_scope", "This token may only read (scope write needed).")
    return principal


def current_principal(request: Request, db: DbDep) -> Principal:
    """Every authenticated request: a session or a personal (or the admin) token, the password changed."""
    return _principal(request, db, pending_ok=False)


def pending_principal(request: Request, db: DbDep) -> Principal:
    """Like :func:`current_principal`, also while the user must change the password (change it, log out, whoami)."""
    return _principal(request, db, pending_ok=True)


def require_admin(principal: Annotated[Principal, Depends(current_principal)]) -> Principal:
    if not principal.is_admin:
        raise ApiError(403, "admin_required", "This needs an admin (a token: with the admin scope).")
    return principal


@dataclass
class CiContext:
    token: ApiToken
    repository: Repository

    @property
    def by(self) -> Actor:
        return Actor(f"ci:{self.token.prefix}")


def ci_context(request: Request, db: DbDep) -> CiContext:
    raw = _bearer(request)
    if not raw or not raw.startswith("lfci_"):
        raise ApiError(401, "invalid_token", "The /ci endpoints need the repository's CI token (lfci_...).")
    tok = _lookup_token(db, raw, "ci")
    if tok is None or tok.repository_id is None:
        raise _invalid()
    repo = db.get(Repository, tok.repository_id)
    if repo is None:
        raise _invalid()
    return CiContext(token=tok, repository=repo)


def ingest_context(request: Request, db: DbDep) -> ApiToken:
    """An ingest token (``lfi_...``): accepted by the log ingest endpoint only."""
    raw = _bearer(request)
    if not raw or not raw.startswith("lfi_"):
        raise ApiError(401, "invalid_token", "Log ingest needs an ingest token (lfi_...).")
    tok = _lookup_token(db, raw, "ingest")
    if tok is None:
        raise _invalid()
    return tok


def release_token(request: Request) -> str:
    """A release token (``lfo_...``) from the ``Authorization`` header, for ``POST /problems/{id}/release`` only
    (no session, no other token). :func:`app.services.release_tokens.use` checks it against the problem."""
    raw = _bearer(request)
    if not raw or not raw.startswith("lfo_"):
        raise ApiError(401, "invalid_token", "Send the problem's one-time release token: Authorization: Bearer lfo_...")
    return raw


PrincipalDep = Annotated[Principal, Depends(current_principal)]
PendingPrincipalDep = Annotated[Principal, Depends(pending_principal)]
AdminDep = Annotated[Principal, Depends(require_admin)]
CiDep = Annotated[CiContext, Depends(ci_context)]
IngestDep = Annotated[ApiToken, Depends(ingest_context)]
ReleaseTokenDep = Annotated[str, Depends(release_token)]
