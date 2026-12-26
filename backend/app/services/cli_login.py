"""Browser-approved CLI logins: ``leuchtfeuer login`` gets a personal token without handling the password.

* **Loopback with PKCE** (RFC 8252, like ``gh auth login``): the CLI listens on ``http://127.0.0.1:<port>`` (or
  ``[::1]``) and opens ``/cli/login?redirect_uri=…&state=…&code_challenge=…&code_challenge_method=S256&name=…``.
  The logged-in user allows it; the browser goes to ``redirect_uri?code=…&state=…`` with a one-time code (2
  minutes, single use, bound to the user, the challenge, the redirect URI and the name). The CLI exchanges it with
  its ``code_verifier`` at ``POST /api/v1/auth/cli/token``.
* **Device code** (RFC 8628 shaped), when no browser runs on the CLI's machine: ``POST /api/v1/auth/cli/device``
  returns a secret ``device_code`` and a ``user_code`` the user enters on ``/cli/device``; the CLI polls
  ``POST /api/v1/auth/cli/device/token``.

Only SHA-256 hashes of the codes are stored. Every failure of an exchange answers 400 with the OAuth error code.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from urllib.parse import urlencode, urlsplit

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.db import utcnow
from app.core.errors import ApiError
from app.models import CliLogin, User

CODE_TTL = timedelta(minutes=2)
DEVICE_TTL = timedelta(minutes=10)
#: Seconds a device-code client waits between polls (``slow_down`` when faster).
INTERVAL = 5
#: The user code's alphabet: no 0/O, 1/I/L, so it reads and types unambiguously.
USER_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_CHALLENGE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_STATE = re.compile(r"^[\x21-\x7e]{1,200}$")


def _error(code: str, detail: str) -> ApiError:
    return ApiError(400, code, detail)


def _purge(db: Session) -> None:
    db.execute(delete(CliLogin).where(CliLogin.expires_at < utcnow() - timedelta(days=1)))


# --- loopback -------------------------------------------------------------------------------------------------
def check_redirect_uri(value: str) -> str:
    """``http://127.0.0.1:<port>/…`` or ``http://[::1]:<port>/…`` with an explicit port and no user info, query or
    fragment; anything else raises ``invalid_request`` (the browser is never sent to another host)."""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        port = None
        parts = None
    if (
        parts is None
        or parts.scheme != "http"
        or parts.hostname not in ("127.0.0.1", "::1")
        or port is None
        or not 1 <= port <= 65535
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or len(value) > 500
        or parts.netloc not in (f"127.0.0.1:{port}", f"[::1]:{port}")
    ):
        raise _error("invalid_request", "redirect_uri must be http://127.0.0.1:<port>/… or http://[::1]:<port>/….")
    return value


def check_request(redirect_uri: str, state: str, code_challenge: str, method: str, name: str) -> None:
    """The parameters of ``/cli/login``; raises ``invalid_request``."""
    check_redirect_uri(redirect_uri)
    if not _STATE.match(state or ""):
        raise _error("invalid_request", "state is required (printable, at most 200 characters).")
    if method != "S256" or not _CHALLENGE.match(code_challenge or ""):
        raise _error("invalid_request", "code_challenge must be a S256 PKCE challenge (code_challenge_method=S256).")
    check_name(name)


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not name or len(name) > 200 or not name.isprintable():
        raise _error("invalid_request", "name must be 1 to 200 printable characters, e.g. cli@<host>.")
    return name


def origin_of(redirect_uri: str) -> str:
    parts = urlsplit(redirect_uri)
    return f"{parts.scheme}://{parts.netloc}"


def _with_query(redirect_uri: str, params: dict[str, str]) -> str:
    return f"{redirect_uri}?{urlencode(params)}"


def allow(db: Session, user: User, *, redirect_uri: str, state: str, code_challenge: str, name: str) -> str:
    """The user allowed the login: the URL the browser goes to, with a new one-time code."""
    _purge(db)
    code = secrets.token_urlsafe(32)
    db.add(
        CliLogin(
            kind="loopback",
            name=check_name(name),
            user_id=user.id,
            code_hash=crypto.hash_token(code),
            code_challenge=code_challenge,
            redirect_uri=redirect_uri,
            state="approved",
            expires_at=utcnow() + CODE_TTL,
        )
    )
    db.flush()
    return _with_query(redirect_uri, {"code": code, "state": state})


def deny_url(redirect_uri: str, state: str) -> str:
    return _with_query(redirect_uri, {"error": "access_denied", "state": state})


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def exchange(db: Session, *, code: str, code_verifier: str, redirect_uri: str) -> tuple[User, str]:
    """The user and the token name of a valid code; the code is used up by the first attempt. ``invalid_grant``
    for an unknown, expired, used or mismatched code."""
    grant = db.scalar(
        select(CliLogin).where(CliLogin.code_hash == crypto.hash_token(code), CliLogin.kind == "loopback")
    )
    invalid = _error("invalid_grant", "The code is unknown, expired, used or does not match; log in again.")
    if grant is None or grant.state != "approved":
        raise invalid
    grant.state = "used"
    db.flush()
    if grant.expires_at < utcnow() or grant.redirect_uri != redirect_uri or grant.code_challenge is None:
        raise invalid
    if not hmac.compare_digest(_s256(code_verifier), grant.code_challenge):
        raise invalid
    user = db.get(User, grant.user_id) if grant.user_id else None
    if user is None or user.disabled:
        raise invalid
    return user, grant.name


# --- device code ----------------------------------------------------------------------------------------------
def normalize_user_code(value: str) -> str:
    return "".join(c for c in (value or "").upper() if c.isalnum())


def format_user_code(value: str) -> str:
    return f"{value[:4]}-{value[4:]}"


def start_device(db: Session, name: str) -> tuple[str, str]:
    """A new device login: ``(device_code, user_code)``; the user code is unique among the open ones."""
    _purge(db)
    name = check_name(name)
    while True:
        user_code = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(8))
        taken = db.scalar(select(CliLogin.id).where(CliLogin.user_code == user_code, CliLogin.expires_at > utcnow()))
        if taken is None:
            break
    device_code = secrets.token_urlsafe(32)
    db.add(
        CliLogin(
            kind="device",
            name=name,
            code_hash=crypto.hash_token(device_code),
            user_code=user_code,
            state="pending",
            expires_at=utcnow() + DEVICE_TTL,
        )
    )
    db.flush()
    return device_code, user_code


def pending_device(db: Session, user_code: str) -> CliLogin | None:
    """The open device login with this user code, or None (unknown, expired or decided)."""
    code = normalize_user_code(user_code)
    if len(code) != 8:
        return None
    grant = db.scalar(select(CliLogin).where(CliLogin.user_code == code, CliLogin.kind == "device"))
    if grant is None or grant.state != "pending" or grant.expires_at < utcnow():
        return None
    return grant


def decide_device(grant: CliLogin, user: User, *, allowed: bool) -> None:
    grant.state = "approved" if allowed else "denied"
    grant.user_id = user.id


def poll_device(db: Session, device_code: str) -> tuple[User, str]:
    """The user and the token name once the user allowed it; else 400 ``authorization_pending``, ``slow_down``
    (polled within the interval), ``access_denied``, ``expired_token`` or ``invalid_grant`` (unknown or used)."""
    grant = db.scalar(
        select(CliLogin).where(CliLogin.code_hash == crypto.hash_token(device_code), CliLogin.kind == "device")
    )
    if grant is None or grant.state == "used":
        raise _error("invalid_grant", "The device code is unknown or used; log in again.")
    now = utcnow()
    if grant.expires_at < now:
        raise _error("expired_token", "The device code expired; log in again.")
    if grant.state == "denied":
        raise _error("access_denied", "The login was denied in the browser.")
    last, grant.last_poll_at = grant.last_poll_at, now
    db.flush()
    if last is not None and (now - last).total_seconds() < INTERVAL - 1:
        raise _error("slow_down", f"Poll at most every {INTERVAL} seconds.")
    if grant.state == "pending":
        raise _error("authorization_pending", "Waiting for the user to allow the login in the browser.")
    grant.state = "used"
    user = db.get(User, grant.user_id) if grant.user_id else None
    if user is None or user.disabled:
        raise _error("access_denied", "The user can no longer log in.")
    return user, grant.name
