"""Users, their logins and their web sessions.

* The **bootstrap admin** (:func:`ensure_bootstrap`, run at every start): created when no user exists, named
  ``LEUCHTFEUER_ADMIN_USERNAME`` (default ``admin``). With ``LEUCHTFEUER_ADMIN_PASSWORD`` it gets that password and
  no forced change, and its password follows the variable at every start (the environment manages it: changing it
  in the UI or the API is refused). Without it the password is ``admin`` and must be changed at the first login.
* **Logins** (:func:`authenticate`): names compare case-insensitively; 5 failures in a row lock the account for 15
  minutes; disabled users and unknown names fail like a wrong password.
* **Sessions** (:func:`create_session`, :func:`session_user`): a random cookie value, only its SHA-256 stored,
  valid 30 days after its last use (renewed at most once an hour). A password change ends the user's other
  sessions; a reset by an admin, disabling the user or deleting it end all of them.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.auth import passwords
from app.core import crypto
from app.core.config import get_settings
from app.core.db import utcnow
from app.core.errors import ApiError
from app.models import ApiToken, ProjectMember, User, UserSession

log = logging.getLogger(__name__)

MAX_FAILURES = 5
LOCKOUT = timedelta(minutes=15)
SESSION_DAYS = 30
#: A session's expiry is pushed forward at most this often (one write per hour of use, not per request).
SESSION_RENEW = timedelta(hours=1)
# The documented first-login password; it must be changed before anything else works.
DEFAULT_PASSWORD = "admin"  # noqa: S105


def by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.strip().lower()))


def bootstrap_username() -> str:
    return get_settings().admin_username


def password_from_env(user: User) -> bool:
    """Whether the environment manages ``user``'s password (the bootstrap admin with LEUCHTFEUER_ADMIN_PASSWORD)."""
    settings = get_settings()
    return bool(settings.admin_password) and user.username.lower() == settings.admin_username.lower()


def first_login_pending(db: Session) -> str | None:
    """The bootstrap admin's name while it still has the built-in first-login password (no
    ``LEUCHTFEUER_ADMIN_PASSWORD``, never changed or reset: ``password_changed_at`` is empty, and only
    :func:`ensure_bootstrap` creates a user without it), else None. One indexed query, no password hashing: the login
    page shows the first-login hint with it."""
    settings = get_settings()
    if settings.admin_password:
        return None
    return db.scalar(
        select(User.username).where(
            func.lower(User.username) == settings.admin_username.lower(),
            User.must_change_password.is_(True),
            User.password_changed_at.is_(None),
            User.disabled.is_(False),
        )
    )


def ensure_bootstrap(db: Session) -> User | None:
    """Create the bootstrap admin when no user exists, and keep its password in step with
    ``LEUCHTFEUER_ADMIN_PASSWORD``. Idempotent; returns the bootstrap user (None when it was deleted or renamed and
    other users exist)."""
    settings = get_settings()
    user = by_username(db, settings.admin_username)
    env_password = settings.admin_password
    if user is None:
        if db.scalar(select(func.count(User.id))) and not env_password:
            return None
        user = User(
            username=settings.admin_username,
            display_name="Administrator",
            password_hash=passwords.hash_password(env_password or DEFAULT_PASSWORD),
            is_admin=True,
            must_change_password=not env_password,
            password_changed_at=utcnow() if env_password else None,
        )
        db.add(user)
        db.flush()
        # Personal and ingest tokens without an owner (made before users existed) belong to the bootstrap admin.
        for tok in db.scalars(
            select(ApiToken).where(ApiToken.user_id.is_(None), ApiToken.kind.in_(("personal", "ingest")))
        ):
            tok.user_id = user.id
        log.info("created the bootstrap admin user %s", user.username)
        return user
    if env_password and not passwords.verify(user.password_hash, env_password):
        user.password_hash = passwords.hash_password(env_password)
        user.must_change_password = False
        user.failed_logins = 0
        user.locked_until = None
        user.password_changed_at = utcnow()
        end_sessions(db, user.id)
        log.info("the password of %s follows LEUCHTFEUER_ADMIN_PASSWORD", user.username)
    elif env_password and user.must_change_password:
        user.must_change_password = False
    return user


# --- logins ---------------------------------------------------------------------------------------------------
@dataclass
class LoginFailed(Exception):
    """A refused login: ``code`` ``invalid_credentials`` (401) or ``account_locked`` (429)."""

    code: str
    until: datetime | None = None
    #: This failure locked the account (it was not locked before).
    newly_locked: bool = False

    def error(self) -> ApiError:
        if self.code == "account_locked":
            return ApiError(
                429, "account_locked", "Too many failed logins: the account is locked for 15 minutes. Try again later."
            )
        return ApiError(401, "invalid_credentials", "The user name or the password is wrong.")


def authenticate(db: Session, username: str, password: str) -> User:
    """The user behind ``username`` / ``password``; raises :class:`LoginFailed`. Counts failures (the caller commits
    them even when the request fails) and records the login."""
    now = utcnow()
    user = by_username(db, username) if username.strip() else None
    if user is None:
        passwords.burn(password)
        raise LoginFailed("invalid_credentials")
    if user.locked_until is not None and user.locked_until > now:
        raise LoginFailed("account_locked", user.locked_until)
    if not passwords.verify(user.password_hash, password) or user.disabled:
        if not user.disabled:
            user.failed_logins += 1
            if user.failed_logins >= MAX_FAILURES:
                user.failed_logins = 0
                user.locked_until = now + LOCKOUT
                db.flush()
                raise LoginFailed("account_locked", user.locked_until, newly_locked=True)
            db.flush()
        raise LoginFailed("invalid_credentials")
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    return user


def set_password(db: Session, user: User, new_password: str, *, keep_session: uuid.UUID | None = None) -> None:
    """The user changes their own password: checked against the policy, the forced change ends, other sessions end."""
    if password_from_env(user):
        raise ApiError(
            409,
            "password_managed_by_env",
            "This user's password is set by LEUCHTFEUER_ADMIN_PASSWORD; change it there.",
        )
    passwords.check_policy(new_password, username=user.username)
    if passwords.verify(user.password_hash, new_password):
        raise ApiError(422, "weak_password", "The new password must differ from the current one.")
    user.password_hash = passwords.hash_password(new_password)
    user.must_change_password = False
    user.password_changed_at = utcnow()
    end_sessions(db, user.id, keep=keep_session)


def reset_password(db: Session, user: User, new_password: str) -> None:
    """An admin sets a user's password: the user must change it at the next login, every session ends."""
    if password_from_env(user):
        raise ApiError(
            409,
            "password_managed_by_env",
            "This user's password is set by LEUCHTFEUER_ADMIN_PASSWORD; change it there.",
        )
    passwords.check_policy(new_password, username=user.username)
    user.password_hash = passwords.hash_password(new_password)
    user.must_change_password = True
    user.failed_logins = 0
    user.locked_until = None
    user.password_changed_at = utcnow()
    end_sessions(db, user.id)


def active_admins(db: Session, *, excluding: uuid.UUID | None = None) -> int:
    q = select(func.count(User.id)).where(User.is_admin.is_(True), User.disabled.is_(False))
    if excluding is not None:
        q = q.where(User.id != excluding)
    return int(db.scalar(q) or 0)


def memberships(db: Session, user_id: uuid.UUID) -> dict[uuid.UUID, str]:
    return {
        pid: role
        for pid, role in db.execute(
            select(ProjectMember.project_id, ProjectMember.role).where(ProjectMember.user_id == user_id)
        )
    }


# --- sessions -------------------------------------------------------------------------------------------------
def create_session(
    db: Session, user: User, *, ip: str | None = None, user_agent: str | None = None
) -> tuple[str, UserSession]:
    """A new session; returns the cookie value (shown once, only its hash is stored) and the row."""
    raw = secrets.token_urlsafe(32)
    now = utcnow()
    row = UserSession(
        user_id=user.id,
        token_hash=crypto.hash_token(raw),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(days=SESSION_DAYS),
        ip=ip,
        user_agent=(user_agent or "")[:300] or None,
    )
    db.add(row)
    db.flush()
    return raw, row


def session_user(db: Session, raw: str) -> tuple[UserSession, User, bool] | None:
    """The session and user behind a cookie value, and whether the expiry was renewed (the cookie is then set again);
    None when unknown, expired or the user is disabled."""
    row = db.scalar(select(UserSession).where(UserSession.token_hash == crypto.hash_token(raw)))
    now = utcnow()
    if row is None or row.expires_at <= now:
        return None
    user = db.get(User, row.user_id)
    if user is None or user.disabled:
        return None
    renewed = now - row.last_seen_at >= SESSION_RENEW
    if renewed:
        row.last_seen_at = now
        row.expires_at = now + timedelta(days=SESSION_DAYS)
    return row, user, renewed


def end_session(db: Session, raw: str) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == crypto.hash_token(raw)))


def end_sessions(db: Session, user_id: uuid.UUID, *, keep: uuid.UUID | None = None) -> None:
    q = delete(UserSession).where(UserSession.user_id == user_id)
    if keep is not None:
        q = q.where(UserSession.id != keep)
    db.execute(q)


def purge_sessions(db: Session) -> int:
    """Delete expired sessions (the daily retention job)."""
    return db.execute(delete(UserSession).where(UserSession.expires_at <= utcnow())).rowcount or 0  # type: ignore[attr-defined]
