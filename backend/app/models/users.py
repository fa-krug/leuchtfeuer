from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, new_id, utcnow

#: Roles of a project member: ``viewer`` sees the project and handles its problems and findings (triage, mute,
#: fixed); ``maintainer`` also manages its repositories, CI tokens, releases, log services, profile and
#: subscriptions. Admins (``users.is_admin``) see and manage everything.
PROJECT_ROLES = ("viewer", "maintainer")


class User(Base):
    """A person who logs in to the web UI (or the CLI) with a password; only an Argon2id hash is stored."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    # Unique regardless of case; logins compare case-insensitively.
    username: Mapped[str] = mapped_column(String(100))
    display_name: Mapped[str] = mapped_column(String(200), default="")
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    # Every request but changing the password, logout and whoami answers 403 password_change_required.
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # Failed logins in a row; at 5 the account is locked for 15 minutes (``locked_until``).
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


Index("uq_users_username_lower", func.lower(User.username), unique=True)


class UserSession(Base):
    """A web UI session (cookie ``lf_session``): only the SHA-256 of the cookie's value is stored. It expires 30 days
    after its last use."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(300), nullable=True)


class ProjectMember(Base):
    """A user's role in a project (:data:`PROJECT_ROLES`)."""

    __tablename__ = "project_members"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)
    role: Mapped[str] = mapped_column(String(20), default="viewer")
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class CliLogin(Base):
    """A browser-approved CLI login (``leuchtfeuer login`` without a password).

    * ``loopback``: the user allowed it on ``/cli/login``; ``code_hash`` is the SHA-256 of the one-time code sent
      to the CLI's ``redirect_uri`` (2 minutes, single use, bound to the PKCE ``code_challenge``).
    * ``device``: the CLI asked for a code pair; ``code_hash`` is the SHA-256 of its secret ``device_code``, the
      user enters ``user_code`` on ``/cli/device`` (10 minutes).

    ``state``: ``pending`` (device, waiting for the user), ``approved``, ``denied``, ``used``.
    """

    __tablename__ = "cli_logins"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(10))
    name: Mapped[str] = mapped_column(String(200))
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_code: Mapped[str | None] = mapped_column(String(8), nullable=True, index=True)
    code_challenge: Mapped[str | None] = mapped_column(String(128), nullable=True)
    redirect_uri: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state: Mapped[str] = mapped_column(String(10), default="pending")
    expires_at: Mapped[datetime] = mapped_column(index=True)
    last_poll_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
