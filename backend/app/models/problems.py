from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, JsonType, new_id, utcnow

#: Event types, in the order of the documentation.
EVENT_TYPES = (
    "gate_failed",
    "findings_new",
    "cve_new",
    "dependencies_outdated",
    "pipeline_failed",
    "pipeline_standard",
    "dast_findings",
    "bug",
    "accepted_risk_expired",
)
#: ``open``: someone should act; ``fixed``: a later upload (or quiet period) shows it gone; ``triaged``: what is
#: left is triaged (false positive, accepted risk, VEX); ``dismissed``: a person closed it.
PROBLEM_STATES = ("open", "fixed", "triaged", "dismissed")


class Problem(Base):
    """Something open a fixer should act on, recognized again by its ``key`` within the project (``gate:<repo>:
    <branch>``, ``cve:repo:<repo>:<package>``, ``bug:<service>:<fingerprint>`` ...). Raising it (new, back after it
    was fixed, or with new items) creates an :class:`Event`."""

    __tablename__ = "problems"
    __table_args__ = (
        UniqueConstraint("project_id", "key"),
        Index("ix_problems_project_state", "project_id", "state"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True, index=True
    )
    type: Mapped[str] = mapped_column(String(40))
    key: Mapped[str] = mapped_column(String(300))
    state: Mapped[str] = mapped_column(String(20), default="open")
    branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    commit: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # What the problem consists of (finding fingerprints, vulnerability ids, packages, jobs): an item it did not
    # have yet raises it again while it is open.
    items: Mapped[list[str]] = mapped_column(JsonType, default=list)
    details: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # Why it left ``open`` (``gate passed``, ``branch ended``, the reason a person gave ...) and who did it.
    resolution: Mapped[str | None] = mapped_column(String(500), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    last_event_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)


class Event(Base):
    """A notification: one raise of a problem, with its texts as they were then. Its state is its problem's."""

    __tablename__ = "events"
    __table_args__ = (Index("ix_events_project_created", "project_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    problem_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("problems.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True
    )
    type: Mapped[str] = mapped_column(String(40), index=True)
    branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    commit: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(String(500))
    details: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    prompt: Mapped[str] = mapped_column(Text)
    handoff: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class Subscription(Base):
    """Where events go: a webhook or an e-mail address, for one project or the whole instance (``project_id``
    null). The webhook's secret and custom headers are stored encrypted and never returned."""

    __tablename__ = "subscriptions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(200), default="")
    kind: Mapped[str] = mapped_column(String(10))  # webhook | email
    url: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    format: Mapped[str | None] = mapped_column(String(20), nullable=True)  # json | github-dispatch | gitlab-trigger
    secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    headers_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    # gitlab-trigger: the ref the pipeline runs on.
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    # A personal e-mail subscription: its owner, whose own e-mail address (the user record's, at sending time) gets
    # the mails; ``email`` stays empty. Deleted with the user.
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # Empty: every event type.
    event_types: Mapped[list[str]] = mapped_column(JsonType, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)


class UnknownService(Base):
    """Log records of a ``service.name`` no project lists: counted and dropped."""

    __tablename__ = "ingest_unknown_services"

    service: Mapped[str] = mapped_column(String(255), primary_key=True)
    records: Mapped[int] = mapped_column(BigInteger, default=0)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)


#: ``queued``: handed to the worker (it retries failures); ``delivered``: sent; ``skipped``: the subscription was
#: deleted or disabled before it ran; ``suppressed``: not sent, the same problem went to the subscription within
#: the notification cooldown (instance setting ``notify_cooldown_hours``).
DELIVERY_STATES = ("queued", "delivered", "skipped", "suppressed")


class Delivery(Base):
    """One event for one subscription: queued for the worker, or suppressed by the repeat cooldown."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (Index("ix_notification_deliveries_repeat", "subscription_id", "problem_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), index=True)
    problem_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("problems.id", ondelete="CASCADE"))
    subscription_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("subscriptions.id", ondelete="CASCADE"))
    state: Mapped[str] = mapped_column(String(20), default="queued")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)


class LogPattern(Base):
    """A plain error line (no exception, no stack trace) counted silently until it occurred
    ``otlp.PLAIN_THRESHOLD`` times within ``otlp.PLAIN_WINDOW``; then it becomes a ``bug`` problem."""

    __tablename__ = "log_patterns"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    key: Mapped[str] = mapped_column(String(300), primary_key=True)
    service: Mapped[str] = mapped_column(String(255))
    # The latest sample's details (as a bug problem would carry them).
    details: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    # ISO times of the latest occurrences inside the window (at most the threshold).
    recent: Mapped[list[str]] = mapped_column(JsonType, default=list)
    occurrences: Mapped[int] = mapped_column(Integer, default=0)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class ServiceVersion(Base):
    """The ``service.version`` a project's service currently logs with, and since when: a ``bug`` pattern not
    seen for a day since a new version started counts as fixed."""

    __tablename__ = "log_service_versions"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    service: Mapped[str] = mapped_column(String(255), primary_key=True)
    version: Mapped[str] = mapped_column(String(100))
    # The version before (null until a change was seen).
    previous_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    # The first record of ``version``.
    version_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
