from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import BigInteger, Date, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base, JsonType, new_id, utcnow


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    owner: Mapped[str] = mapped_column(String(200), default="")
    """Free-text owner (team or person)."""
    description: Mapped[str] = mapped_column(Text, default="")
    # The OpenTelemetry ``service.name`` values of the project's running applications (``ohana/worker``, or
    # ``ohana/*`` for every service of a compose project): logs of these services become its ``bug`` events.
    services: Mapped[list[str]] = mapped_column(JsonType, default=list, server_default="[]")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    repositories: Mapped[list[Repository]] = relationship(back_populates="project", cascade="all,delete")


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("project_id", "path"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    # Metadata only (links in reports): where the repository lives. Leuchtfeuer never connects to it.
    provider_kind: Mapped[str] = mapped_column(String(10), default="gitlab")  # gitlab | github
    path: Mapped[str] = mapped_column(String(500))  # group/sub/project or owner/repo
    url: Mapped[str] = mapped_column(String(1000), default="")
    default_branch: Mapped[str] = mapped_column(String(255), default="main")
    # Detected languages, as reported by the CLI.
    languages: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    baseline_scan_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    legacy_marked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The last comparison of the repository's uploaded CI file with the standard Leuchtfeuer jobs
    # (services/pipeline_standard.py): state, differences, when; None until first uploaded.
    pipeline_check: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True, default=None)
    # The last vulnerability check of the repository's source SBOM (POST /ci/vulnerabilities); None until the first,
    # which is the baseline: its matches open their problems without events.
    vulnerabilities_checked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    project: Mapped[Project] = relationship(back_populates="repositories")


class DependencyHold(Base):
    """A direct dependency of the repository that stays where it is (:mod:`app.services.depholds`): every newer
    version, or those from ``below`` on, is held for ``reason`` until ``expires_at`` (None: until removed)."""

    __tablename__ = "dependency_holds"
    __table_args__ = (UniqueConstraint("repository_id", "ecosystem", "name"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    repository_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    ecosystem: Mapped[str] = mapped_column(String(10))  # npm | pypi | go
    # pypi names normalized (PEP 503), the others as given.
    name: Mapped[str] = mapped_column(String(300))
    # Exclusive version ceiling (``7``, ``v1.2``); None: every newer version is held.
    below: Mapped[str | None] = mapped_column(String(100), nullable=True)
    reason: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    # What the last dependency check (POST /ci/dependencies) saw for the package.
    current: Mapped[str | None] = mapped_column(String(200), nullable=True)
    latest: Mapped[str | None] = mapped_column(String(200), nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(nullable=True)

    @property
    def active(self) -> bool:
        """No expiry, or one in the future."""
        return self.expires_at is None or self.expires_at > utcnow()


class MeasurementProfile(Base):
    """``scope=global`` holds the full default profile, ``scope=project`` a partial override."""

    __tablename__ = "measurement_profiles"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    scope: Mapped[str] = mapped_column(String(10))
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), unique=True, nullable=True
    )
    version: Mapped[int] = mapped_column(Integer, default=1)
    content: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_by: Mapped[str | None] = mapped_column(String(200), nullable=True)


class ProfileVersion(Base):
    __tablename__ = "profile_versions"
    __table_args__ = (UniqueConstraint("profile_id", "version"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    profile_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("measurement_profiles.id", ondelete="CASCADE"))
    version: Mapped[int] = mapped_column(Integer)
    content: Mapped[dict[str, Any]] = mapped_column(JsonType)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)


class KpiSnapshot(Base):
    """Daily KPI value per repository (``scope_key`` = repository id) or project (``scope_key='project'``)."""

    __tablename__ = "kpi_snapshots"
    __table_args__ = (UniqueConstraint("project_id", "scope_key", "day", "kpi"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    scope_key: Mapped[str] = mapped_column(String(40))
    day: Mapped[date] = mapped_column(Date)
    kpi: Mapped[str] = mapped_column(String(20))
    grade: Mapped[str | None] = mapped_column(String(1), nullable=True)
    value: Mapped[float | None] = mapped_column(Float, nullable=True)


class KpiState(Base):
    """The current KPI snapshot of a project: what the API returns, refreshed when its inputs change.

    A change to anything the KPIs are computed from counts ``requested`` up (after its commit); the worker
    refreshes the project and stores the request it covered. ``requested > covered`` means a refresh is
    pending: readers then compute the KPIs live instead, so nobody reads an outdated snapshot.
    """

    __tablename__ = "kpi_states"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    # services.kpis.project_kpis as JSON (repository and release ids as strings); None until first computed.
    data: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    version: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    computed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    requested: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    covered: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    claimed_at: Mapped[datetime | None] = mapped_column(nullable=True)
