from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, JsonType, new_id, utcnow


class Release(Base):
    __tablename__ = "releases"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(100))
    released_at: Mapped[datetime] = mapped_column(default=utcnow)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ReleaseImage(Base):
    __tablename__ = "release_images"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    release_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("releases.id", ondelete="CASCADE"), index=True)
    ref: Mapped[str] = mapped_column(String(1000))
    digest: Mapped[str | None] = mapped_column(String(100), nullable=True)
    # pending: no SBOM yet; ready: its SBOM arrived from CI (``POST /ci/sbom``)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    sbom_cyclonedx_gz: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    sbom_spdx_gz: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    package_count: Mapped[int] = mapped_column(Integer, default=0)
    last_scanned_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The last vulnerability check (POST /ci/vulnerabilities); None until the first, which is the baseline.
    vulnerabilities_checked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The repository the image is built from, when known.
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Package(Base):
    """Packages from stored SBOMs: release images or default-branch source SBOMs (``scan_id``)."""

    __tablename__ = "packages"
    __table_args__ = (Index("ix_packages_name_version", "name", "version"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    release_image_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("release_images.id", ondelete="CASCADE"), nullable=True, index=True
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(500))
    version: Mapped[str] = mapped_column(String(200), default="")
    type: Mapped[str] = mapped_column(String(50), default="")
    purl: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    licenses: Mapped[list[str]] = mapped_column(JsonType, default=list)


class VulnerabilityMatch(Base):
    __tablename__ = "vulnerability_matches"
    __table_args__ = (Index("ix_vuln_vuln_id", "vuln_id"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    release_image_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("release_images.id", ondelete="CASCADE"), nullable=True, index=True
    )
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True, index=True
    )
    target_key: Mapped[str] = mapped_column(String(300), unique=True)  # dedupe key
    vuln_id: Mapped[str] = mapped_column(String(100))
    aliases: Mapped[list[str]] = mapped_column(JsonType, default=list)
    package_name: Mapped[str] = mapped_column(String(500))
    package_version: Mapped[str] = mapped_column(String(200), default="")
    package_type: Mapped[str] = mapped_column(String(50), default="")
    purl: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(200), nullable=True)
    severity: Mapped[str] = mapped_column(String(10), default="medium")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(nullable=True)
    vex_status: Mapped[str] = mapped_column(String(30), default="under_investigation")
    vex_justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    vex_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    vex_at: Mapped[datetime | None] = mapped_column(nullable=True)
    notified_at: Mapped[datetime | None] = mapped_column(nullable=True)
