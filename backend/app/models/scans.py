from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, Float, ForeignKey, Index, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, JsonType, new_id, utcnow


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_repo_branch_created", "repository_id", "branch", "created_at"),
        # The latest finished default-branch scan of a repository, read for every KPI computation.
        Index(
            "ix_scans_repo_default_done_created",
            "repository_id",
            "created_at",
            postgresql_where="is_default_branch AND status = 'done'",
        ),
        # The previous staging scan of a target (the baseline of the next one).
        Index(
            "ix_scans_staging_target_created",
            "repository_id",
            "target_url",
            "created_at",
            postgresql_where="kind = 'staging'",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    repository_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    commit_sha: Mapped[str] = mapped_column(String(64), index=True)
    branch: Mapped[str] = mapped_column(String(255))
    target_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    merge_base_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mr_id: Mapped[str | None] = mapped_column(String(50), nullable=True)
    pipeline_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    pipeline_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    # What started the pipeline: push | merge_request | schedule (None: not reported). A scheduled scan of the
    # default branch raises ``findings_new`` for its new findings instead of ``gate_failed``.
    trigger: Mapped[str | None] = mapped_column(String(20), nullable=True)
    is_default_branch: Mapped[bool] = mapped_column(Boolean, default=False)
    # ci: a pipeline's code scans; staging: a dynamic test of a staging target, which is never a baseline of a ci
    # scan and whose baseline is the previous staging scan of the same target (repository and URL).
    kind: Mapped[str] = mapped_column(String(10), default="ci", server_default="ci")
    # The target's base URL (staging scans).
    target_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    baseline_scan_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    cli_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    catalog_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    scanner_image: Mapped[str | None] = mapped_column(String(500), nullable=True)
    tool_versions: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    db_versions: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    profile_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    profile_snapshot: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    sarif_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="processing")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    gate_status: Mapped[str] = mapped_column(String(20), default="not_evaluated")
    gate_results: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, default=list)
    summary: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    coverage_overall: Mapped[float | None] = mapped_column(Float, nullable=True)
    coverage_changed: Mapped[float | None] = mapped_column(Float, nullable=True)
    stats: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    full_history_secrets: Mapped[bool] = mapped_column(Boolean, default=False)
    token_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    processed_at: Mapped[datetime | None] = mapped_column(nullable=True)


class ScanArtifact(Base):
    """Raw uploaded artifacts (normalized SARIF, JUnit, coverage, SBOM), gzip-compressed."""

    __tablename__ = "scan_artifacts"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(20))  # sarif | junit | coverage | sbom
    tool: Mapped[str | None] = mapped_column(String(100), nullable=True)
    path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    fmt: Mapped[str | None] = mapped_column(String(30), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64))
    content_gz: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
