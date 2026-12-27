from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy import text as sa_text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, JsonType, new_id, utcnow

OPEN_STATUSES = ("open", "confirmed")
#: Set by Leuchtfeuer when a finding is gone (``fixed``: from the default branch; ``branch_closed``: the branches it was
#: seen on ended without it reaching the default branch); a scan that shows it again opens it again.
REOPENS = ("fixed", "branch_closed")
CLOSED_TRIAGE = ("false_positive", "accepted_risk", "wont_fix")


class Rule(Base):
    __tablename__ = "rules"
    __table_args__ = (UniqueConstraint("tool", "rule_id"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    tool: Mapped[str] = mapped_column(String(100))
    rule_id: Mapped[str] = mapped_column(String(300))
    name: Mapped[str] = mapped_column(String(500), default="")
    short_description: Mapped[str] = mapped_column(Text, default="")
    help_text: Mapped[str] = mapped_column(Text, default="")
    help_uri: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    cwe: Mapped[list[str]] = mapped_column(JsonType, default=list)
    tags: Mapped[list[str]] = mapped_column(JsonType, default=list)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("repository_id", "fingerprint"),
        Index("ix_findings_repo_status", "repository_id", "status"),
        Index("ix_findings_tool_rule", "tool", "rule_id"),
        # Retention: fixed findings whose occurrences are due for removal (services/occurrences.py).
        Index("ix_findings_fixed_at", "fixed_at", postgresql_where="status = 'fixed'"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    repository_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("repositories.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(128))
    tool: Mapped[str] = mapped_column(String(100))
    rule_id: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(20))
    kpi: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))
    cwe: Mapped[list[str]] = mapped_column(JsonType, default=list)
    message: Mapped[str] = mapped_column(Text, default="")
    file: Mapped[str] = mapped_column(String(1000), default="")
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Dynamic findings (category dast): "<METHOD> <route template>", shown in place of file:line; they have no
    # file (the handler in the code, when known, is in ``properties``).
    route: Mapped[str | None] = mapped_column(String(600), nullable=True)
    snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="open")
    labels: Mapped[list[str]] = mapped_column(JsonType, default=list)
    is_legacy: Mapped[bool] = mapped_column(Boolean, default=False)
    # Open on the reference: the default branch, or for dynamic findings the staging target, whose scans set and
    # clear it. Lists, KPIs and advisories count what is on the reference.
    on_default_branch: Mapped[bool] = mapped_column(Boolean, default=False)
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)
    suppression_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)
    suppression_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    accepted_until: Mapped[datetime | None] = mapped_column(nullable=True)
    # Who accepted the risk: the token's name, and the person behind the client when it said so.
    accepted_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    first_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_commit: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fixed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    fixed_scan_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    # Why it is ``fixed`` when no run of its tool showed it gone: ``no_files`` (the repository has no file the
    # tool checks any more) or ``tool_disabled`` (nobody knows whether the problem is still there).
    fixed_reason: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # Its occurrences were removed a month after it was fixed (services/occurrences.py). It existed from the
    # scan that first saw it until the scan that fixed it (their times): a baseline scan in between still
    # counts it as present, so an old branch never meets it as new.
    occurrences_pruned_from: Mapped[datetime | None] = mapped_column(nullable=True)
    occurrences_pruned_until: Mapped[datetime | None] = mapped_column(nullable=True)
    properties: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    # Its keys besides the fingerprint: ``leuchtfeuer/moved`` (its flagged code, without its file) and
    # ``leuchtfeuer/scope`` (the function it is about). A new finding with a key of a baseline finding that a scan
    # no longer reports is that finding carried over (moved, or its function edited), not new.
    continuity: Mapped[dict[str, str]] = mapped_column(JsonType, default=dict, server_default=sa_text("'{}'"))


class FindingOccurrence(Base):
    __tablename__ = "finding_occurrences"
    __table_args__ = (UniqueConstraint("finding_id", "scan_id"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    file: Mapped[str] = mapped_column(String(1000), default="")
    start_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    start_column: Mapped[int | None] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text, default="")
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)


class TriageDecision(Base):
    __tablename__ = "triage_decisions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20))
    previous_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    labels: Mapped[list[str]] = mapped_column(JsonType, default=list)
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The token that decided ("scheduler" for an expired risk) and the person behind its client, if given.
    token_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    actor: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
