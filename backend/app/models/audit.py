from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Identity, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, JsonType, utcnow


class AuditEvent(Base):
    """Append-only audit log. UPDATE and DELETE are blocked by a database trigger (see migration)."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    # Who: the token's name (a web session: the user name; ``admin`` for LEUCHTFEUER_ADMIN_TOKEN, ``ci:<prefix>`` for
    # a CI token, ``scheduler`` for the worker) and the person: the one the client named (``X-Leuchtfeuer-Actor``), or
    # a personal token's user.
    token_name: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    actor: Mapped[str | None] = mapped_column(String(200), nullable=True)
    action: Mapped[str] = mapped_column(String(100), index=True)
    object_type: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)
    object_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    before: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    after: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
