from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base, JsonType, new_id, utcnow

#: Token kinds and the prefix of their values.
TOKEN_PREFIXES = {"personal": "lfp", "ci": "lfci", "ingest": "lfi", "release": "lfo"}
SCOPES = ("read", "write", "admin")


class ApiToken(Base):
    """An API token; only the SHA-256 of its value is stored.

    * ``personal`` (``lfp_``): owned by a user (``user_id``) and acting as that user, with scopes ``read`` / ``write``
      / ``admin`` that can only narrow the owner's access; created by the user (``leuchtfeuer login``, the profile
      page) or by an admin for a user.
    * ``ci`` (``lfci_``): bound to one repository; uploads scans and reads their gate, nothing else.
    * ``ingest`` (``lfi_``): log ingest only; created by an admin.
    * ``release`` (``lfo_``): one-time token bound to one problem (``problem_id``); it can only mark that problem
      fixed (``POST /api/v1/problems/{id}/release``), works once and expires 14 days after it was created. Made on
      the problem page for the fix prompt's release step (:mod:`app.services.release_tokens`); never listed.
    """

    __tablename__ = "api_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(10))
    name: Mapped[str] = mapped_column(String(200))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    scopes: Mapped[list[str]] = mapped_column(JsonType, default=list)
    repository_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # The user a personal token acts as (ingest tokens: the admin who created it). Deleting the user deletes their
    # personal tokens (api/users.py); ingest tokens stay, without an owner.
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Release tokens: the one problem they may mark fixed. Deleting the problem deletes them.
    problem_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("problems.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # Who created it (a user name, a token's name, "admin" for LEUCHTFEUER_ADMIN_TOKEN).
    created_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)
