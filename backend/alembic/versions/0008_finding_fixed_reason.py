"""findings.fixed_reason: closed because the tool no longer runs, not because a scan showed it gone

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-27 12:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("fixed_reason", sa.String(length=20), nullable=True))


def downgrade() -> None:
    op.drop_column("findings", "fixed_reason")
