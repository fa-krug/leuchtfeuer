"""release tokens: one-time tokens (lfo_) bound to one problem, made for the fix prompt's release step

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-18 12:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("api_tokens", sa.Column("problem_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_api_tokens_problem_id_problems"), "api_tokens", "problems", ["problem_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index(op.f("ix_api_tokens_problem_id"), "api_tokens", ["problem_id"], unique=False)


def downgrade() -> None:
    op.execute(sa.text("DELETE FROM api_tokens WHERE kind = 'release'"))
    op.drop_index(op.f("ix_api_tokens_problem_id"), table_name="api_tokens")
    op.drop_constraint(op.f("fk_api_tokens_problem_id_problems"), "api_tokens", type_="foreignkey")
    op.drop_column("api_tokens", "problem_id")
