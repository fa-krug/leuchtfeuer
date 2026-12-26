"""dependency holds: direct dependencies of a repository held back with a reason

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-14 21:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "dependency_holds",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("repository_id", sa.Uuid(), nullable=False),
        sa.Column("ecosystem", sa.String(length=10), nullable=False),
        sa.Column("name", sa.String(length=300), nullable=False),
        sa.Column("below", sa.String(length=100), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("current", sa.String(length=200), nullable=True),
        sa.Column("latest", sa.String(length=200), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["repository_id"],
            ["repositories.id"],
            name=op.f("fk_dependency_holds_repository_id_repositories"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_dependency_holds")),
        sa.UniqueConstraint("repository_id", "ecosystem", "name", name=op.f("uq_dependency_holds_repository_id")),
    )
    op.create_index(
        op.f("ix_dependency_holds_repository_id"), "dependency_holds", ["repository_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_dependency_holds_repository_id"), table_name="dependency_holds")
    op.drop_table("dependency_holds")
