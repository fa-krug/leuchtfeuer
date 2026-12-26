"""personal e-mail subscriptions: the owner of a subscription sent to its user's own e-mail address

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-14 18:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("subscriptions", sa.Column("user_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_subscriptions_user_id_users"), "subscriptions", "users", ["user_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index(op.f("ix_subscriptions_user_id"), "subscriptions", ["user_id"], unique=False)


def downgrade() -> None:
    # Without their owner, personal subscriptions would be e-mail subscriptions without an address: drop them (their
    # notification deliveries go with them, ON DELETE CASCADE).
    op.execute(sa.text("DELETE FROM subscriptions WHERE user_id IS NOT NULL"))
    op.drop_index(op.f("ix_subscriptions_user_id"), table_name="subscriptions")
    op.drop_constraint(op.f("fk_subscriptions_user_id_users"), "subscriptions", type_="foreignkey")
    op.drop_column("subscriptions", "user_id")
