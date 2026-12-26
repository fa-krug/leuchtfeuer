"""browser-approved CLI logins (loopback with PKCE, device code)

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-14 15:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0004'
down_revision: str | None = '0003'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('cli_logins',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('kind', sa.String(length=10), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=True),
    sa.Column('code_hash', sa.String(length=64), nullable=False),
    sa.Column('user_code', sa.String(length=8), nullable=True),
    sa.Column('code_challenge', sa.String(length=128), nullable=True),
    sa.Column('redirect_uri', sa.String(length=500), nullable=True),
    sa.Column('state', sa.String(length=10), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_poll_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_cli_logins_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_cli_logins')),
    sa.UniqueConstraint('code_hash', name=op.f('uq_cli_logins_code_hash'))
    )
    op.create_index(op.f('ix_cli_logins_expires_at'), 'cli_logins', ['expires_at'], unique=False)
    op.create_index(op.f('ix_cli_logins_user_code'), 'cli_logins', ['user_code'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_cli_logins_user_code'), table_name='cli_logins')
    op.drop_index(op.f('ix_cli_logins_expires_at'), table_name='cli_logins')
    op.drop_table('cli_logins')
