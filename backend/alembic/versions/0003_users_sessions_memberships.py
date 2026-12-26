"""users, sessions, project memberships; tokens owned by users; share links removed

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-14 12:00:00.000000

The bootstrap admin user is created here when no user exists (``LEUCHTFEUER_ADMIN_USERNAME``, default ``admin``;
password ``LEUCHTFEUER_ADMIN_PASSWORD``, else ``admin`` with a forced change at the first login), and every
existing personal and ingest token is assigned to it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = '0003'
down_revision: str | None = '0002'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table('users',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('username', sa.String(length=100), nullable=False),
    sa.Column('display_name', sa.String(length=200), nullable=False),
    sa.Column('email', sa.String(length=320), nullable=True),
    sa.Column('password_hash', sa.String(length=255), nullable=False),
    sa.Column('is_admin', sa.Boolean(), nullable=False),
    sa.Column('must_change_password', sa.Boolean(), nullable=False),
    sa.Column('disabled', sa.Boolean(), nullable=False),
    sa.Column('failed_logins', sa.Integer(), nullable=False),
    sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('password_changed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_users'))
    )
    op.create_index('uq_users_username_lower', 'users', [sa.literal_column('lower(username)')], unique=True)
    op.create_table('user_sessions',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=True),
    sa.Column('user_agent', sa.String(length=300), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_user_sessions_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_user_sessions')),
    sa.UniqueConstraint('token_hash', name=op.f('uq_user_sessions_token_hash'))
    )
    op.create_index(op.f('ix_user_sessions_expires_at'), 'user_sessions', ['expires_at'], unique=False)
    op.create_index(op.f('ix_user_sessions_user_id'), 'user_sessions', ['user_id'], unique=False)
    op.create_table('project_members',
    sa.Column('project_id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('role', sa.String(length=20), nullable=False),
    sa.Column('created_by', sa.String(length=200), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_project_members_project_id_projects'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_project_members_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('project_id', 'user_id', name=op.f('pk_project_members'))
    )
    op.create_index(op.f('ix_project_members_user_id'), 'project_members', ['user_id'], unique=False)
    op.add_column('api_tokens', sa.Column('user_id', sa.Uuid(), nullable=True))
    op.create_index(op.f('ix_api_tokens_user_id'), 'api_tokens', ['user_id'], unique=False)
    op.create_foreign_key(op.f('fk_api_tokens_user_id_users'), 'api_tokens', 'users', ['user_id'], ['id'], ondelete='SET NULL')
    op.drop_index(op.f('ix_share_links_event_id'), table_name='share_links')
    op.drop_table('share_links')
    _bootstrap_admin()


def _bootstrap_admin() -> None:
    from argon2 import PasswordHasher

    conn = op.get_bind()
    if conn.execute(sa.text("SELECT count(*) FROM users")).scalar():
        return
    username = (os.environ.get("LEUCHTFEUER_ADMIN_USERNAME") or "admin").strip() or "admin"
    password = os.environ.get("LEUCHTFEUER_ADMIN_PASSWORD") or ""
    now = datetime.now(UTC)
    user_id = uuid.uuid4()
    conn.execute(
        sa.text(
            "INSERT INTO users (id, username, display_name, email, password_hash, is_admin, must_change_password,"
            " disabled, failed_logins, password_changed_at, created_at, updated_at)"
            " VALUES (:id, :username, 'Administrator', NULL, :hash, true, :must_change, false, 0, :changed, :now, :now)"
        ),
        {
            "id": user_id,
            "username": username,
            "hash": PasswordHasher().hash(password or "admin"),
            "must_change": not password,
            "changed": now if password else None,
            "now": now,
        },
    )
    conn.execute(
        sa.text("UPDATE api_tokens SET user_id = :id WHERE user_id IS NULL AND kind IN ('personal', 'ingest')"),
        {"id": user_id},
    )


def downgrade() -> None:
    op.create_table('share_links',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('event_id', sa.Uuid(), nullable=False),
    sa.Column('key_hash', sa.String(length=64), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('created_by', sa.String(length=200), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['event_id'], ['events.id'], name=op.f('fk_share_links_event_id_events'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_share_links')),
    sa.UniqueConstraint('key_hash', name=op.f('uq_share_links_key_hash'))
    )
    op.create_index(op.f('ix_share_links_event_id'), 'share_links', ['event_id'], unique=False)
    op.drop_constraint(op.f('fk_api_tokens_user_id_users'), 'api_tokens', type_='foreignkey')
    op.drop_index(op.f('ix_api_tokens_user_id'), table_name='api_tokens')
    op.drop_column('api_tokens', 'user_id')
    op.drop_index(op.f('ix_project_members_user_id'), table_name='project_members')
    op.drop_table('project_members')
    op.drop_index(op.f('ix_user_sessions_user_id'), table_name='user_sessions')
    op.drop_index(op.f('ix_user_sessions_expires_at'), table_name='user_sessions')
    op.drop_table('user_sessions')
    op.drop_index('uq_users_username_lower', table_name='users')
    op.drop_table('users')
