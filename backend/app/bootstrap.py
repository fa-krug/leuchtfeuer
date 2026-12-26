"""Startup: Alembic migrations (under an advisory lock), the default profile and the bootstrap admin user."""

from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text

from app.core.config import get_settings
from app.core.db import get_engine, session_scope
from app.services import profiles, users

log = logging.getLogger("leuchtfeuer.bootstrap")
BACKEND_DIR = Path(__file__).resolve().parent.parent
LOCK_ID = 0x1E0C47F


def alembic_config() -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", get_settings().database_url.replace("%", "%%"))
    return cfg


def migrate() -> None:
    engine = get_engine()
    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(:id)"), {"id": LOCK_ID})
        try:
            cfg = alembic_config()
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
            conn.commit()
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": LOCK_ID})
            conn.commit()


def seed() -> None:
    """Create the global measurement profile once (its first version) and the bootstrap admin user when no user
    exists; keep its password in step with ``LEUCHTFEUER_ADMIN_PASSWORD``."""
    db = session_scope()
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": LOCK_ID + 1})
        profiles.get_global(db)
        admin = users.ensure_bootstrap(db)
        db.commit()
    finally:
        db.close()
    if admin is not None and admin.must_change_password:
        log.warning(
            "The user %s still has the first-login password: log in and change it (or set LEUCHTFEUER_ADMIN_PASSWORD).",
            admin.username,
        )


def startup() -> None:
    migrate()
    seed()
