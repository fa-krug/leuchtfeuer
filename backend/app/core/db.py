from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from functools import lru_cache

from sqlalchemy import JSON, ColumnElement, DateTime, MetaData, String, any_, cast, create_engine, func, literal
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings

NAMING = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}
JsonType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING)
    type_annotation_map = {datetime: DateTime(timezone=True)}


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> uuid.UUID:
    return uuid.uuid4()


def any_of(values: list[str]) -> ColumnElement[str]:
    """``column == any_of(values)``: one array parameter instead of ``IN (...)`` with one per value.

    PostgreSQL allows at most 65,535 parameters per statement, so ``in_()`` over the fingerprints of
    a large scan fails; an array parameter has no such limit and plans once for any length.
    """
    return any_(literal(list(values), ARRAY(String)))


#: ``id_prefix`` query parameters: the start of an id (hex, hyphens ignored), at least 6 hex digits.
ID_PREFIX_PATTERN = r"^(?:[0-9a-fA-F]-?){6,32}$"
ID_PREFIX_DESCRIPTION = (
    "The start of the id (at least 6 hex digits, hyphens ignored), e.g. the 8 characters prompts show. Every match is"
    " returned; a unique prefix gives one item."
)


def id_prefix_condition(column: ColumnElement[uuid.UUID], prefix: str) -> ColumnElement[bool]:
    """``column`` (a UUID) starts with ``prefix`` (hex digits, hyphens ignored, any case)."""
    digits = prefix.replace("-", "").lower()
    return func.replace(cast(column, String), "-", "").like(digits + "%")


@lru_cache
def get_engine() -> Engine:
    return create_engine(get_settings().database_url, pool_pre_ping=True, pool_size=10, max_overflow=20)


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    # Imported here: the models import this module. Every session reports the KPI inputs its commits
    # changed, so the projects' KPI snapshots follow every change.
    from app.services import kpichanges

    maker = sessionmaker(bind=get_engine(), expire_on_commit=False, autoflush=False)
    kpichanges.watch(maker)
    return maker


def get_db() -> Iterator[Session]:
    db = get_sessionmaker()()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def session_scope() -> Session:
    return get_sessionmaker()()
