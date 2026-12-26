"""The append-only audit log: every change records who made it, what changed (before/after) and from where."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditEvent


@dataclass(frozen=True)
class Actor:
    """Who made a change: the token's name (``admin``, ``ci:<prefix>``, ``scheduler`` ...) and the person behind
    the client, when it named one."""

    token_name: str
    actor: str | None = None

    @property
    def label(self) -> str:
        """``token`` or ``token (person)``: for fields that keep one string."""
        return f"{self.token_name} ({self.actor})" if self.actor else self.token_name


CI = Actor("ci")
SCHEDULER = Actor("scheduler")
SYSTEM = Actor("system")


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [_jsonable(v) for v in value]
    return str(value)


def record(
    db: Session,
    action: str,
    *,
    by: Actor = SYSTEM,
    object_type: str | None = None,
    object_id: str | uuid.UUID | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    ip: str | None = None,
) -> AuditEvent:
    """Append an audit event. Never pass secrets in ``before``/``after``."""
    event = AuditEvent(
        token_name=by.token_name,
        actor=by.actor,
        action=action,
        object_type=object_type,
        object_id=str(object_id) if object_id is not None else None,
        before=_jsonable(before),
        after=_jsonable(after),
        ip=ip,
    )
    db.add(event)
    return event
