"""One-time release tokens (``lfo_``): the problem page's fix prompt ends with a release step that marks the problem
fixed once the fix is released, without a login.

A release token is bound to one problem, can only mark that problem fixed (``POST /api/v1/problems/{id}/release``),
works once and expires :data:`TTL` after it was created. Only its SHA-256 is stored; it is never listed with the
other tokens. Using it on a problem that is closed already changes nothing (the token is consumed all the same).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.db import utcnow
from app.core.errors import ApiError
from app.models import ApiToken, Problem
from app.models.tokens import TOKEN_PREFIXES
from app.services import audit, problems
from app.services.audit import Actor

KIND = "release"
#: How long a release token works.
TTL = timedelta(days=14)
#: Expired release tokens are deleted by the retention job this long after they expired.
KEEP_EXPIRED = timedelta(days=30)


@dataclass(frozen=True)
class Issued:
    """A new release token: its value (shown once) and when it expires."""

    token: str
    row: ApiToken

    @property
    def expires_at(self) -> datetime:
        assert self.row.expires_at is not None
        return self.row.expires_at


def issue(db: Session, problem: Problem, *, by: Actor, user_id: uuid.UUID | None = None) -> Issued:
    """A one-time token that marks ``problem`` fixed; only an open problem gets one (409 ``problem_closed``)."""
    if problem.state != "open":
        raise ApiError(409, "problem_closed", "The problem is not open; a release token can only close an open one.")
    raw = crypto.new_token(TOKEN_PREFIXES[KIND])
    tok = ApiToken(
        kind=KIND,
        name=f"release:{str(problem.id)[:8]}",
        token_hash=crypto.hash_token(raw),
        prefix=raw[:12],
        scopes=[],
        problem_id=problem.id,
        user_id=user_id,
        created_by=by.label,
        expires_at=utcnow() + TTL,
    )
    db.add(tok)
    db.flush()
    audit.record(
        db,
        "token.created",
        by=by,
        object_type="token",
        object_id=tok.id,
        after={
            "name": tok.name,
            "kind": KIND,
            "prefix": tok.prefix,
            "problem_id": str(problem.id),
            "expires_at": tok.expires_at,
        },
    )
    return Issued(raw, tok)


def _invalid() -> ApiError:
    # One answer for every failure: it does not tell which check failed.
    return ApiError(401, "invalid_token", "The release token is unknown, used, expired or not for this problem.")


def use(db: Session, problem_id: uuid.UUID, raw: str | None, *, reason: str | None = None) -> Problem:
    """Consume the release token ``raw`` for the problem: mark it fixed when it is open (audited), leave it as it is
    when it is closed already. Any wrong, used, expired or foreign token: 401 ``invalid_token``."""
    if not raw or not raw.startswith(TOKEN_PREFIXES[KIND] + "_"):
        raise _invalid()
    tok = db.scalar(
        select(ApiToken).where(ApiToken.token_hash == crypto.hash_token(raw), ApiToken.kind == KIND).with_for_update()
    )
    now = utcnow()
    if (
        tok is None
        or tok.problem_id is None
        or tok.problem_id != problem_id
        or tok.revoked_at is not None
        or (tok.expires_at is not None and tok.expires_at <= now)
    ):
        raise _invalid()
    problem = db.get(Problem, tok.problem_id)
    if problem is None:
        raise _invalid()
    tok.revoked_at = now
    tok.last_used_at = now
    by = Actor(f"release token of {tok.created_by or 'a user'}")
    audit.record(
        db,
        "token.used",
        by=by,
        object_type="token",
        object_id=tok.id,
        after={"name": tok.name, "kind": KIND, "prefix": tok.prefix, "problem_id": str(problem.id)},
    )
    if problem.state == "open":
        before = {"state": problem.state, "resolution": problem.resolution}
        problems.mark_fixed(db, problem, by=by.label, reason=reason or "released")
        audit.record(
            db,
            "problem.state_changed",
            by=by,
            object_type="problem",
            object_id=problem.id,
            before=before,
            after={"state": problem.state, "resolution": problem.resolution, "event_id": str(problem.last_event_id)},
        )
    return problem


def purge_expired(db: Session) -> int:
    """Delete release tokens that expired more than :data:`KEEP_EXPIRED` ago (retention)."""
    res = db.execute(delete(ApiToken).where(ApiToken.kind == KIND, ApiToken.expires_at < utcnow() - KEEP_EXPIRED))
    return int(res.rowcount or 0)
