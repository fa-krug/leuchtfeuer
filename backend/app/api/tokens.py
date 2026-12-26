"""Tokens an admin manages: every token, personal tokens for users and ingest tokens. (A user's own tokens and
whoami: :mod:`app.api.auth`.)"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Response
from sqlalchemy import select

from app.api.auth import RESERVED_NAMES, issue_token, token_out
from app.api.schemas import ApiTokenCreate, ApiTokenCreated, ApiTokenOut, UnknownServiceOut
from app.auth.deps import AdminDep, DbDep
from app.core import crypto
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.models import ApiToken, UnknownService, User
from app.models.tokens import TOKEN_PREFIXES
from app.services import audit

router = APIRouter(tags=["tokens"])


@router.get("/admin/tokens")
def list_tokens(
    _: AdminDep,
    db: DbDep,
    kind: Annotated[str | None, Query(pattern="^(personal|ci|ingest)$")] = None,
    user_id: uuid.UUID | None = None,
    include_revoked: bool = False,
) -> list[ApiTokenOut]:
    """Every token (values are never shown again), newest first; filter by ``kind`` and owner. One-time release
    tokens (``lfo_``, made on problem pages) are not listed."""
    q = select(ApiToken).where(ApiToken.kind.in_(("personal", "ci", "ingest")))
    if kind:
        q = q.where(ApiToken.kind == kind)
    if user_id:
        q = q.where(ApiToken.user_id == user_id)
    if not include_revoked:
        q = q.where(ApiToken.revoked_at.is_(None))
    return [token_out(db, t) for t in db.scalars(q.order_by(ApiToken.created_at.desc()))]


@router.post("/admin/tokens", status_code=201)
def create_token(body: ApiTokenCreate, admin: AdminDep, db: DbDep) -> ApiTokenCreated:
    """Create a named token: ``personal`` (``lfp_...``, acting as ``user_id``, default the caller, with scopes that
    narrow the user's access) or ``ingest`` (``lfi_...``: OTLP log ingest only, ``POST /v1/logs``). Its value is
    returned once; only its hash is stored."""
    if body.kind == "personal":
        owner = db.get(User, body.user_id) if body.user_id else admin.user
        if owner is None:
            raise not_found("user")
        return issue_token(db, owner, name=body.name, scopes=list(body.scopes), expires_at=body.expires_at, by=admin.by)
    name = body.name.strip()
    if name.lower() in RESERVED_NAMES or name.lower().startswith("ci:"):
        raise ApiError(422, "reserved_name", f"The name {name} is reserved.")
    active = db.scalar(
        select(ApiToken).where(ApiToken.kind == body.kind, ApiToken.name == name, ApiToken.revoked_at.is_(None))
    )
    if active is not None:
        raise ApiError(409, "exists", "An active token with this name exists; revoke it first.")
    if body.expires_at is not None and body.expires_at <= utcnow():
        raise ApiError(422, "invalid_expiry", "The expiry date must be in the future.")
    raw = crypto.new_token(TOKEN_PREFIXES[body.kind])
    tok = ApiToken(
        kind=body.kind,
        name=name,
        token_hash=crypto.hash_token(raw),
        prefix=raw[:12],
        scopes=[],
        user_id=admin.user.id if admin.user else None,
        created_by=admin.by.label,
        expires_at=body.expires_at,
    )
    db.add(tok)
    db.flush()
    audit.record(
        db,
        "token.created",
        by=admin.by,
        object_type="token",
        object_id=tok.id,
        after={
            "name": name,
            "kind": tok.kind,
            "scopes": tok.scopes,
            "prefix": tok.prefix,
            "expires_at": body.expires_at,
        },
    )
    return ApiTokenCreated(**token_out(db, tok).model_dump(), token=raw)


@router.delete("/admin/tokens/{token_id}", status_code=204)
def revoke_token(token_id: uuid.UUID, admin: AdminDep, db: DbDep) -> Response:
    """Revoke a token of any kind; requests with it fail from now on."""
    tok = db.get(ApiToken, token_id)
    if tok is None:
        raise not_found("token")
    if tok.revoked_at is None:
        tok.revoked_at = utcnow()
        audit.record(
            db,
            "token.revoked",
            by=admin.by,
            object_type="token",
            object_id=tok.id,
            after={"name": tok.name, "kind": tok.kind, "prefix": tok.prefix},
        )
    return Response(status_code=204)


@router.get("/admin/ingest/unknown-services")
def unknown_services(_: AdminDep, db: DbDep) -> list[UnknownServiceOut]:
    """``service.name`` values of log records that no project lists (counted and dropped), most records first. Add a
    name to a project's ``services`` to keep its errors."""
    rows = db.scalars(select(UnknownService).order_by(UnknownService.records.desc()).limit(500))
    return [UnknownServiceOut.model_validate(r) for r in rows]
