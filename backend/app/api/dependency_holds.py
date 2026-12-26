"""Dependency holds of a repository (:mod:`app.services.depholds`): viewers see them, maintainers record, change
and remove them. Each change is audited."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Response

from app.api.schemas import DependencyHoldIn, DependencyHoldOut, DependencyHoldUpdate
from app.auth import access
from app.auth.deps import DbDep, PrincipalDep
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.models import DependencyHold, Repository
from app.services import audit, depholds

router = APIRouter(tags=["dependency-holds"])


def _state(h: DependencyHold) -> dict[str, object]:
    """What the audit log records of a hold."""
    return {
        "ecosystem": h.ecosystem,
        "name": h.name,
        "below": h.below,
        "reason": h.reason,
        "expires_at": h.expires_at,
    }


def _future(expires_at: object) -> None:
    if expires_at is not None and expires_at <= utcnow():  # type: ignore[operator]
        raise ApiError(422, "invalid_expiry", "The expiry date must be in the future.")


def _hold(db: DbDep, principal: PrincipalDep, hold_id: uuid.UUID) -> DependencyHold:
    """The hold, for a maintainer of its project (404 when the caller cannot see it)."""
    h = db.get(DependencyHold, hold_id)
    repo = db.get(Repository, h.repository_id) if h else None
    if h is None or repo is None:
        raise not_found("dependency hold")
    access.check_object(db, principal, repo.project_id, "dependency hold", "maintainer")
    return h


@router.get("/repositories/{repo_id}/dependency-holds", response_model=list[DependencyHoldOut])
def list_dependency_holds(repo_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[DependencyHold]:
    """Every hold of the repository, expired ones too, by ecosystem and name (viewers)."""
    access.repository(db, principal, repo_id)
    return depholds.holds_of(db, repo_id)


@router.post("/repositories/{repo_id}/dependency-holds", response_model=DependencyHoldOut)
def put_dependency_hold(
    repo_id: uuid.UUID, body: DependencyHoldIn, principal: PrincipalDep, db: DbDep
) -> DependencyHold:
    """Hold a dependency back (maintainers). Posting a package that has a hold already replaces its ceiling, reason
    and expiry."""
    repo = access.repository(db, principal, repo_id, "maintainer")
    _future(body.expires_at)
    name = depholds.normalize_name(body.ecosystem, body.name)
    h = depholds.find(db, repo.id, body.ecosystem, name)
    before = _state(h) if h else None
    now = utcnow()
    if h is None:
        h = DependencyHold(
            repository_id=repo.id,
            ecosystem=body.ecosystem,
            name=name,
            created_by=principal.by.label[:200],
            created_at=now,
        )
        db.add(h)
    h.below, h.reason, h.expires_at, h.updated_at = body.below, body.reason, body.expires_at, now
    db.flush()
    audit.record(
        db,
        "dependency_hold.updated" if before else "dependency_hold.created",
        by=principal.by,
        object_type="repository",
        object_id=repo.id,
        before=before,
        after={"id": str(h.id), **_state(h)},
    )
    return h


@router.patch("/dependency-holds/{hold_id}", response_model=DependencyHoldOut)
def update_dependency_hold(
    hold_id: uuid.UUID, body: DependencyHoldUpdate, principal: PrincipalDep, db: DbDep
) -> DependencyHold:
    """Change a hold (maintainers): only the fields sent; null clears the ceiling or the expiry."""
    h = _hold(db, principal, hold_id)
    data = body.model_dump(exclude_unset=True)
    if "expires_at" in data:
        _future(data["expires_at"])
    before = _state(h)
    for k, v in data.items():
        setattr(h, k, v)
    h.updated_at = utcnow()
    audit.record(
        db,
        "dependency_hold.updated",
        by=principal.by,
        object_type="repository",
        object_id=h.repository_id,
        before=before,
        after={"id": str(h.id), **_state(h)},
    )
    return h


@router.delete("/dependency-holds/{hold_id}", status_code=204)
def delete_dependency_hold(hold_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    """Remove a hold (maintainers): the next dependency check lists the package as outdated again."""
    h = _hold(db, principal, hold_id)
    audit.record(
        db,
        "dependency_hold.deleted",
        by=principal.by,
        object_type="repository",
        object_id=h.repository_id,
        before={"id": str(h.id), **_state(h)},
    )
    db.delete(h)
    return Response(status_code=204)
