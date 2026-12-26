"""Who may see and change what: project memberships.

* **Admins** (users with ``is_admin``, through a session or a token with the ``admin`` scope, and the
  ``LEUCHTFEUER_ADMIN_TOKEN``) see and manage everything.
* **viewer** of a project: sees it (repositories, findings, scans, KPIs, releases, events and problems) and handles
  its problems and findings: triage, VEX decisions, mute and fixed.
* **maintainer**: also manages the project (name, owner, log services, profile override, members), its
  repositories, CI tokens, releases and subscriptions.

Everything else (users, instance-wide subscriptions, ingest tokens, settings, the global profile, the
audit log, schedules, deleting projects and repositories) is for admins. A project a user is no member of does not
exist for them (404); a viewer asking for a maintainer's action gets 403 ``project_role_required``.
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from sqlalchemy import ColumnElement, false
from sqlalchemy.orm import Session

from app.auth.deps import Principal
from app.core.errors import ApiError, not_found
from app.models import Project, Repository

Role = Literal["viewer", "maintainer"]
_RANK = {"viewer": 1, "maintainer": 2}


def role_in(db: Session, principal: Principal, project_id: uuid.UUID) -> str | None:
    """``admin``, ``maintainer``, ``viewer`` or None (no access)."""
    if _sees_everything(principal):
        return "admin"
    return principal.roles(db).get(project_id)


def _sees_everything(principal: Principal) -> bool:
    """Admins see every project, also with a token without the admin scope (its scope only limits admin actions)."""
    return principal.kind == "admin" or (principal.user is not None and principal.user.is_admin)


def visible_project_ids(db: Session, principal: Principal) -> set[uuid.UUID] | None:
    """The projects the principal may see; None means every project."""
    if _sees_everything(principal):
        return None
    return set(principal.roles(db))


def project_condition(db: Session, principal: Principal, column: Any) -> ColumnElement[bool] | None:
    """A condition limiting ``column`` (a project id column) to the visible projects; None: no limit."""
    ids = visible_project_ids(db, principal)
    if ids is None:
        return None
    if not ids:
        return false()
    return column.in_(ids)


def check(db: Session, principal: Principal, project_id: uuid.UUID, role: Role = "viewer") -> None:
    """404 when the principal cannot see the project, 403 ``project_role_required`` when it needs a higher role."""
    if _sees_everything(principal):
        return
    have = principal.roles(db).get(project_id)
    if have is None:
        raise not_found("project")
    if _RANK[have] < _RANK[role]:
        raise ApiError(403, "project_role_required", f"This needs the role {role} in the project.")


def project(db: Session, principal: Principal, project_id: uuid.UUID, role: Role = "viewer") -> Project:
    p = db.get(Project, project_id)
    if p is None:
        raise not_found("project")
    check(db, principal, p.id, role)
    return p


def repository(db: Session, principal: Principal, repo_id: uuid.UUID, role: Role = "viewer") -> Repository:
    r = db.get(Repository, repo_id)
    if r is None:
        raise not_found("repository")
    try:
        check(db, principal, r.project_id, role)
    except ApiError as exc:
        if exc.status_code == 404:
            raise not_found("repository") from exc
        raise
    return r


def check_object(
    db: Session, principal: Principal, project_id: uuid.UUID | None, what: str, role: Role = "viewer"
) -> None:
    """:func:`check` for an object of a project (a finding, scan, release ...): 404 names the object."""
    if project_id is None:
        if not _sees_everything(principal):
            raise not_found(what)
        return
    try:
        check(db, principal, project_id, role)
    except ApiError as exc:
        if exc.status_code == 404:
            raise not_found(what) from exc
        raise
