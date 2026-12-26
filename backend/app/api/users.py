"""Users (admins) and the members of a project: its viewers see them, its maintainers (and admins) manage them."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Response
from sqlalchemy import delete, select

from app.api.auth import user_summary
from app.api.schemas import MemberIn, MemberOut, PasswordReset, UserCreate, UserOut, UserUpdate
from app.auth import access, passwords
from app.auth.deps import AdminDep, DbDep, PrincipalDep
from app.core.db import utcnow
from app.core.errors import ApiError, not_found
from app.models import ApiToken, ProjectMember, User
from app.services import audit, users

router = APIRouter(tags=["users"])


def user_out(db: DbDep, user: User) -> UserOut:
    out = UserOut.model_validate(user)
    out.memberships = user_summary(db, user).memberships
    out.password_from_env = users.password_from_env(user)
    return out


def _user(db: DbDep, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise not_found("user")
    return user


def _keep_an_admin(db: DbDep, user: User) -> None:
    """409 ``last_admin`` when ``user`` is the last enabled admin."""
    if user.is_admin and not user.disabled and users.active_admins(db, excluding=user.id) == 0:
        raise ApiError(409, "last_admin", "This is the last enabled admin; make another user admin first.")


@router.get("/admin/users")
def list_users(_: AdminDep, db: DbDep) -> list[UserOut]:
    """Every user, by name."""
    return [user_out(db, u) for u in db.scalars(select(User).order_by(User.username))]


@router.post("/admin/users", status_code=201)
def create_user(body: UserCreate, admin: AdminDep, db: DbDep) -> UserOut:
    """A new user with an initial password they must change at their first login."""
    if users.by_username(db, body.username) is not None:
        raise ApiError(409, "exists", "A user with this name exists.")
    passwords.check_policy(body.password, username=body.username)
    user = User(
        username=body.username,
        display_name=body.display_name.strip(),
        email=str(body.email) if body.email else None,
        password_hash=passwords.hash_password(body.password),
        is_admin=body.is_admin,
        must_change_password=True,
        # Set by an admin, like a reset: never the bootstrap admin's built-in first-login password (the login page's
        # hint, users.first_login_pending), even when this user gets the bootstrap admin's name.
        password_changed_at=utcnow(),
    )
    db.add(user)
    db.flush()
    audit.record(
        db,
        "user.created",
        by=admin.by,
        object_type="user",
        object_id=user.id,
        after={"username": user.username, "is_admin": user.is_admin, "email": user.email},
    )
    return user_out(db, user)


@router.get("/admin/users/{user_id}")
def get_user(user_id: uuid.UUID, _: AdminDep, db: DbDep) -> UserOut:
    return user_out(db, _user(db, user_id))


@router.patch("/admin/users/{user_id}")
def update_user(user_id: uuid.UUID, body: UserUpdate, admin: AdminDep, db: DbDep) -> UserOut:
    """Change name, e-mail, admin and disabled. Disabling ends the user's sessions (tokens stop working while
    disabled); the last enabled admin can be neither demoted nor disabled."""
    user = _user(db, user_id)
    changes = body.model_dump(exclude_unset=True)
    before = {k: getattr(user, k) for k in changes}
    if changes.get("is_admin") is False or changes.get("disabled") is True:
        _keep_an_admin(db, user)
    if changes.get("display_name") is not None:
        user.display_name = changes["display_name"].strip()
    if "email" in changes:
        user.email = str(changes["email"]) if changes["email"] else None
    if changes.get("is_admin") is not None:
        user.is_admin = changes["is_admin"]
    if changes.get("disabled") is not None:
        user.disabled = changes["disabled"]
        if user.disabled:
            users.end_sessions(db, user.id)
    audit.record(
        db,
        "user.updated",
        by=admin.by,
        object_type="user",
        object_id=user.id,
        before=before,
        after={k: getattr(user, k) for k in changes},
    )
    return user_out(db, user)


@router.post("/admin/users/{user_id}/password", status_code=204)
def reset_password(user_id: uuid.UUID, body: PasswordReset, admin: AdminDep, db: DbDep) -> Response:
    """Set a new password the user must change at the next login; ends their sessions and lifts a lockout."""
    user = _user(db, user_id)
    users.reset_password(db, user, body.password)
    audit.record(db, "user.password_reset", by=admin.by, object_type="user", object_id=user.id)
    return Response(status_code=204)


@router.delete("/admin/users/{user_id}", status_code=204)
def delete_user(user_id: uuid.UUID, admin: AdminDep, db: DbDep) -> Response:
    """Delete a user with their sessions, tokens and memberships (the audit log keeps their name)."""
    user = _user(db, user_id)
    _keep_an_admin(db, user)
    audit.record(
        db,
        "user.deleted",
        by=admin.by,
        object_type="user",
        object_id=user.id,
        before={"username": user.username, "is_admin": user.is_admin},
    )
    db.execute(delete(ApiToken).where(ApiToken.user_id == user.id, ApiToken.kind == "personal"))
    db.delete(user)
    return Response(status_code=204)


# --- memberships --------------------------------------------------------------------------------------------
def _members(db: DbDep, project_id: uuid.UUID) -> list[MemberOut]:
    rows = db.execute(
        select(ProjectMember, User)
        .join(User, User.id == ProjectMember.user_id)
        .where(ProjectMember.project_id == project_id)
        .order_by(User.username)
    )
    return [
        MemberOut(user_id=u.id, username=u.username, display_name=u.display_name, role=m.role, created_at=m.created_at)  # type: ignore[arg-type]
        for m, u in rows
    ]


@router.get("/projects/{project_id}/members")
def list_members(project_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> list[MemberOut]:
    """The project's members and their roles (admins are not listed: they see every project)."""
    access.project(db, principal, project_id)
    return _members(db, project_id)


@router.put("/projects/{project_id}/members/{user_id}")
def set_member(
    project_id: uuid.UUID, user_id: uuid.UUID, body: MemberIn, principal: PrincipalDep, db: DbDep
) -> list[MemberOut]:
    """Add a user to the project or change their role (``viewer`` or ``maintainer``); for the project's maintainers
    and admins."""
    access.project(db, principal, project_id, "maintainer")
    user = _user(db, user_id)
    member = db.get(ProjectMember, (project_id, user.id))
    before = {"role": member.role} if member else None
    if member is None:
        db.add(ProjectMember(project_id=project_id, user_id=user.id, role=body.role, created_by=principal.by.label))
    else:
        member.role = body.role
    db.flush()
    audit.record(
        db,
        "member.set",
        by=principal.by,
        object_type="project",
        object_id=project_id,
        before=before,
        after={"user": user.username, "role": body.role},
    )
    return _members(db, project_id)


@router.delete("/projects/{project_id}/members/{user_id}", status_code=204)
def remove_member(project_id: uuid.UUID, user_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    """Remove a user from the project (its maintainers and admins)."""
    access.project(db, principal, project_id, "maintainer")
    member = db.get(ProjectMember, (project_id, user_id))
    if member is None:
        raise not_found("member")
    user = db.get(User, user_id)
    audit.record(
        db,
        "member.removed",
        by=principal.by,
        object_type="project",
        object_id=project_id,
        before={"user": user.username if user else str(user_id), "role": member.role},
    )
    db.delete(member)
    return Response(status_code=204)
