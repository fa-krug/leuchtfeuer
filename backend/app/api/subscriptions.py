"""Subscriptions: where events go (webhook or e-mail), per project or for every project.

Maintainers manage the subscriptions of their projects; instance-wide ones (``project_id`` null) are for admins.
Secrets and custom headers are write-only and stored encrypted.

Every user may also keep **personal** e-mail subscriptions (``personal: true``) for the projects they are a member of
(admins: any project, or every project): the mails go to the e-mail address of their user record, as it is when a
mail is sent, and stop while they lose access to the project. A user sees and changes only their own personal
subscriptions (maintainers and admins keep seeing every subscription of their projects, a personal one with its
owner's name; its address only admins); only name, event types and enabled can change.
"""

from __future__ import annotations

import uuid
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Query, Response
from sqlalchemy import or_, select

from app.api.schemas import SubscriptionIn, SubscriptionOut, SubscriptionUpdate
from app.auth import access
from app.auth.deps import DbDep, Principal, PrincipalDep
from app.core import crypto
from app.core.errors import ApiError, not_found
from app.models import Subscription, User
from app.services import audit, webhooks

router = APIRouter(prefix="/subscriptions", tags=["subscriptions"])


#: Fields a personal subscription keeps: it is an e-mail to its owner's own address.
PERSONAL_FIXED = ("url", "format", "secret", "headers", "ref", "email")


def _out(db: DbDep, s: Subscription, principal: Principal | None) -> SubscriptionOut:
    """A subscription as the API shows it. A personal one names its owner; its address (the owner's current e-mail)
    only for the owner and admins, like the member list keeps users' addresses to admins (``principal`` None: never,
    e.g. in the audit log)."""
    headers = crypto.decrypt_json(s.headers_enc) if s.headers_enc else {}
    owner = db.get(User, s.user_id) if s.user_id else None
    show_owner_email = principal is not None and (principal.is_admin or _own(principal, s))
    return SubscriptionOut(
        id=s.id,
        project_id=s.project_id,
        name=s.name,
        kind=s.kind,  # type: ignore[arg-type]
        url=s.url,
        format=s.format,  # type: ignore[arg-type]
        secret_set=bool(s.secret_enc),
        header_names=sorted(headers),
        ref=s.ref,
        email=((owner.email if owner and show_owner_email else None) if s.user_id else s.email),
        event_types=list(s.event_types or []),
        enabled=s.enabled,
        personal=s.user_id is not None,
        owner=owner.username if owner else None,
        created_by=s.created_by,
        created_at=s.created_at,
        updated_at=s.updated_at,
    )


def _may(db: DbDep, principal: Principal, project_id: uuid.UUID | None, *, personal: bool = False) -> None:
    """Who may manage a project's subscriptions: its maintainers (a personal one: any member), every project's:
    admins."""
    if not principal.can_write:
        raise ApiError(403, "insufficient_scope", "Subscriptions need a token with the write scope.")
    if project_id is None:
        if not principal.is_admin:
            raise ApiError(403, "admin_required", "Subscriptions for every project are for admins.")
        return
    access.project(db, principal, project_id, "viewer" if personal else "maintainer")


def _own(principal: Principal, s: Subscription) -> bool:
    return s.user_id is not None and principal.user is not None and s.user_id == principal.user.id


def _get(db: DbDep, principal: Principal, sub_id: uuid.UUID) -> Subscription:
    s = db.get(Subscription, sub_id)
    if s is None:
        raise not_found("subscription")
    if _own(principal, s):
        if not principal.can_write:
            raise ApiError(403, "insufficient_scope", "Subscriptions need a token with the write scope.")
        return s
    try:
        _may(db, principal, s.project_id)
    except ApiError as exc:
        if exc.status_code == 404:
            raise not_found("subscription") from exc
        raise
    return s


def _validate(s: Subscription) -> None:
    if s.kind == "webhook":
        if not s.url:
            raise ApiError(422, "invalid_subscription", "A webhook needs a url.")
        try:
            webhooks.check_url(s.url)
        except webhooks.UnsafeTarget as exc:
            raise ApiError(422, "unsafe_url", f"The webhook URL is not allowed: {exc}.") from exc
        if s.format == "gitlab-trigger" and not s.secret_enc:
            raise ApiError(422, "invalid_subscription", "gitlab-trigger needs the pipeline trigger token as secret.")
    elif not s.email and s.user_id is None:
        raise ApiError(422, "invalid_subscription", "An e-mail subscription needs an email address.")


def _headers(value: dict[str, str]) -> str | None:
    try:
        checked = webhooks.check_headers(value)
    except ValueError as exc:
        raise ApiError(422, "invalid_headers", str(exc)) from exc
    return crypto.encrypt_json(checked) if checked else None


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _audit_view(db: DbDep, s: Subscription) -> dict[str, object]:
    out = _out(db, s, None).model_dump(mode="json", exclude={"created_at", "updated_at"})
    out["url"] = (s.url or "").split("?", 1)[0] or None  # a query string may carry a credential
    return out


@router.get("")
def list_subscriptions(
    principal: PrincipalDep,
    db: DbDep,
    project_id: Annotated[uuid.UUID | None, Query(description="Only this project's (plus none instance-wide)")] = None,
) -> list[SubscriptionOut]:
    """Subscriptions: admins see every one, other users those of the projects they maintain and their own personal
    ones."""
    if not principal.can_write:
        raise ApiError(403, "insufficient_scope", "Subscriptions need a token with the write scope.")
    q = select(Subscription).order_by(Subscription.created_at)
    if project_id:
        q = q.where(Subscription.project_id == project_id)
    if not principal.is_admin:
        maintained = [pid for pid, role in principal.roles(db).items() if role == "maintainer"]
        mine = Subscription.user_id == principal.user.id if principal.user is not None else None
        if access.visible_project_ids(db, principal) is None:  # an admin's token without the admin scope
            allowed = Subscription.project_id.is_not(None)
        else:
            allowed = Subscription.project_id.in_(maintained)
        q = q.where(or_(allowed, mine) if mine is not None else allowed)
    return [_out(db, s, principal) for s in db.scalars(q)]


def my_subscriptions(principal: Principal, db: DbDep) -> list[SubscriptionOut]:
    """The caller's own personal subscriptions (the profile page)."""
    if principal.user is None:
        return []
    q = select(Subscription).where(Subscription.user_id == principal.user.id).order_by(Subscription.created_at)
    return [_out(db, s, principal) for s in db.scalars(q)]


@router.post("", status_code=201)
def create_subscription(body: SubscriptionIn, principal: PrincipalDep, db: DbDep) -> SubscriptionOut:
    """A subscription. ``personal``: an e-mail to the caller's own address, for any member of the project."""
    if body.personal:
        return _create_personal(body, principal, db)
    _may(db, principal, body.project_id)
    webhook = body.kind == "webhook"
    s = Subscription(
        project_id=body.project_id,
        name=body.name.strip(),
        kind=body.kind,
        url=body.url.strip() if webhook and body.url else None,
        format=body.format if webhook else None,
        secret_enc=crypto.encrypt(body.secret) if webhook and body.secret else None,
        headers_enc=_headers(body.headers) if webhook and body.headers else None,
        ref=(body.ref or None) if webhook else None,
        email=str(body.email) if not webhook and body.email else None,
        event_types=sorted(set(body.event_types)),
        enabled=body.enabled,
        created_by=principal.by.label,
    )
    _validate(s)
    return _add(db, principal, s)


def _add(db: DbDep, principal: Principal, s: Subscription) -> SubscriptionOut:
    db.add(s)
    db.flush()
    audit.record(
        db,
        "subscription.created",
        by=principal.by,
        object_type="subscription",
        object_id=s.id,
        after=_audit_view(db, s),
    )
    return _out(db, s, principal)


def _create_personal(body: SubscriptionIn, principal: Principal, db: DbDep) -> SubscriptionOut:
    if principal.user is None:
        raise ApiError(403, "user_required", "Personal subscriptions belong to a user; this token has none.")
    if body.kind != "email" or body.email or body.url or body.secret or body.headers or body.ref:
        raise ApiError(
            422,
            "invalid_subscription",
            "A personal subscription is an e-mail to your own address: kind email, without email, url, secret,"
            " headers or ref.",
        )
    _may(db, principal, body.project_id, personal=True)
    if not principal.user.email:
        raise ApiError(
            422, "email_required", "Your user has no e-mail address. Ask an admin to set one, then subscribe."
        )
    s = Subscription(
        project_id=body.project_id,
        name=body.name.strip(),
        kind="email",
        user_id=principal.user.id,
        event_types=sorted(set(body.event_types)),
        enabled=body.enabled,
        created_by=principal.by.label,
    )
    return _add(db, principal, s)


@router.get("/{subscription_id}")
def get_subscription(subscription_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> SubscriptionOut:
    return _out(db, _get(db, principal, subscription_id), principal)


@router.patch("/{subscription_id}")
def update_subscription(
    subscription_id: uuid.UUID, body: SubscriptionUpdate, principal: PrincipalDep, db: DbDep
) -> SubscriptionOut:
    """Change a subscription. ``secret`` / ``headers``: omitted or null keeps them, ``""`` / ``{}`` clears them."""
    s = _get(db, principal, subscription_id)
    before = _audit_view(db, s)
    changes = body.model_dump(exclude_unset=True)
    if s.user_id is not None and any(changes.get(name) is not None for name in PERSONAL_FIXED):
        raise ApiError(
            422,
            "personal_subscription",
            "A personal subscription goes to its owner's own e-mail address: only name, event_types and enabled"
            " change.",
        )
    moved = bool(changes.get("url")) and _host(changes.get("url") or "") != _host(s.url or "")
    if moved and (s.secret_enc or s.headers_enc) and (body.secret is None or body.headers is None):
        raise ApiError(
            422,
            "credentials_required",
            "The URL's host changes: give secret and headers again (empty values clear them), so they never go"
            " to another host by accident.",
        )
    for name in ("name", "url", "format", "ref", "event_types", "enabled"):
        if changes.get(name) is not None:
            value = changes[name]
            setattr(s, name, sorted(set(value)) if name == "event_types" else value)
    if changes.get("email") is not None:
        s.email = str(changes["email"])
    if body.secret is not None:
        s.secret_enc = crypto.encrypt(body.secret) if body.secret else None
    if body.headers is not None:
        s.headers_enc = _headers(body.headers) if body.headers else None
    _validate(s)
    audit.record(
        db,
        "subscription.updated",
        by=principal.by,
        object_type="subscription",
        object_id=s.id,
        before=before,
        after={
            **_audit_view(db, s),
            "secret_changed": body.secret is not None,
            "headers_changed": body.headers is not None,
        },
    )
    return _out(db, s, principal)


@router.delete("/{subscription_id}", status_code=204)
def delete_subscription(subscription_id: uuid.UUID, principal: PrincipalDep, db: DbDep) -> Response:
    s = _get(db, principal, subscription_id)
    audit.record(
        db,
        "subscription.deleted",
        by=principal.by,
        object_type="subscription",
        object_id=s.id,
        before=_audit_view(db, s),
    )
    db.delete(s)
    return Response(status_code=204)
