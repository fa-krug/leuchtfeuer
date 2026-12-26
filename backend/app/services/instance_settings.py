"""The instance settings: public URL, SMTP, notification cooldown, image and download mirrors.

Each setting comes from, in this order:

1. its environment variable (``LEUCHTFEUER_PUBLIC_URL``, ``LEUCHTFEUER_SMTP_*``, ``LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS``,
   ``LEUCHTFEUER_IMAGE_MIRROR``, ``LEUCHTFEUER_DOWNLOAD_MIRROR``) when it is set and not empty: the environment then
   manages it, the API marks it ``"source": "env"`` and refuses to change it (409 ``setting_managed_by_env``);
2. the database (the settings row ``instance``, edited in the UI or with ``PATCH /api/v1/settings``);
3. the built-in default.

The SMTP password is stored encrypted with ``LEUCHTFEUER_SECRET_KEY`` and never returned. Without a configured public
URL, links use the address of the request, or (the worker has none) the last address the web UI was used at.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.core import crypto
from app.core.config import (
    INSTANCE_KEYS,
    Settings,
    check_download_mirror,
    check_image_mirror,
    check_public_url,
    get_settings,
)
from app.core.db import session_scope
from app.core.errors import ApiError
from app.models import Setting

ROW = "instance"
OBSERVED_ROW = "observed"
SETUP_ROW = "setup"
ENC = "__enc__"
SECRET_KEYS = ("smtp_password",)
ENV_NAMES = {key: str(Settings.model_fields[key].alias) for key in INSTANCE_KEYS}
DEFAULTS: dict[str, Any] = {key: Settings.model_fields[key].default for key in INSTANCE_KEYS}
#: The origin this process stored last (it is written only when it changes).
_observed_cache: dict[str, str] = {}
_observed_lock = threading.Lock()


@dataclass(frozen=True)
class Instance:
    """The effective instance settings and where each comes from (``env``, ``database`` or ``default``)."""

    public_url: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_from: str = "leuchtfeuer@localhost"
    smtp_starttls: bool = True
    notify_cooldown_hours: float = 6
    image_mirror: str = ""
    download_mirror: str = ""
    sources: dict[str, str] = field(default_factory=dict)
    #: The last address the web UI was used at (the fallback of the public URL).
    observed_origin: str = ""

    @property
    def mail_configured(self) -> bool:
        return bool(self.smtp_host)


def _stored(db: Session) -> dict[str, Any]:
    row = db.get(Setting, ROW)
    return dict(row.value) if row and row.value else {}


def load(db: Session) -> Instance:
    """The effective settings (secrets decrypted: for server-side use only)."""
    env = get_settings()
    stored = _stored(db)
    values: dict[str, Any] = {}
    sources: dict[str, str] = {}
    for key in INSTANCE_KEYS:
        if env.from_env(key):
            values[key], sources[key] = getattr(env, key), "env"
        elif key in stored and stored[key] is not None:
            value = stored[key]
            if key in SECRET_KEYS:
                value = crypto.decrypt(value[ENC]) if isinstance(value, dict) and ENC in value else ""
            values[key], sources[key] = value, "database"
        else:
            values[key], sources[key] = DEFAULTS[key], "default"
    observed = db.get(Setting, OBSERVED_ROW)
    origin = str((observed.value or {}).get("origin") or "") if observed else ""
    return Instance(**values, sources=sources, observed_origin=origin)


def current() -> Instance:
    """:func:`load` in a session of its own (for code without one, e.g. generating pipelines)."""
    db = session_scope()
    try:
        return load(db)
    finally:
        db.close()


def request_origin(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def public_url(db: Session, request: Request | None = None) -> str:
    """Where clients reach this server: the configured public URL, else the request's origin, else the last origin
    the web UI was used at, else ``""`` (links are then relative)."""
    inst = load(db)
    if inst.public_url:
        return inst.public_url
    if request is not None:
        return request_origin(request)
    return inst.observed_origin


def remember_origin(db: Session, request: Request) -> None:
    """Store the origin a person used the web UI at, as the public URL's fallback for the worker's notifications.
    Written only when it changes."""
    origin = request_origin(request)
    with _observed_lock:
        if _observed_cache.get("origin") == origin:
            return
    row = db.get(Setting, OBSERVED_ROW)
    if row is None:
        db.add(Setting(key=OBSERVED_ROW, value={"origin": origin}))
    elif (row.value or {}).get("origin") != origin:
        row.value = {"origin": origin}
    db.flush()
    with _observed_lock:
        _observed_cache["origin"] = origin


def forget_observed_origin() -> None:
    """Clear this process's cache of the stored origin (tests truncate the table)."""
    with _observed_lock:
        _observed_cache.clear()


# --- first-run checklist --------------------------------------------------------------------------------------
def setup_finished(db: Session) -> bool:
    """Whether an admin confirmed the setup: the first-run checklist stays hidden, whatever is still open on it."""
    row = db.get(Setting, SETUP_ROW)
    return bool(row and (row.value or {}).get("finished"))


def finish_setup(db: Session, *, updated_by: str | None = None) -> bool:
    """Confirm the setup for the whole instance; False when it already was."""
    if setup_finished(db):
        return False
    db.merge(Setting(key=SETUP_ROW, value={"finished": True}, updated_by=updated_by))
    db.flush()
    return True


# --- changes --------------------------------------------------------------------------------------------------
def _invalid(message: str) -> ApiError:
    return ApiError(422, "invalid_setting", message)


def _validate(key: str, value: Any) -> Any:
    """The value to store for ``key`` (``None``: back to the default)."""
    if value is None:
        return None
    try:
        if key == "public_url":
            return check_public_url(str(value)) or None
        if key == "image_mirror":
            return check_image_mirror(str(value)) or None
        if key == "download_mirror":
            return check_download_mirror(str(value)) or None
    except ValueError as exc:
        raise _invalid(str(exc)) from exc
    if key == "smtp_port":
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise _invalid("smtp_port must be a port number (1 to 65535)")
        return value
    if key == "smtp_starttls":
        if not isinstance(value, bool):
            raise _invalid("smtp_starttls must be true or false")
        return value
    if key == "notify_cooldown_hours":
        if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 8760:
            raise _invalid("notify_cooldown_hours must be a number from 0 to 8760")
        return value
    text = str(value).strip()
    if any(c in text for c in "\r\n\0"):
        raise _invalid(f"{key} must be a single line")
    if key == "smtp_host" and len(text) > 255:
        raise _invalid("smtp_host may have at most 255 characters")
    if key in ("smtp_username", "smtp_from") and len(text) > 320:
        raise _invalid(f"{key} may have at most 320 characters")
    if key == "smtp_password":
        return {ENC: crypto.encrypt(str(value))} if value else None
    return text or None


def update(db: Session, changes: dict[str, Any], *, updated_by: str | None = None) -> dict[str, Any]:
    """Apply ``changes`` (only the keys given; ``None`` resets a key to its default, an empty string clears a text
    and the SMTP password). Returns what changed for the audit log, secrets as ``"***"``."""
    env = get_settings()
    managed = [key for key in changes if env.from_env(key)]
    if managed:
        raise ApiError(
            409,
            "setting_managed_by_env",
            f"{managed[0]} is set by the environment variable {ENV_NAMES[managed[0]]}; change it there.",
        )
    stored = _stored(db)
    audit: dict[str, Any] = {}
    for key, value in changes.items():
        if key not in INSTANCE_KEYS:
            raise _invalid(f"unknown setting {key}")
        new = _validate(key, value)
        if new is None:
            stored.pop(key, None)
        else:
            stored[key] = new
        audit[key] = ("***" if value else None) if key in SECRET_KEYS else value
    row = db.get(Setting, ROW)
    if row is None:
        db.add(Setting(key=ROW, value=stored, updated_by=updated_by))
    else:
        row.value = stored
        row.updated_by = updated_by
    db.flush()
    return audit


def rotate(db: Session) -> int:
    """Re-encrypt the stored secrets with the current key; returns how many."""
    row = db.get(Setting, ROW)
    if row is None:
        return 0
    value = dict(row.value or {})
    count = 0
    for key in SECRET_KEYS:
        item = value.get(key)
        if isinstance(item, dict) and ENC in item:
            value[key] = {ENC: crypto.rotate(item[ENC])}
            count += 1
    row.value = value
    return count
