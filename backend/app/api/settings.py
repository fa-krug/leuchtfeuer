"""The instance settings (admins): public URL, SMTP, notification cooldown, image and download mirrors.

Each comes from its environment variable when set (``source: env``, read-only here), else from the database, else
from its default (:mod:`app.services.instance_settings`).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from app.api.schemas import SecretSetting, SettingsOut, SettingsUpdate
from app.auth.deps import AdminDep, DbDep
from app.services import audit, instance_settings

router = APIRouter(prefix="/settings", tags=["settings"])


def settings_out(db: DbDep, request: Request) -> SettingsOut:
    inst = instance_settings.load(db)
    names = instance_settings.ENV_NAMES

    def item(key: str) -> Any:
        return {"value": getattr(inst, key), "source": inst.sources[key], "env": names[key]}

    return SettingsOut(
        public_url=item("public_url"),
        effective_public_url=instance_settings.public_url(db, request),
        smtp_host=item("smtp_host"),
        smtp_port=item("smtp_port"),
        smtp_username=item("smtp_username"),
        smtp_password=SecretSetting(
            set=bool(inst.smtp_password),
            source=inst.sources["smtp_password"],
            env=names["smtp_password"],  # type: ignore[arg-type]
        ),
        smtp_from=item("smtp_from"),
        smtp_starttls=item("smtp_starttls"),
        notify_cooldown_hours=item("notify_cooldown_hours"),
        image_mirror=item("image_mirror"),
        download_mirror=item("download_mirror"),
    )


@router.get("")
def get_settings(_: AdminDep, db: DbDep, request: Request) -> SettingsOut:
    """The instance settings and where each one comes from; the SMTP password only as ``set``."""
    return settings_out(db, request)


@router.patch("")
def update_settings(body: SettingsUpdate, admin: AdminDep, db: DbDep, request: Request) -> SettingsOut:
    """Change instance settings: omitted keys stay, ``null`` resets to the default, ``""`` clears a text or the SMTP
    password. A key set by its environment variable answers 409 ``setting_managed_by_env``."""
    changes = body.model_dump(exclude_unset=True)
    before = settings_out(db, request).model_dump(include=set(changes))
    after = instance_settings.update(db, changes, updated_by=admin.by.label)
    audit.record(
        db, "settings.updated", by=admin.by, object_type="settings", object_id="instance", before=before, after=after
    )
    return settings_out(db, request)
