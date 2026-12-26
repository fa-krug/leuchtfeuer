"""Instance settings: stored in the database, edited through the API; a set environment variable wins."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core import config
from app.models import AuditEvent, Setting
from app.services import instance_settings, notifications, pipelines
from tests.conftest import USER_PASSWORD, Api, browser_login, db_session, make_user


@pytest.fixture
def env() -> Iterator[pytest.MonkeyPatch]:
    """Set environment variables for one test; the cached settings are read again."""
    mp = pytest.MonkeyPatch()
    config.get_settings.cache_clear()
    try:
        yield mp
    finally:
        mp.undo()
        config.get_settings.cache_clear()


def _set_env(env: pytest.MonkeyPatch, **values: str) -> None:
    for name, value in values.items():
        env.setenv(name, value)
    config.get_settings.cache_clear()


def test_defaults_and_round_trip(admin: Api) -> None:
    s = admin.get("/api/v1/settings").json()
    assert s["public_url"] == {"value": "", "source": "default", "env": "LEUCHTFEUER_PUBLIC_URL"}
    assert s["effective_public_url"] == "http://testserver"
    assert s["smtp_port"]["value"] == 587 and s["smtp_starttls"]["value"] is True
    assert s["notify_cooldown_hours"]["value"] == 6 and s["smtp_from"]["value"] == "leuchtfeuer@localhost"
    assert s["smtp_password"] == {"set": False, "source": "default", "env": "LEUCHTFEUER_SMTP_PASSWORD"}
    r = admin.patch(
        "/api/v1/settings",
        json={
            "public_url": "https://lf.example.com/",
            "smtp_host": "mail.example.com",
            "smtp_port": 465,
            "smtp_starttls": False,
            "smtp_username": "lf",
            "smtp_password": "not-a-real-password",
            "notify_cooldown_hours": 0.5,
            "image_mirror": "registry.internal/mirror",
            "download_mirror": "https://nexus.internal/gh",
        },
    )
    assert r.status_code == 200, r.text
    s = r.json()
    assert s["public_url"] == {"value": "https://lf.example.com", "source": "database", "env": "LEUCHTFEUER_PUBLIC_URL"}
    assert s["effective_public_url"] == "https://lf.example.com"
    assert s["smtp_port"]["value"] == 465 and s["smtp_starttls"]["value"] is False
    assert s["smtp_password"] == {"set": True, "source": "database", "env": "LEUCHTFEUER_SMTP_PASSWORD"}
    assert "not-a-real-password" not in json.dumps(s)
    # write-only, stored encrypted, never in the audit log
    db = db_session()
    try:
        row = db.get(Setting, "instance")
        assert row is not None and "not-a-real-password" not in json.dumps(row.value)
        assert instance_settings.load(db).smtp_password == "not-a-real-password"
        audit = db.scalar(select(AuditEvent).where(AuditEvent.action == "settings.updated"))
        assert audit is not None and audit.after["smtp_password"] == "***"
        assert "not-a-real-password" not in json.dumps([audit.before, audit.after])
    finally:
        db.close()
    # omitted keys stay; null resets to the default; "" clears the password
    s = admin.patch("/api/v1/settings", json={"smtp_port": None, "smtp_host": "smtp.example.com"}).json()
    assert s["smtp_port"] == {"value": 587, "source": "default", "env": "LEUCHTFEUER_SMTP_PORT"}
    assert s["smtp_password"]["set"] is True and s["smtp_host"]["value"] == "smtp.example.com"
    assert admin.patch("/api/v1/settings", json={"smtp_password": ""}).json()["smtp_password"]["set"] is False
    # the generated pipelines use the mirrors
    options = pipelines.PipelineOptions.from_settings()
    assert options.image_mirror == "registry.internal/mirror" and options.download_mirror == "https://nexus.internal/gh"


@pytest.mark.parametrize(
    "body",
    [
        {"public_url": "ftp://lf.example.com"},
        {"image_mirror": "https://registry.internal"},
        {"download_mirror": "http://nexus.internal"},
        {"smtp_port": 0},
        {"notify_cooldown_hours": -1},
        {"smtp_host": "mail.example.com\nX: y"},
    ],
)
def test_invalid_values_are_refused(admin: Api, body: dict[str, Any]) -> None:
    assert admin.patch("/api/v1/settings", json=body).status_code == 422


def test_only_admins_see_and_change_settings(admin: Api, client: TestClient) -> None:
    make_user(admin, "dana")
    web = browser_login("dana", USER_PASSWORD)
    assert web.get("/api/v1/settings").status_code == 403
    assert web.patch("/api/v1/settings", json={"smtp_host": "x"}).status_code == 403


def test_a_set_environment_variable_wins(admin: Api, env: pytest.MonkeyPatch) -> None:
    assert admin.patch("/api/v1/settings", json={"smtp_host": "db.example.com", "smtp_port": 2525}).status_code == 200
    _set_env(env, LEUCHTFEUER_SMTP_HOST="env.example.com", LEUCHTFEUER_SMTP_PASSWORD="env-password-fake")
    s = admin.get("/api/v1/settings").json()
    assert s["smtp_host"] == {"value": "env.example.com", "source": "env", "env": "LEUCHTFEUER_SMTP_HOST"}
    assert s["smtp_port"] == {"value": 2525, "source": "database", "env": "LEUCHTFEUER_SMTP_PORT"}
    assert s["smtp_password"] == {"set": True, "source": "env", "env": "LEUCHTFEUER_SMTP_PASSWORD"}
    assert "env-password-fake" not in json.dumps(s)
    # managed by the environment: refused, nothing changes
    for body in ({"smtp_host": "other.example.com"}, {"smtp_host": None}, {"smtp_port": 25, "smtp_password": "x"}):
        r = admin.patch("/api/v1/settings", json=body)
        assert r.status_code == 409 and r.json()["code"] == "setting_managed_by_env"
    assert admin.patch("/api/v1/settings", json={"smtp_port": 25}).status_code == 200
    # an empty variable counts as unset: the database value is back
    _set_env(env, LEUCHTFEUER_SMTP_HOST="")
    s = admin.get("/api/v1/settings").json()
    assert s["smtp_host"] == {"value": "db.example.com", "source": "database", "env": "LEUCHTFEUER_SMTP_HOST"}


def test_public_url_from_the_environment(admin: Api, env: pytest.MonkeyPatch) -> None:
    _set_env(env, LEUCHTFEUER_PUBLIC_URL="https://env.example.com/")
    s = admin.get("/api/v1/settings").json()
    assert s["public_url"]["source"] == "env" and s["effective_public_url"] == "https://env.example.com"


def test_test_mail_uses_the_stored_smtp_settings(admin: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[Any] = []

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: float = 0) -> None:
            sent.append(("connect", host, port))

        def __enter__(self) -> FakeSMTP:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def starttls(self, context: Any = None) -> None:
            sent.append(("starttls",))

        def login(self, user: str, password: str) -> None:
            sent.append(("login", user, password))

        def send_message(self, msg: Any) -> None:
            sent.append(("mail", msg["From"], msg["To"]))

    monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
    body = {
        "smtp_host": "mail.example.com",
        "smtp_port": 2525,
        "smtp_username": "lf",
        "smtp_password": "not-a-real-password",
        "smtp_from": "lf@example.com",
    }
    assert admin.patch("/api/v1/settings", json=body).status_code == 200
    r = admin.post("/api/v1/admin/notifications/test-mail", json={"to": "dev@example.com"})
    assert r.status_code == 200 and r.json() == {"ok": True, "detail": "Test mail sent."}
    assert sent == [
        ("connect", "mail.example.com", 2525),
        ("starttls",),
        ("login", "lf", "not-a-real-password"),
        ("mail", "lf@example.com", "dev@example.com"),
    ]


def test_the_worker_links_to_the_address_the_web_ui_was_used_at(admin: Api) -> None:
    db = db_session()
    try:
        assert instance_settings.public_url(db) == ""  # nothing known yet: relative links
    finally:
        db.close()
    make_user(admin, "dana")
    web = browser_login("dana", USER_PASSWORD)
    assert web.get("/api/v1/whoami").status_code == 200
    db = db_session()
    try:
        assert instance_settings.public_url(db) == "http://testserver"
        instance_settings.update(db, {"public_url": "https://lf.example.com"})
        db.commit()
        assert instance_settings.public_url(db) == "https://lf.example.com"  # a configured URL wins
    finally:
        db.close()


@pytest.mark.parametrize(
    ("value", "why"),
    [
        ("change-me", "placeholder of the example file"),
        ("CHANGE-ME-change-me-change-me", "placeholder of the example file"),
        ("too-short", "shorter than 16 characters"),
        ("", "is not set"),  # compose passes an unset variable as an empty one
    ],
)
def test_a_placeholder_secret_key_stops_the_start_with_a_clear_message(
    env: pytest.MonkeyPatch, value: str, why: str
) -> None:
    _set_env(env, LEUCHTFEUER_SECRET_KEY=value)
    with pytest.raises(config.ConfigError) as exc:
        config.get_settings()
    message = str(exc.value)
    assert message.startswith("Leuchtfeuer cannot start") and "LEUCHTFEUER_SECRET_KEY: " in message
    assert why in message and "pydantic" not in message
    if value:
        assert value not in message  # the value never reaches the log
    assert exc.value.code == message  # SystemExit: the message, exit code 1, no traceback


def test_the_secret_key_is_kept_byte_for_byte(env: pytest.MonkeyPatch) -> None:
    """The keys are derived from the value: a secret mounted from a file with a trailing newline must not change."""
    key = "fake-key-from-a-file-0123456789\n"
    # leuchtfeuer:ignore gitleaks:generic-api-key an obvious fake
    _set_env(env, LEUCHTFEUER_SECRET_KEY=key, LEUCHTFEUER_PREVIOUS_SECRET_KEYS=f"old-fake-key-0123456789, {key}")
    settings = config.get_settings()
    assert settings.secret_key == key
    assert settings.previous_keys == [
        "old-fake-key-0123456789",
        f" {key}",
        key,
        key.strip(),
    ]  # as given, the former key, stripped
    _set_env(env, LEUCHTFEUER_SECRET_KEY="  change-me-change-me-change-me\n")  # checked without the whitespace
    with pytest.raises(config.ConfigError, match="placeholder"):
        config.get_settings()
    _set_env(env, LEUCHTFEUER_SECRET_KEY="short-fake-key\n\n\n")
    with pytest.raises(config.ConfigError, match="shorter than 16"):
        config.get_settings()


def test_a_missing_database_url_is_named(env: pytest.MonkeyPatch) -> None:
    env.delenv("DATABASE_URL")
    config.get_settings.cache_clear()
    with pytest.raises(config.ConfigError, match="DATABASE_URL: is not set"):
        config.get_settings()


@pytest.mark.parametrize(
    ("url", "warned"),
    [
        ("https://leuchtfeuer.example.com", True),
        ("https://example.org/", True),
        ("http://lf.EXAMPLE.net:8080", True),
        ("https://leuchtfeuer.example.company.de", False),
        ("https://notexample.com", False),
    ],
)
def test_an_example_public_url_logs_a_warning(
    env: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, url: str, warned: bool
) -> None:
    _set_env(env, LEUCHTFEUER_PUBLIC_URL=url)
    with caplog.at_level("WARNING", logger="leuchtfeuer.config"):
        config.get_settings()
    warnings = [r.getMessage() for r in caplog.records if r.name == "leuchtfeuer.config"]
    assert bool(warnings) is warned
    if warned:
        assert "LEUCHTFEUER_PUBLIC_URL" in warnings[0] and "web UI" in warnings[0]
