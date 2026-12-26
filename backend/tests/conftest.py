from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

os.environ.setdefault(
    "DATABASE_URL", os.environ.get("TEST_DATABASE_URL", "postgresql://postgres@127.0.0.1:5433/leuchtfeuer_test")
)
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL", os.environ["DATABASE_URL"])
# leuchtfeuer:ignore gitleaks:generic-api-key an obvious fake for the tests
os.environ.setdefault("LEUCHTFEUER_SECRET_KEY", "test-secret-key-0123456789abcdef")
# An obvious fake: the bootstrap admin token of the tests.
os.environ["LEUCHTFEUER_ADMIN_TOKEN"] = "test-admin-token-not-a-secret"
# The bootstrap admin's password from the environment (no forced change); tests of the first login without it clear
# it (tests/test_users.py).
os.environ["LEUCHTFEUER_ADMIN_PASSWORD"] = "test-admin-password-not-a-secret"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def _worker_database() -> None:
    """With pytest-xdist (``-n auto``) every worker gets its own database, created next to the given one,
    because each test truncates all tables."""
    worker = os.environ.get("PYTEST_XDIST_WORKER")
    if not worker:
        return
    base = make_url(os.environ["DATABASE_URL"])
    name = f"{base.database}_{worker}"
    engine = create_engine(base, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            if conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name}).first() is None:
                conn.execute(text(f'CREATE DATABASE "{name}"'))
    finally:
        engine.dispose()
    os.environ["DATABASE_URL"] = base.set(database=name).render_as_string(hide_password=False)


_worker_database()

from argon2 import PasswordHasher  # noqa: E402

from app.auth import passwords  # noqa: E402
from app.bootstrap import migrate, seed  # noqa: E402
from app.core.db import get_engine, session_scope  # noqa: E402
from app.core.ratelimit import ci_limiter, cli_login_limiter, device_poll_limiter, login_limiter  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services import instance_settings  # noqa: E402

# Cheap hashes: the tests hash many passwords (the bootstrap admin is created again for every test).
passwords.HASHER = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)

ADMIN_TOKEN = os.environ["LEUCHTFEUER_ADMIN_TOKEN"]
ADMIN_PASSWORD = os.environ["LEUCHTFEUER_ADMIN_PASSWORD"]


@pytest.fixture(scope="session", autouse=True)
def _schema() -> Iterator[None]:
    engine = get_engine()
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    migrate()
    yield


TABLES_TO_KEEP = {"alembic_version"}


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    engine = get_engine()
    with engine.begin() as conn:
        tables = [
            r[0]
            for r in conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname='public'"))
            if r[0] not in TABLES_TO_KEEP
        ]
        conn.execute(text("ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only"))
        conn.execute(text("TRUNCATE " + ", ".join(f'"{t}"' for t in tables) + " RESTART IDENTITY CASCADE"))
        conn.execute(text("ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only"))
    ci_limiter.reset()
    login_limiter.reset()
    cli_login_limiter.reset()
    device_poll_limiter.reset()
    instance_settings.forget_observed_origin()
    seed()
    yield


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


class Api:
    """Small helper around TestClient that sends a bearer token (and an actor, if set) with every request."""

    def __init__(self, client: TestClient, token: str | None = None, actor: str | None = None):
        self.c = client
        self.token = token
        self.actor = actor

    def _h(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        if self.actor:
            h["X-Leuchtfeuer-Actor"] = self.actor
        return {**h, **(extra or {})}

    def get(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.get(url, headers=self._h(kw.pop("headers", None)), **kw)

    def post(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.post(url, headers=self._h(kw.pop("headers", None)), **kw)

    def put(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.put(url, headers=self._h(kw.pop("headers", None)), **kw)

    def patch(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.patch(url, headers=self._h(kw.pop("headers", None)), **kw)

    def delete(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.delete(url, headers=self._h(kw.pop("headers", None)), **kw)

    def as_token(self, token: str, actor: str | None = None) -> Api:
        """The same client with another token."""
        return Api(self.c, token, actor)


@pytest.fixture
def api(client: TestClient) -> Api:
    """No token."""
    return Api(client)


@pytest.fixture
def admin(client: TestClient) -> Api:
    """The LEUCHTFEUER_ADMIN_TOKEN: acts as the bootstrap admin user."""
    return Api(client, ADMIN_TOKEN)


class Browser:
    """A logged-in web session: the cookie travels with the client, unsafe requests send the CSRF header."""

    def __init__(self, client: TestClient, csrf: str):
        self.c = client
        self.csrf = csrf

    def _h(self, method: str, extra: dict[str, str] | None) -> dict[str, str]:
        h = {} if method == "GET" else {"X-CSRF-Token": self.csrf}
        return {**h, **(extra or {})}

    def get(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.get(url, headers=self._h("GET", kw.pop("headers", None)), **kw)

    def post(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.post(url, headers=self._h("POST", kw.pop("headers", None)), **kw)

    def put(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.put(url, headers=self._h("PUT", kw.pop("headers", None)), **kw)

    def patch(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.patch(url, headers=self._h("PATCH", kw.pop("headers", None)), **kw)

    def delete(self, url: str, **kw: Any):  # type: ignore[no-untyped-def]
        return self.c.delete(url, headers=self._h("DELETE", kw.pop("headers", None)), **kw)


def browser_login(username: str, password: str) -> Browser:
    """A new client logged in as ``username`` (its own cookie jar)."""
    client = TestClient(create_app())
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return Browser(client, r.json()["csrf_token"])


#: The password of users made by :func:`make_user` (they have changed it already).
USER_PASSWORD = "correct-horse-battery-staple"


def make_user(
    admin: Api, username: str, *, is_admin: bool = False, projects: dict[str, str] | None = None
) -> dict[str, Any]:
    """A user with :data:`USER_PASSWORD` (no forced change) and the given roles (project id → role)."""
    r = admin.post(
        "/api/v1/admin/users", json={"username": username, "password": "initial-password-123", "is_admin": is_admin}
    )
    assert r.status_code == 201, r.text
    user = dict(r.json())
    db = session_scope()
    try:
        from app.models import User

        row = db.get(User, uuid.UUID(user["id"]))
        assert row is not None
        row.password_hash = passwords.hash_password(USER_PASSWORD)
        row.must_change_password = False
        db.commit()
    finally:
        db.close()
    for project_id, role in (projects or {}).items():
        m = admin.put(f"/api/v1/projects/{project_id}/members/{user['id']}", json={"role": role})
        assert m.status_code == 200, m.text
    return user


def user_token(admin: Api, user_id: str, name: str = "token", scopes: list[str] | None = None) -> str:
    """A personal token of the user, created by the admin."""
    r = admin.post(
        "/api/v1/admin/tokens", json={"name": name, "scopes": scopes or ["read", "write"], "user_id": user_id}
    )
    assert r.status_code == 201, r.text
    return str(r.json()["token"])


def named_token(admin: Api, name: str, scopes: list[str]) -> str:
    """A named token (``lfp_``) with ``scopes``, created by the admin."""
    r = admin.post("/api/v1/admin/tokens", json={"name": name, "scopes": scopes})
    assert r.status_code == 201, r.text
    return str(r.json()["token"])


def add_repository(
    admin: Api, project_id: str, path: str, provider: str = "gitlab", default_branch: str = "main"
) -> dict[str, Any]:
    """A repository of the project (``POST /projects/{id}/repositories``)."""
    r = admin.post(
        f"/api/v1/projects/{project_id}/repositories",
        json={
            "path": path,
            "provider": provider,
            "url": f"https://{provider}.example.com/{path}",
            "default_branch": default_branch,
        },
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


@pytest.fixture
def repo_with_token(admin: Api) -> dict[str, Any]:
    p = admin.post("/api/v1/projects", json={"name": f"proj-{uuid.uuid4().hex[:6]}", "owner": "team"}).json()
    r = add_repository(admin, p["id"], "group/app")
    t = admin.post(f"/api/v1/repositories/{r['id']}/ci-tokens", json={"name": "ci"}).json()
    return {"project": p, "repo": r, "token": t["token"]}


def db_session():  # type: ignore[no-untyped-def]
    return session_scope()
