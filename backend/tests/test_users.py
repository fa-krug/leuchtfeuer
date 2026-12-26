"""Users: the bootstrap admin, the forced password change, logins and lockout, sessions with CSRF, the CLI's token
login, and the admins' user and membership management."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text, update

from app.auth import deps
from app.core.config import get_settings
from app.core.db import get_engine, utcnow
from app.main import create_app
from app.models import ApiToken, AuditEvent, User, UserSession
from app.services import users
from tests.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    Api,
    browser_login,
    db_session,
    make_user,
    user_token,
)


def _fresh_instance(monkeypatch: pytest.MonkeyPatch, password: str = "") -> None:
    """An instance without users, started with ``LEUCHTFEUER_ADMIN_PASSWORD`` = ``password``."""
    monkeypatch.setattr(get_settings(), "admin_password", password)
    with get_engine().begin() as conn:
        conn.execute(text("DELETE FROM users"))
    db = db_session()
    try:
        users.ensure_bootstrap(db)
        db.commit()
    finally:
        db.close()


def _login(client: TestClient, username: str, password: str) -> Any:
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def test_a_fresh_instance_has_admin_admin_and_forces_a_password_change(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fresh_instance(monkeypatch)
    r = _login(client, "Admin", "admin")  # names compare case-insensitively
    assert r.status_code == 200, r.text
    csrf = r.json()["csrf_token"]
    assert r.json()["user"]["must_change_password"] is True and r.json()["user"]["is_admin"] is True
    cookie = r.headers["set-cookie"]
    assert "lf_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie and "Path=/" in cookie
    assert "Secure" not in cookie  # plain http here; https requests get Secure
    # everything but the password change, logout and whoami waits for the new password
    r = client.get("/api/v1/projects")
    assert r.status_code == 403 and r.json()["code"] == "password_change_required"
    assert client.get("/api/v1/whoami").json()["user"]["must_change_password"] is True
    h = {"X-CSRF-Token": csrf}
    weak = client.post("/api/v1/auth/password", json={"current_password": "admin", "new_password": "short"}, headers=h)
    assert weak.status_code == 422 and weak.json()["code"] == "weak_password"
    body = {"current_password": "wrong", "new_password": "a-much-better-password"}
    assert client.post("/api/v1/auth/password", json=body, headers=h).status_code == 403
    body["current_password"] = "admin"
    assert client.post("/api/v1/auth/password", json=body, headers=h).status_code == 204
    assert client.get("/api/v1/projects").status_code == 200  # the session stays
    assert _login(TestClient(create_app()), "admin", "admin").status_code == 401
    # the admin token is exempt from the forced change (automation)
    _fresh_instance(monkeypatch)
    from tests.conftest import ADMIN_TOKEN

    assert Api(client, ADMIN_TOKEN).get("/api/v1/projects").status_code == 200


def test_bootstrap_password_from_the_environment(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _fresh_instance(monkeypatch, "first-env-password")
    r = _login(client, "admin", "first-env-password")
    assert r.status_code == 200 and r.json()["user"]["must_change_password"] is False
    assert _login(TestClient(create_app()), "admin", "admin").status_code == 401
    # the password follows the variable at the next start; the old sessions end
    monkeypatch.setattr(get_settings(), "admin_password", "second-env-password")
    db = db_session()
    try:
        users.ensure_bootstrap(db)
        db.commit()
    finally:
        db.close()
    assert client.get("/api/v1/whoami").status_code == 401
    assert _login(client, "admin", "first-env-password").status_code == 401
    r = _login(client, "admin", "second-env-password")
    assert r.status_code == 200
    # the environment manages it: no change through the API
    body = {"current_password": "second-env-password", "new_password": "a-much-better-password"}
    r = client.post("/api/v1/auth/password", json=body, headers={"X-CSRF-Token": r.json()["csrf_token"]})
    assert r.status_code == 409 and r.json()["code"] == "password_managed_by_env"
    # an existing user is never created twice, and ensure_bootstrap is idempotent
    db = db_session()
    try:
        users.ensure_bootstrap(db)
        db.commit()
        assert len(list(db.scalars(select(User)))) == 1
    finally:
        db.close()


def test_the_bootstrap_admin_gets_the_ownerless_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    db = db_session()
    try:
        db.add(ApiToken(kind="personal", name="old", token_hash="a" * 64, prefix="lfp_old", scopes=["read"]))
        db.add(ApiToken(kind="ingest", name="arcane", token_hash="b" * 64, prefix="lfi_old", scopes=[]))
        db.commit()
    finally:
        db.close()
    _fresh_instance(monkeypatch)
    db = db_session()
    try:
        admin = users.by_username(db, "admin")
        assert admin is not None and admin.must_change_password
        assert {t.user_id for t in db.scalars(select(ApiToken))} == {admin.id}
    finally:
        db.close()


def test_five_failed_logins_lock_the_account(admin: Api, client: TestClient) -> None:
    make_user(admin, "dana")
    for _ in range(4):
        r = _login(client, "dana", "wrong-password")
        assert r.status_code == 401 and r.json()["code"] == "invalid_credentials"
    r = _login(client, "dana", "wrong-password")
    assert r.status_code == 429 and r.json()["code"] == "account_locked"
    # locked: even the right password fails for 15 minutes
    assert _login(client, "dana", USER_PASSWORD).json()["code"] == "account_locked"
    db = db_session()
    try:
        user = users.by_username(db, "dana")
        assert user is not None and user.locked_until is not None
        assert user.locked_until - utcnow() > timedelta(minutes=14)
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "user.locked")) is not None
        db.execute(update(User).values(locked_until=utcnow() - timedelta(seconds=1)))
        db.commit()
    finally:
        db.close()
    assert _login(client, "dana", USER_PASSWORD).status_code == 200
    # unknown users and disabled ones fail like a wrong password
    assert _login(client, "nobody", "whatever-password").json()["code"] == "invalid_credentials"


def test_logins_are_rate_limited_per_address(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.ratelimit import login_limiter

    monkeypatch.setattr(login_limiter, "limit", 2)
    codes = [_login(client, "nobody", "whatever-password").status_code for _ in range(3)]
    assert codes == [401, 401, 429]


def test_sessions_need_csrf_on_unsafe_requests(admin: Api) -> None:
    make_user(admin, "dana")
    web = browser_login("dana", USER_PASSWORD)
    assert web.get("/api/v1/projects").status_code == 200  # safe: no token needed
    # without the token, with a wrong one, or from another origin: refused
    r = web.c.post("/api/v1/projects", json={"name": "Shop"})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    assert web.c.post("/api/v1/projects", json={"name": "Shop"}, headers={"X-CSRF-Token": "x"}).status_code == 403
    cross = {"X-CSRF-Token": web.csrf, "Origin": "https://evil.example.com"}
    assert web.c.post("/api/v1/projects", json={"name": "Shop"}, headers=cross).status_code == 403
    # header or form field
    assert web.post("/api/v1/projects", json={"name": "Shop"}).status_code == 201
    same = {"Origin": "http://testserver"}
    r = web.c.post("/logout", data={"csrf_token": "wrong"}, headers=same, follow_redirects=False)
    assert r.status_code == 403
    r = web.c.post("/logout", data={"csrf_token": web.csrf}, headers=same, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert web.get("/api/v1/whoami").status_code == 401
    # a bearer token never uses the cookie, and needs no CSRF token
    token = user_token(admin, make_user(admin, "erik")["id"])
    other = browser_login("dana", USER_PASSWORD)
    r = other.c.post("/api/v1/projects", json={"name": "Erik's"}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 201
    assert other.c.get("/api/v1/whoami", headers={"Authorization": "Bearer lfp_nope"}).status_code == 401


def test_the_login_form(admin: Api) -> None:
    make_user(admin, "dana")
    client = TestClient(create_app())
    form = {"username": "dana", "password": "wrong", "next": "/projects/x"}
    r = client.post("/login", data=form, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?error=invalid_credentials&next=/projects/x"
    form["password"] = USER_PASSWORD
    r = client.post("/login", data=form, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/projects/x" and "lf_session=" in r.headers["set-cookie"]
    assert client.get("/api/v1/whoami").json()["kind"] == "session"
    # never a redirect to another host, never a cross-site login
    r = client.post("/login", data={**form, "next": "//evil.example.com"}, follow_redirects=False)
    assert r.headers["location"] == "/"
    r = client.post("/login", data=form, headers={"Origin": "https://evil.example.com"}, follow_redirects=False)
    assert r.status_code == 403


def test_sessions_last_30_days_from_their_last_use(admin: Api) -> None:
    make_user(admin, "dana")
    web = browser_login("dana", USER_PASSWORD)
    db = db_session()
    try:
        [sess] = list(db.scalars(select(UserSession)))
        assert sess.expires_at - utcnow() > timedelta(days=29)
        # used again after more than an hour: renewed, and the cookie is set again
        db.execute(
            update(UserSession).values(
                last_seen_at=utcnow() - timedelta(days=2), expires_at=utcnow() + timedelta(days=28)
            )
        )
        db.commit()
    finally:
        db.close()
    r = web.get("/api/v1/whoami")
    assert r.status_code == 200 and "lf_session=" in r.headers.get("set-cookie", "")
    db = db_session()
    try:
        sess = db.scalar(select(UserSession))
        assert sess is not None and sess.expires_at - utcnow() > timedelta(days=29)
        db.execute(update(UserSession).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    finally:
        db.close()
    assert web.get("/api/v1/whoami").status_code == 401


def test_a_password_change_ends_the_other_sessions(admin: Api) -> None:
    make_user(admin, "dana")
    phone = browser_login("dana", USER_PASSWORD)
    laptop = browser_login("dana", USER_PASSWORD)
    body = {"current_password": USER_PASSWORD, "new_password": "another-good-password"}
    assert laptop.post("/api/v1/auth/password", json=body).status_code == 204
    assert laptop.get("/api/v1/whoami").status_code == 200
    assert phone.get("/api/v1/whoami").status_code == 401


def test_the_cli_logs_in_for_a_personal_token(admin: Api, client: TestClient) -> None:
    dana = make_user(admin, "dana")
    r = client.post("/api/v1/auth/token", json={"username": "dana", "password": USER_PASSWORD, "name": "cli@laptop"})
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["token"].startswith("lfp_") and created["name"] == "cli@laptop"
    assert created["scopes"] == ["read", "write"] and created["user_id"] == dana["id"]
    me = Api(client, created["token"]).get("/api/v1/whoami").json()
    assert me["kind"] == "personal" and me["user"]["username"] == "dana" and me["actor"] == "dana"
    # listed on the user's own tokens, revocable there
    mine = Api(client, created["token"]).get("/api/v1/tokens").json()
    assert [t["name"] for t in mine] == ["cli@laptop"]
    # a wrong password fails and counts
    bad = client.post("/api/v1/auth/token", json={"username": "dana", "password": "wrong"})
    assert bad.status_code == 401
    # admins get the admin scope too
    r = client.post("/api/v1/auth/token", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.json()["scopes"] == ["admin", "read", "write"]


def test_the_cli_login_with_a_required_password_change(admin: Api, client: TestClient) -> None:
    r = admin.post("/api/v1/admin/users", json={"username": "erik", "password": "initial-password-123"})
    assert r.status_code == 201
    body = {"username": "erik", "password": "initial-password-123", "name": "cli@laptop"}
    r = client.post("/api/v1/auth/token", json=body)
    assert r.status_code == 403 and r.json()["code"] == "password_change_required"
    assert "new_password" in r.json()["detail"]
    r = client.post("/api/v1/auth/token", json={**body, "new_password": "erik"})
    assert r.status_code == 422 and r.json()["code"] == "weak_password"
    r = client.post("/api/v1/auth/token", json={**body, "new_password": "erik-chose-a-new-one"})
    assert r.status_code == 201
    assert Api(client, r.json()["token"]).get("/api/v1/projects").status_code == 200
    assert _login(client, "erik", "erik-chose-a-new-one").status_code == 200


def test_tokens_act_as_their_owner_and_scopes_only_narrow(admin: Api, client: TestClient) -> None:
    dana = make_user(admin, "dana")
    token = user_token(admin, dana["id"], scopes=["read", "write"])
    me = Api(client, token)
    # a user who is not an admin cannot get or create admin-scoped tokens
    r = admin.post("/api/v1/admin/tokens", json={"name": "x", "scopes": ["admin"], "user_id": dana["id"]})
    assert r.status_code == 422 and r.json()["code"] == "invalid_scope"
    assert me.post("/api/v1/tokens", json={"name": "y", "scopes": ["admin"]}).status_code == 422
    assert me.get("/api/v1/admin/tokens").json()["code"] == "admin_required"
    # a read token creates no write token
    reader = Api(client, me.post("/api/v1/tokens", json={"name": "reader", "scopes": ["read"]}).json()["token"])
    assert reader.post("/api/v1/tokens", json={"name": "z", "scopes": ["read"]}).status_code == 403
    # revoking one's own token; someone else's is not found
    mine = me.get("/api/v1/tokens").json()
    reader_id = next(t["id"] for t in mine if t["name"] == "reader")
    erik = Api(client, user_token(admin, make_user(admin, "erik")["id"]))
    assert erik.delete(f"/api/v1/tokens/{reader_id}").status_code == 404
    assert me.delete(f"/api/v1/tokens/{reader_id}").status_code == 204
    assert reader.get("/api/v1/whoami").status_code == 401
    # a disabled user's tokens stop working; deleting the user deletes them
    assert admin.patch(f"/api/v1/admin/users/{dana['id']}", json={"disabled": True}).status_code == 200
    assert me.get("/api/v1/whoami").status_code == 401
    assert admin.delete(f"/api/v1/admin/users/{dana['id']}").status_code == 204
    db = db_session()
    try:
        assert db.scalar(select(ApiToken).where(ApiToken.name == "token", ApiToken.kind == "personal")) is not None
        assert {t.name for t in db.scalars(select(ApiToken))} == {"token"}  # erik's
    finally:
        db.close()


def test_admins_manage_users(admin: Api, client: TestClient) -> None:
    r = admin.post(
        "/api/v1/admin/users",
        json={"username": "dana", "display_name": "Dana", "email": "dana@example.com", "password": "short"},
    )
    assert r.status_code == 422 and r.json()["code"] == "weak_password"
    r = admin.post("/api/v1/admin/users", json={"username": "dana", "password": "initial-password-123"})
    assert r.status_code == 201
    dana = r.json()
    assert dana["must_change_password"] is True and dana["is_admin"] is False and "password_hash" not in dana
    assert admin.post("/api/v1/admin/users", json={"username": "DANA", "password": "x" * 12}).status_code == 409
    assert admin.post("/api/v1/admin/users", json={"username": "bad name", "password": "x" * 12}).status_code == 422
    listed = admin.get("/api/v1/admin/users").json()
    assert [u["username"] for u in listed] == ["admin", "dana"] and listed[0]["password_from_env"] is True
    # make admin, reset the password (forced change, sessions end)
    r = admin.patch(f"/api/v1/admin/users/{dana['id']}", json={"is_admin": True, "display_name": "Dana D."})
    assert r.json()["is_admin"] is True and r.json()["display_name"] == "Dana D."
    make_user(admin, "erik")
    web = browser_login("erik", USER_PASSWORD)
    erik_id = next(u["id"] for u in admin.get("/api/v1/admin/users").json() if u["username"] == "erik")
    r = admin.post(f"/api/v1/admin/users/{erik_id}/password", json={"password": "reset-by-the-admin"})
    assert r.status_code == 204
    assert web.get("/api/v1/whoami").status_code == 401
    r = _login(client, "erik", "reset-by-the-admin")
    assert r.json()["user"]["must_change_password"] is True
    # the environment's admin password cannot be reset here
    admin_id = listed[0]["id"]
    r = admin.post(f"/api/v1/admin/users/{admin_id}/password", json={"password": "reset-by-the-admin"})
    assert r.status_code == 409
    # non-admins cannot manage users
    erik_token = user_token(admin, erik_id)
    assert Api(client, erik_token).get("/api/v1/admin/users").status_code == 403
    rows = admin.get("/api/v1/admin/audit", params={"action": "user."}).json()["items"]
    assert {"user.created", "user.updated", "user.password_reset"} <= {row["action"] for row in rows}
    assert "reset-by-the-admin" not in str(rows)


def test_the_last_admin_stays(admin: Api) -> None:
    [me] = admin.get("/api/v1/admin/users").json()
    for change in ({"is_admin": False}, {"disabled": True}):
        r = admin.patch(f"/api/v1/admin/users/{me['id']}", json=change)
        assert r.status_code == 409 and r.json()["code"] == "last_admin"
    assert admin.delete(f"/api/v1/admin/users/{me['id']}").status_code == 409
    other = make_user(admin, "dana", is_admin=True)
    assert admin.patch(f"/api/v1/admin/users/{me['id']}", json={"is_admin": False}).status_code == 200
    assert admin.delete(f"/api/v1/admin/users/{other['id']}").status_code == 409


def test_admins_manage_memberships(admin: Api, client: TestClient) -> None:
    project = admin.post("/api/v1/projects", json={"name": "Shop"}).json()
    dana = make_user(admin, "dana")
    r = admin.put(f"/api/v1/projects/{project['id']}/members/{dana['id']}", json={"role": "viewer"})
    assert r.status_code == 200 and [(m["username"], m["role"]) for m in r.json()] == [("dana", "viewer")]
    r = admin.put(f"/api/v1/projects/{project['id']}/members/{dana['id']}", json={"role": "owner"})
    assert r.status_code == 422
    me = Api(client, user_token(admin, dana["id"]))
    whoami = me.get("/api/v1/whoami").json()["user"]
    assert whoami["memberships"] == [{"project_id": project["id"], "project_name": "Shop", "role": "viewer"}]
    assert me.get(f"/api/v1/projects/{project['id']}/members").status_code == 200
    # a viewer changes no memberships (maintainers and admins do)
    r = me.put(f"/api/v1/projects/{project['id']}/members/{dana['id']}", json={"role": "maintainer"})
    assert r.status_code == 403
    assert admin.delete(f"/api/v1/projects/{project['id']}/members/{dana['id']}").status_code == 204
    assert me.get(f"/api/v1/projects/{project['id']}").status_code == 404
    assert admin.delete(f"/api/v1/projects/{project['id']}/members/{dana['id']}").status_code == 404


def test_a_user_who_creates_a_project_maintains_it(admin: Api, client: TestClient) -> None:
    dana = make_user(admin, "dana")
    me = Api(client, user_token(admin, dana["id"]))
    project = me.post("/api/v1/projects", json={"name": "Dana's"}).json()
    members = admin.get(f"/api/v1/projects/{project['id']}/members").json()
    assert [(m["username"], m["role"]) for m in members] == [("dana", "maintainer")]
    # admins become no members: they see every project anyway
    other = admin.post("/api/v1/projects", json={"name": "Admin's"}).json()
    assert admin.get(f"/api/v1/projects/{other['id']}/members").json() == []


def test_expired_sessions_are_purged() -> None:
    db = db_session()
    try:
        user = users.by_username(db, "admin")
        assert user is not None
        users.create_session(db, user)
        db.execute(update(UserSession).values(expires_at=utcnow() - timedelta(seconds=1)))
        assert users.purge_sessions(db) == 1
        db.execute(delete(UserSession))
        db.commit()
    finally:
        db.close()


def test_the_admin_token_needs_no_user(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.conftest import ADMIN_TOKEN

    me = api.as_token(ADMIN_TOKEN).get("/api/v1/whoami").json()
    assert me["kind"] == "admin" and me["user"]["username"] == "admin"
    monkeypatch.setattr(deps.get_settings(), "admin_token", "")
    assert api.as_token(ADMIN_TOKEN).get("/api/v1/whoami").status_code == 401
