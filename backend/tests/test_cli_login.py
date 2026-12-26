"""Browser-approved CLI logins: the loopback flow with PKCE and the device-code flow."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.core.db import utcnow
from app.main import create_app
from app.models import AuditEvent, CliLogin
from app.services import cli_login
from tests.conftest import USER_PASSWORD, Api, Browser, browser_login, db_session, make_user

REDIRECT = "http://127.0.0.1:53682/callback"


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _params(challenge: str, redirect_uri: str = REDIRECT, **extra: str) -> dict[str, str]:
    return {
        "redirect_uri": redirect_uri,
        "state": "s-123",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "name": "cli@laptop",
        **extra,
    }


def _allow(b: Browser, challenge: str, decision: str = "allow", **extra: str) -> Any:
    data = {k: v for k, v in _params(challenge, **extra).items() if k != "code_challenge_method"}
    return b.c.post("/cli/login", data={**data, "decision": decision, "csrf_token": b.csrf}, follow_redirects=False)


def _code(response: Any) -> str:
    assert response.status_code == 302, response.text
    target = urlsplit(response.headers["location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == REDIRECT
    query = parse_qs(target.query)
    assert query["state"] == ["s-123"]
    return query["code"][0]


def _audit(action: str) -> list[AuditEvent]:
    db = db_session()
    try:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.id)))
    finally:
        db.close()


def test_the_loopback_flow_issues_a_token_once(admin: Api, client: TestClient) -> None:
    make_user(admin, "dana")
    verifier, challenge = _pkce()
    url = "/cli/login?" + urlencode(_params(challenge))
    # without a session: to the login, and back here afterwards
    r = client.get(url, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=" + quote(url, safe="/")
    dana = browser_login("dana", USER_PASSWORD)
    page = dana.get(url)
    assert page.status_code == 200
    assert "Allow the Leuchtfeuer CLI on cli@laptop to act as dana?" in page.text
    assert "form-action 'self' http://127.0.0.1:53682;" in page.headers["content-security-policy"]
    # the decision needs the CSRF token
    assert dana.c.post("/cli/login", data={"decision": "allow"}).status_code == 403

    code = _code(_allow(dana, challenge))
    body = {"code": code, "code_verifier": verifier, "redirect_uri": REDIRECT}
    r = client.post("/api/v1/auth/cli/token", json=body)
    assert r.status_code == 201, r.text
    token = r.json()
    assert token["name"] == "cli@laptop" and token["scopes"] == ["read", "write"] and token["username"] == "dana"
    assert Api(client, token["token"]).get("/api/v1/whoami").json()["user"]["username"] == "dana"
    # single use
    r = client.post("/api/v1/auth/cli/token", json=body)
    assert r.status_code == 400 and r.json()["code"] == "invalid_grant"
    [created] = [a for a in _audit("token.created") if a.after.get("name") == "cli@laptop"]
    assert created.after["via"] == "browser login" and created.token_name == "dana"
    assert _audit("cli_login.allowed")[0].after == {"name": "cli@laptop", "via": "browser login"}

    # logging in again on the same machine replaces the token
    verifier2, challenge2 = _pkce()
    code = _code(_allow(dana, challenge2))
    r = client.post("/api/v1/auth/cli/token", json={"code": code, "code_verifier": verifier2, "redirect_uri": REDIRECT})
    assert r.status_code == 201
    assert Api(client, token["token"]).get("/api/v1/whoami").status_code == 401
    assert [t["name"] for t in Api(client, r.json()["token"]).get("/api/v1/tokens").json()] == ["cli@laptop"]


def test_an_admin_gets_the_admin_scope() -> None:
    from tests.conftest import ADMIN_PASSWORD

    boss = browser_login("admin", ADMIN_PASSWORD)
    verifier, challenge = _pkce()
    code = _code(_allow(boss, challenge))
    r = boss.c.post("/api/v1/auth/cli/token", json={"code": code, "code_verifier": verifier, "redirect_uri": REDIRECT})
    assert r.status_code == 201 and r.json()["scopes"] == ["admin", "read", "write"]


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://127.0.0.1:53682/callback",
        "http://localhost:53682/callback",
        "http://evil.example.com:53682/callback",
        "http://127.0.0.1/callback",
        "http://127.0.0.1:0/callback",
        "http://user@127.0.0.1:53682/callback",
        "http://127.0.0.1:53682/callback?x=1",
        "http://127.0.0.1:53682/callback#x",
        "http://127.0.0.1.evil.example.com:53682/",
        "http://[::2]:53682/",
        "javascript:alert(1)",
        "",
    ],
)
def test_only_loopback_redirect_uris_are_accepted(admin: Api, redirect_uri: str) -> None:
    make_user(admin, "dana")
    dana = browser_login("dana", USER_PASSWORD)
    _, challenge = _pkce()
    r = dana.get("/cli/login?" + urlencode(_params(challenge, redirect_uri=redirect_uri)), follow_redirects=False)
    assert r.status_code == 400 and "Invalid login request" in r.text and "location" not in r.headers
    r = _allow(dana, challenge, redirect_uri=redirect_uri)
    assert r.status_code == 400 and "location" not in r.headers


def test_ipv6_loopback_and_parameter_checks(admin: Api) -> None:
    make_user(admin, "dana")
    dana = browser_login("dana", USER_PASSWORD)
    _, challenge = _pkce()
    assert (
        dana.get("/cli/login?" + urlencode(_params(challenge, redirect_uri="http://[::1]:8123/cb"))).status_code == 200
    )
    assert dana.get("/cli/login?" + urlencode(_params(challenge, code_challenge_method="plain"))).status_code == 400
    assert dana.get("/cli/login?" + urlencode(_params("short"))).status_code == 400
    assert dana.get("/cli/login?" + urlencode(_params(challenge, state=""))).status_code == 400


def test_a_wrong_verifier_an_expired_code_and_a_deny_get_nothing(admin: Api, client: TestClient) -> None:
    make_user(admin, "dana")
    dana = browser_login("dana", USER_PASSWORD)
    verifier, challenge = _pkce()
    code = _code(_allow(dana, challenge))
    other, _ = _pkce()
    r = client.post("/api/v1/auth/cli/token", json={"code": code, "code_verifier": other, "redirect_uri": REDIRECT})
    assert r.status_code == 400 and r.json()["code"] == "invalid_grant"
    # the failed attempt used the code up
    r = client.post("/api/v1/auth/cli/token", json={"code": code, "code_verifier": verifier, "redirect_uri": REDIRECT})
    assert r.status_code == 400 and r.json()["code"] == "invalid_grant"
    # another redirect_uri
    code = _code(_allow(dana, challenge))
    body = {"code": code, "code_verifier": verifier, "redirect_uri": "http://127.0.0.1:9999/callback"}
    assert client.post("/api/v1/auth/cli/token", json=body).json()["code"] == "invalid_grant"
    # expired
    code = _code(_allow(dana, challenge))
    db = db_session()
    try:
        db.execute(update(CliLogin).values(expires_at=utcnow() - timedelta(seconds=1)))
        db.commit()
    finally:
        db.close()
    body = {"code": code, "code_verifier": verifier, "redirect_uri": REDIRECT}
    assert client.post("/api/v1/auth/cli/token", json=body).json()["code"] == "invalid_grant"
    # deny: back to the CLI with the error, no code
    r = _allow(dana, challenge, decision="deny")
    assert r.status_code == 302 and r.headers["location"] == f"{REDIRECT}?error=access_denied&state=s-123"
    assert [a.after.get("via") for a in _audit("token.created")] == []


def test_the_device_flow(admin: Api, client: TestClient) -> None:
    make_user(admin, "dana")
    r = client.post("/api/v1/auth/cli/device", json={"name": "cli@server"})
    assert r.status_code == 201, r.text
    start = r.json()
    assert re.fullmatch(r"[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}", start["user_code"])
    assert start["verification_uri"] == "http://testserver/cli/device"
    assert start["verification_uri_complete"] == f"http://testserver/cli/device?code={start['user_code']}"
    assert start["expires_in"] == 600 and start["interval"] == 5
    poll = {"device_code": start["device_code"]}

    r = client.post("/api/v1/auth/cli/device/token", json=poll)
    assert r.status_code == 400 and r.json()["code"] == "authorization_pending"
    r = client.post("/api/v1/auth/cli/device/token", json=poll)
    assert r.status_code == 400 and r.json()["code"] == "slow_down"

    dana = browser_login("dana", USER_PASSWORD)
    assert "The code the CLI shows" in dana.get("/cli/device").text
    page = dana.get("/cli/device?code=" + start["user_code"].lower().replace("-", ""))
    assert "Allow the Leuchtfeuer CLI on cli@server to act as dana?" in page.text and start["user_code"] in page.text
    assert "unknown, expired" in dana.get("/cli/device?code=AAAA-AAAA").text
    assert dana.c.post("/cli/device", data={"user_code": start["user_code"], "decision": "allow"}).status_code == 403
    r = dana.c.post(
        "/cli/device",
        data={"user_code": start["user_code"], "decision": "allow", "csrf_token": dana.csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/"

    _rewind_poll()
    r = client.post("/api/v1/auth/cli/device/token", json=poll)
    assert r.status_code == 201, r.text
    assert r.json()["name"] == "cli@server" and r.json()["username"] == "dana"
    assert Api(client, r.json()["token"]).get("/api/v1/whoami").json()["user"]["username"] == "dana"
    _rewind_poll()
    r = client.post("/api/v1/auth/cli/device/token", json=poll)
    assert r.status_code == 400 and r.json()["code"] == "invalid_grant"
    assert [a.after.get("via") for a in _audit("token.created")] == ["device code"]
    # a decided code can't be allowed again
    r = dana.c.post(
        "/cli/device",
        data={"user_code": start["user_code"], "decision": "allow", "csrf_token": dana.csrf},
        follow_redirects=False,
    )
    assert r.headers["location"] == "/cli/device"


def _rewind_poll() -> None:
    db = db_session()
    try:
        db.execute(update(CliLogin).values(last_poll_at=utcnow() - timedelta(seconds=10)))
        db.commit()
    finally:
        db.close()


def test_a_denied_or_expired_device_login(admin: Api, client: TestClient) -> None:
    make_user(admin, "dana")
    dana = browser_login("dana", USER_PASSWORD)
    start = client.post("/api/v1/auth/cli/device", json={"name": "cli@a"}).json()
    r = dana.c.post(
        "/cli/device",
        data={"user_code": start["user_code"], "decision": "deny", "csrf_token": dana.csrf},
        follow_redirects=False,
    )
    assert r.status_code == 303
    r = client.post("/api/v1/auth/cli/device/token", json={"device_code": start["device_code"]})
    assert r.status_code == 400 and r.json()["code"] == "access_denied"

    start = client.post("/api/v1/auth/cli/device", json={"name": "cli@b"}).json()
    db = db_session()
    try:
        db.execute(
            update(CliLogin).where(CliLogin.state == "pending").values(expires_at=utcnow() - timedelta(seconds=1))
        )
        db.commit()
    finally:
        db.close()
    r = client.post("/api/v1/auth/cli/device/token", json={"device_code": start["device_code"]})
    assert r.status_code == 400 and r.json()["code"] == "expired_token"
    assert "unknown, expired" in dana.get(f"/cli/device?code={start['user_code']}").text
    r = client.post("/api/v1/auth/cli/device/token", json={"device_code": "nope"})
    assert r.status_code == 400 and r.json()["code"] == "invalid_grant"


def test_the_endpoints_are_rate_limited(client: TestClient) -> None:
    codes = [client.post("/api/v1/auth/cli/device", json={"name": "x"}).status_code for _ in range(21)]
    assert codes[:20] == [201] * 20 and codes[20] == 429
    r = client.post("/api/v1/auth/cli/token", json={"code": "x", "code_verifier": "v" * 43, "redirect_uri": REDIRECT})
    assert r.status_code == 429 and r.json()["code"] == "rate_limited"


def test_a_forced_password_change_comes_first(admin: Api) -> None:
    dana = make_user(admin, "dana")
    admin.post(f"/api/v1/admin/users/{dana['id']}/password", json={"password": "initial-pass-1234"})
    b = browser_login("dana", "initial-pass-1234")
    _, challenge = _pkce()
    r = b.get("/cli/login?" + urlencode(_params(challenge)), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/password?next=/cli/login%3F")
    assert b.get("/cli/device", follow_redirects=False).headers["location"] == "/password?next=/cli/device"


def test_user_codes_are_unambiguous() -> None:
    assert not set("01OIL") & set(cli_login.USER_CODE_ALPHABET)
    assert cli_login.normalize_user_code("wxyz-2345") == "WXYZ2345"
    assert TestClient(create_app()).get("/cli/device", follow_redirects=False).status_code == 303
