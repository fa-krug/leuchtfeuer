"""Token authentication: the admin token from the environment, named tokens with scopes, CI and ingest tokens."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.auth import deps
from app.core.db import utcnow
from app.core.ratelimit import ci_limiter
from app.models import ApiToken, AuditEvent, TriageDecision
from tests.conftest import ADMIN_TOKEN, Api, db_session, named_token
from tests.sarif_factory import result, run, upload
from tests.test_scans import SHA1, SHA2, post_scan


def test_requests_need_a_token(api: Api) -> None:
    r = api.get("/api/v1/projects")
    assert r.status_code == 401 and r.json()["code"] == "not_authenticated"
    assert api.as_token("not-a-token").get("/api/v1/projects").json()["code"] == "invalid_token"
    assert api.as_token("lfp_unknown").get("/api/v1/projects").status_code == 401
    # public: health and downloads
    assert api.get("/api/health").status_code == 200
    assert api.get("/api/v1/downloads").status_code == 200


def test_the_admin_token_comes_from_the_environment(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    admin = api.as_token(ADMIN_TOKEN)
    me = admin.get("/api/v1/whoami").json()
    user = me.pop("user")
    assert me == {
        "name": "admin",
        "kind": "admin",
        "scopes": ["read", "write", "admin"],
        "actor": None,
        "expires_at": None,
    }
    # it acts as the bootstrap admin user
    assert user["username"] == "admin" and user["is_admin"] and not user["must_change_password"]
    assert api.as_token(ADMIN_TOKEN + "x").get("/api/v1/whoami").status_code == 401
    # without LEUCHTFEUER_ADMIN_TOKEN there is no admin token, an empty one included
    monkeypatch.setattr(deps.get_settings(), "admin_token", "")
    assert admin.get("/api/v1/whoami").status_code == 401
    assert api.as_token("").get("/api/v1/whoami").status_code == 401


def test_named_tokens_are_created_once_and_stored_as_hashes(admin: Api) -> None:
    r = admin.post("/api/v1/admin/tokens", json={"name": "app-factory", "scopes": ["read", "write"]})
    assert r.status_code == 201, r.text
    created = r.json()
    raw = created["token"]
    assert raw.startswith("lfp_") and created["prefix"] == raw[:12] and created["created_by"] == "admin"
    listed = admin.get("/api/v1/admin/tokens", params={"kind": "personal"}).json()
    assert [t["name"] for t in listed] == ["app-factory"] and "token" not in listed[0]
    db = db_session()
    try:
        row = db.scalar(select(ApiToken).where(ApiToken.name == "app-factory"))
        assert row is not None and raw not in row.token_hash and len(row.token_hash) == 64
        assert row.last_used_at is None
    finally:
        db.close()
    me = admin.as_token(raw).get("/api/v1/whoami").json()
    assert (me["name"], me["kind"], me["scopes"]) == ("app-factory", "personal", ["read", "write"])
    db = db_session()
    try:
        assert db.scalar(select(ApiToken.last_used_at).where(ApiToken.name == "app-factory")) is not None
        audit = db.scalar(select(AuditEvent).where(AuditEvent.action == "token.created"))
        assert audit is not None and raw not in str(audit.after) and audit.after["name"] == "app-factory"
    finally:
        db.close()
    # names are unique among active tokens, and the server's own names are reserved
    assert admin.post("/api/v1/admin/tokens", json={"name": "app-factory"}).status_code == 409
    for name in ("admin", "scheduler", "ci:abc"):
        assert admin.post("/api/v1/admin/tokens", json={"name": name}).status_code == 422
    assert admin.post("/api/v1/admin/tokens", json={"name": "x", "scopes": ["root"]}).status_code == 422


def test_scopes(admin: Api) -> None:
    reader = admin.as_token(named_token(admin, "reader", ["read"]))
    writer = admin.as_token(named_token(admin, "writer", ["write"]))
    second_admin = admin.as_token(named_token(admin, "ops", ["admin"]))
    assert reader.get("/api/v1/projects").status_code == 200
    r = reader.post("/api/v1/projects", json={"name": "Shop"})
    assert r.status_code == 403 and r.json()["code"] == "insufficient_scope"
    assert writer.get("/api/v1/projects").status_code == 200  # write includes read
    assert writer.post("/api/v1/projects", json={"name": "Shop"}).status_code == 201
    for who in (reader, writer):
        assert who.get("/api/v1/admin/tokens").json()["code"] == "admin_required"
        assert who.get("/api/v1/admin/settings/system").status_code == 403
    assert second_admin.get("/api/v1/admin/tokens").status_code == 200  # admin includes read and write
    assert second_admin.post("/api/v1/projects", json={"name": "Other"}).status_code == 201


def test_revoked_and_expired_tokens_fail(admin: Api) -> None:
    raw = named_token(admin, "temp", ["read"])
    token_id = admin.get("/api/v1/admin/tokens").json()[0]["id"]
    assert admin.as_token(raw).get("/api/v1/projects").status_code == 200
    assert admin.delete(f"/api/v1/admin/tokens/{token_id}").status_code == 204
    r = admin.as_token(raw).get("/api/v1/projects")
    assert r.status_code == 401 and r.json()["code"] == "invalid_token"
    assert admin.get("/api/v1/admin/tokens").json() == []
    revoked = admin.get("/api/v1/admin/tokens", params={"include_revoked": True}).json()
    assert revoked[0]["revoked_at"] is not None
    assert admin.post("/api/v1/admin/tokens", json={"name": "temp"}).status_code == 201  # the name is free again

    raw = named_token(admin, "short", ["read"])
    db = db_session()
    try:
        row = db.scalar(select(ApiToken).where(ApiToken.name == "short"))
        assert row is not None
        row.expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()
    assert admin.as_token(raw).get("/api/v1/projects").status_code == 401
    past = (utcnow() - timedelta(days=1)).isoformat()
    assert admin.post("/api/v1/admin/tokens", json={"name": "old", "expires_at": past}).status_code == 422


def test_ci_tokens_upload_and_read_their_gate_only(admin: Api, repo_with_token: dict[str, Any]) -> None:
    ci = admin.as_token(repo_with_token["token"])
    assert ci.get("/api/v1/ci/whoami").status_code == 200
    for method, url in (("get", "/api/v1/projects"), ("get", "/api/v1/whoami"), ("post", "/api/v1/findings/triage")):
        r = getattr(ci, method)(url)
        assert r.status_code == 403 and r.json()["code"] == "insufficient_scope", url
    # revoking a CI token ends its uploads
    token_id = admin.get(f"/api/v1/repositories/{repo_with_token['repo']['id']}/ci-tokens").json()[0]["id"]
    assert admin.delete(f"/api/v1/ci-tokens/{token_id}").status_code == 204
    assert ci.get("/api/v1/ci/whoami").status_code == 401


def test_ci_uploads_are_rate_limited(
    admin: Api, repo_with_token: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ci_limiter, "limit", 2)
    ci = admin.as_token(repo_with_token["token"])
    body = upload(SHA1, runs=[run("ruff", "lint", [])])
    assert [ci.post("/api/v1/ci/scans", json=body).status_code for _ in range(3)] == [202, 202, 429]
    assert ci.post("/api/v1/ci/scans", json=body).json()["code"] == "rate_limited"
    # another token has its own budget
    other = admin.post(f"/api/v1/repositories/{repo_with_token['repo']['id']}/ci-tokens", json={}).json()["token"]
    assert admin.as_token(other).post("/api/v1/ci/scans", json=body).status_code == 202


def test_ingest_tokens_are_refused_everywhere_else(admin: Api) -> None:
    db = db_session()
    try:
        from app.core import crypto

        raw = crypto.new_token("lfi")
        db.add(ApiToken(kind="ingest", name="logs", token_hash=crypto.hash_token(raw), prefix=raw[:12], scopes=[]))
        db.commit()
    finally:
        db.close()
    assert admin.as_token(raw).get("/api/v1/projects").status_code == 403
    assert admin.as_token(raw).get("/api/v1/ci/whoami").status_code == 401


def test_triage_records_the_token_and_the_actor(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=[run("ruff", "lint", [])]))
    new = [run("ruff", "lint", [result("ruff", "F401", "a.py", 3, "unused import", level="error")])]
    res = post_scan(admin, tok, upload(SHA2, branch="f", target_branch="main", merge_base_sha=SHA1, runs=new))
    fid = res["new_findings"][0]["id"]
    triager = admin.as_token(named_token(admin, "app-factory", ["write"]), actor="dana@example.com")
    r = triager.post(
        "/api/v1/findings/triage",
        json={
            "finding_ids": [fid],
            "status": "accepted_risk",
            "justification": "fixed next sprint",
            "expires_at": (utcnow() + timedelta(days=30)).isoformat(),
        },
    )
    assert r.status_code == 200, r.text
    history = admin.get(f"/api/v1/findings/{fid}/triage-history").json()
    assert (history[0]["token_name"], history[0]["actor"]) == ("app-factory", "dana@example.com")
    detail = admin.get(f"/api/v1/findings/{fid}").json()
    assert detail["accepted_by"] == "app-factory (dana@example.com)"
    audit = admin.get("/api/v1/admin/audit", params={"action": "triage.updated"}).json()["items"]
    assert (audit[0]["token_name"], audit[0]["actor"]) == ("app-factory", "dana@example.com")
    # without the header only the token is recorded; the actor is cut to 200 printable characters
    admin.as_token(admin.token or "", actor="x" * 300 + "\x00").post(
        "/api/v1/findings/triage", json={"finding_ids": [fid], "status": "confirmed"}
    )
    db = db_session()
    try:
        latest = db.scalars(select(TriageDecision).order_by(TriageDecision.created_at.desc())).first()
        assert latest is not None and latest.token_name == "admin" and latest.actor == "x" * 200
    finally:
        db.close()
