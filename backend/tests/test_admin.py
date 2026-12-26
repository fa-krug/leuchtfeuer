from __future__ import annotations

import hashlib

from sqlalchemy import select

from app.models import Setting
from tests.conftest import Api, db_session


def test_test_mail_without_smtp_host(admin: Api) -> None:
    r = admin.post("/api/v1/admin/notifications/test-mail", json={"to": "dev@example.com"})
    assert r.status_code == 200 and r.json()["ok"] is False and "smtp_host" in r.json()["detail"]
    assert admin.get("/api/v1/admin/settings/notifications").status_code == 404


def test_api_docs_are_served_without_a_cdn(client) -> None:  # type: ignore[no-untyped-def]
    page = client.get("/api/docs")
    assert page.status_code == 200
    assert "/api/docs/assets/swagger-ui-bundle.js" in page.text and "cdn" not in page.text.lower()
    csp = page.headers["content-security-policy"]
    assert "script-src 'self' 'sha256-" in csp and "https:" not in csp and "unsafe-eval" not in csp
    js = client.get("/api/docs/assets/swagger-ui-bundle.js")
    assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript")
    assert client.get("/api/docs/assets/swagger-ui.css").status_code == 200
    assert client.get("/api/docs/assets/../core.py").status_code == 404
    assert client.get("/api/docs/assets/redoc.standalone.js").status_code == 404


def test_settings_validation_and_unknown_area(admin: Api) -> None:
    assert admin.put("/api/v1/admin/settings/schedules", json={"daily_time": "25:00"}).status_code == 422
    assert admin.put("/api/v1/admin/settings/schedules", json={"retention_days": 1}).status_code == 422
    assert admin.put("/api/v1/admin/settings/schedules", json={"daily_time": "04:30"}).status_code == 200
    assert admin.get("/api/v1/admin/settings/nope").status_code == 404


def test_profile_versioning(admin: Api) -> None:
    prof = admin.get("/api/v1/admin/profile").json()
    assert prof["version"] == 1
    content = prof["content"]
    content["tools"]["biome"]["enabled"] = True
    r = admin.put("/api/v1/admin/profile", json={"content": content})
    assert r.json()["version"] == 2 and r.json()["updated_by"] == "admin"
    versions = admin.get("/api/v1/admin/profile/versions").json()
    assert [v["version"] for v in versions] == [2, 1]
    assert versions[0]["created_by"] == "admin"


def test_catalog_includes_custom_tools(admin: Api) -> None:
    admin.put(
        "/api/v1/admin/settings/scanners",
        json={"custom_tools": [{"id": "semgrep-pro", "name": "Internal", "category": "sast", "kpi": "security"}]},
    )
    body = admin.get("/api/v1/catalog/tools").json()
    tools = body["tools"]
    assert any(t["id"] == "semgrep-pro" and t["custom"] for t in tools)
    assert any(t["id"] == "ruff" for t in tools)
    packs = {p["id"]: p for p in body["packs"]}
    assert "ruff" in packs["python"]["tools"] and packs["python"]["languages"] == ["python"]
    assert packs["custom"]["tools"] == ["semgrep-pro"]


def test_audit_export_and_facets(admin: Api) -> None:
    admin.as_token(admin.token or "", actor="dana@example.com").put(
        "/api/v1/admin/settings/schedules", json={"retention_days": 400}
    )
    r = admin.get("/api/v1/admin/audit/export", params={"format": "csv"})
    assert r.status_code == 200 and r.text.startswith("id,at,token_name,actor,action")
    r = admin.get("/api/v1/admin/audit/export", params={"format": "json"})
    entry = next(e for e in r.json() if e["action"] == "settings.updated")
    assert entry["token_name"] == "admin" and entry["actor"] == "dana@example.com"
    facets = admin.get("/api/v1/admin/audit/facets").json()
    assert "settings.updated" in facets["actions"] and facets["actions"] == sorted(facets["actions"])
    assert "admin" in facets["tokens"] and "dana@example.com" in facets["actors"]
    found = admin.get("/api/v1/admin/audit", params={"actor": "dana"}).json()["items"]
    assert [e["action"] for e in found] == ["settings.updated"]


def test_system_info(admin: Api) -> None:
    info = admin.get("/api/v1/system/info").json()
    assert info["db"] == "ok" and info["migrations"] == "0007"
    assert info["worker"]["alive"] is False


def test_api_404_and_pages(client) -> None:  # type: ignore[no-untyped-def]
    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    # pages need a login; unknown pages are HTML 404s
    assert client.get("/projects/123", follow_redirects=False).headers["location"].startswith("/login")
    r = client.get("/does-not-exist")
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/html")
    assert "default-src 'none'" in client.get("/api/health").headers["content-security-policy"]


def test_settings_rows(admin: Api) -> None:
    db = db_session()
    try:
        assert db.scalar(select(Setting).where(Setting.key == "schedules")) is None
    finally:
        db.close()


def test_schedules_run_now(admin: Api) -> None:
    r = admin.post("/api/v1/admin/schedules/retention/run")
    assert r.status_code == 202 and r.json() == {"schedule": "retention", "queued": True}
    assert admin.post("/api/v1/admin/schedules/retention/run").json()["queued"] is False
    assert admin.post("/api/v1/admin/schedules/nope/run").status_code == 422


def test_downloads_rules_and_cli(client, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import gzip
    import io
    import tarfile

    from app.core.config import get_settings

    r = client.get("/api/v1/downloads/rules/opengrep.tar.gz")  # served from the repo's rules/ in development
    assert r.status_code == 200
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(r.content))) as tar:
        names = tar.getnames()
    assert "opengrep/python.yml" in names and "opengrep/LICENSE" in names
    assert client.get("/api/v1/downloads/rules/opengrep.tar.gz").content == r.content  # deterministic
    (tmp_path / "cli").mkdir()
    (tmp_path / "cli" / "leuchtfeuer-linux-amd64").write_bytes(b"\x7fELF fake")
    monkeypatch.setattr(get_settings(), "downloads_dir", tmp_path)
    assert client.get("/api/v1/downloads/cli/linux/amd64").content == b"\x7fELF fake"
    assert client.get("/api/v1/downloads/cli/windows/amd64").status_code == 404
    assert client.get("/api/v1/downloads/cli/linux/arm64").status_code == 404
    assert client.get("/api/v1/downloads").json()["cli"] == ["/api/v1/downloads/cli/linux/amd64"]
    # The checksums of the builds, in sha256sum's format (pipelines and the hook check downloads against them).
    sums = client.get("/api/v1/downloads/cli/SHA256SUMS")
    assert sums.status_code == 200
    assert sums.text == hashlib.sha256(b"\x7fELF fake").hexdigest() + "  linux-amd64/leuchtfeuer\n"
    assert client.get("/api/v1/downloads").json()["checksums"] == "/api/v1/downloads/cli/SHA256SUMS"
    # Gitleaks comes from its official release (pinned in the hook), never from the server.
    assert "tools" not in client.get("/api/v1/downloads").json()
    assert client.get("/api/v1/downloads/tools/gitleaks/linux/amd64").status_code == 404


def test_catalog_exposes_pipeline_steps(admin: Api) -> None:
    tools = {t["id"]: t for t in admin.get("/api/v1/catalog/tools").json()["tools"]}
    assert tools["ruff"]["ci_image"] == "ghcr.io/astral-sh/ruff:0.17.5-alpine"
    assert tools["gitleaks"]["in_upload_job"] is True
