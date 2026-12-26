"""Projects and repositories: a repository's host is metadata only."""

from __future__ import annotations

from typing import Any

from tests.conftest import Api, add_repository, named_token


def test_project_and_repository_metadata(admin: Api) -> None:
    p = admin.post("/api/v1/projects", json={"name": "Shop", "owner": "Team Shop"})
    assert p.status_code == 201, p.text
    pid = p.json()["id"]
    assert admin.post("/api/v1/projects", json={"name": "shop"}).json()["code"] == "exists"
    r = admin.post(
        f"/api/v1/projects/{pid}/repositories",
        json={"path": "acme/shop", "provider": "github", "url": "https://github.com/acme/shop", "languages": {"go": 3}},
    )
    assert r.status_code == 201, r.text
    repo = r.json()
    assert (repo["provider_kind"], repo["url"], repo["default_branch"]) == (
        "github",
        "https://github.com/acme/shop",
        "main",
    )
    assert repo["languages"] == {"go": 3} and repo["pipeline_check"] is None
    assert admin.post(f"/api/v1/projects/{pid}/repositories", json={"path": "acme/shop"}).status_code == 409
    bad = admin.post(f"/api/v1/projects/{pid}/repositories", json={"path": "x", "provider": "bitbucket"})
    assert bad.status_code == 422

    u = admin.patch(f"/api/v1/repositories/{repo['id']}", json={"default_branch": "develop", "provider": "gitlab"})
    assert u.status_code == 200 and u.json()["default_branch"] == "develop" and u.json()["provider_kind"] == "gitlab"
    audit = admin.get("/api/v1/admin/audit", params={"action": "repository.updated"}).json()["items"]
    assert audit[0]["before"] == {"default_branch": "main", "provider": "github"}
    assert admin.patch(f"/api/v1/projects/{pid}", json={"owner": "Platform"}).json()["owner"] == "Platform"


def test_writers_manage_projects_admins_delete_them(admin: Api) -> None:
    writer = admin.as_token(named_token(admin, "writer", ["write"]), actor="sam")
    p = writer.post("/api/v1/projects", json={"name": "Shop"}).json()
    repo = add_repository(writer, p["id"], "acme/shop")
    token = writer.post(f"/api/v1/repositories/{repo['id']}/ci-tokens", json={"name": "ci"})
    assert token.status_code == 201 and token.json()["token"].startswith("lfci_")
    assert token.json()["created_by"] == "writer (sam)"
    assert writer.delete(f"/api/v1/repositories/{repo['id']}").status_code == 403
    assert writer.delete(f"/api/v1/projects/{p['id']}").status_code == 403
    audit = admin.get("/api/v1/admin/audit", params={"action": "project.created"}).json()["items"]
    assert (audit[0]["token_name"], audit[0]["actor"]) == ("writer", "sam")
    assert admin.delete(f"/api/v1/projects/{p['id']}").status_code == 204
    assert admin.get(f"/api/v1/projects/{p['id']}").status_code == 404


def test_kpis_tell_whether_each_default_branch_was_scanned(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from tests.sarif_factory import upload
    from tests.test_scans import SHA1, SHA2, baseline_runs, post_scan

    pid, tok = repo_with_token["project"]["id"], repo_with_token["token"]
    add_repository(admin, pid, "group/web", default_branch="develop")
    states = admin.get(f"/api/v1/projects/{pid}/kpis").json()["repositories"]
    assert [(s["path"], s["default_branch"], s["default_branch_scanned"]) for s in states] == [
        ("group/app", "main", False),
        ("group/web", "develop", False),
    ]
    assert all(s["last_default_branch_scan_at"] is None for s in states)
    # a branch scan does not count, the default branch's does
    post_scan(admin, tok, upload(SHA1, branch="feature/x", runs=baseline_runs()))
    assert not admin.get(f"/api/v1/projects/{pid}/kpis").json()["repositories"][0]["default_branch_scanned"]
    post_scan(admin, tok, upload(SHA2, runs=baseline_runs()))
    app, web = admin.get(f"/api/v1/projects/{pid}/kpis").json()["repositories"]
    assert app["default_branch_scanned"] and app["last_default_branch_scan_at"] is not None
    assert not web["default_branch_scanned"]
