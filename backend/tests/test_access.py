"""Per-project access: members see only their projects in every list, viewers handle problems and findings,
maintainers manage the project, admins everything else."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.conftest import USER_PASSWORD, Api, add_repository, browser_login, make_user, user_token
from tests.sarif_factory import upload
from tests.test_scans import SHA1, baseline_runs, post_scan


def _pkg(name: str) -> dict[str, str]:
    return {"ecosystem": "npm", "name": name, "current": "1.0.0", "latest": "2.0.0", "manifest": "package.json"}


def _project(admin: Api, name: str) -> dict[str, Any]:
    """A project with a repository, its CI token, a scan with findings and an open event."""
    p = admin.post("/api/v1/projects", json={"name": name}).json()
    repo = add_repository(admin, p["id"], f"group/{name.lower()}")
    token = admin.post(f"/api/v1/repositories/{repo['id']}/ci-tokens", json={"name": "ci"}).json()["token"]
    scan = post_scan(admin, token, upload(SHA1, runs=baseline_runs()))
    ci = {"Authorization": f"Bearer {token}"}
    raised = admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=ci).json()
    event = admin.get(f"/api/v1/events/{raised['events'][0]['id']}").json()
    finding = admin.get("/api/v1/findings", params={"repository_id": repo["id"]}).json()["items"][0]
    return {
        "project": p,
        "repo": repo,
        "token": token,
        "scan_id": scan["scan_id"],
        "event": event,
        "finding": finding,
    }


@pytest.fixture
def world(admin: Api, client: TestClient) -> dict[str, Any]:
    a, b = _project(admin, "Alpha"), _project(admin, "Beta")
    viewer = make_user(admin, "dana", projects={a["project"]["id"]: "viewer"})
    maintainer = make_user(admin, "erik", projects={a["project"]["id"]: "maintainer"})
    outsider = make_user(admin, "fritz")
    hook = {"kind": "webhook", "url": "https://hooks.example.com/lf"}
    for p in (a, b):
        assert admin.post("/api/v1/subscriptions", json={**hook, "project_id": p["project"]["id"]}).status_code == 201
    assert admin.post("/api/v1/subscriptions", json=hook).status_code == 201  # instance-wide
    return {
        "a": a,
        "b": b,
        "viewer": Api(client, user_token(admin, viewer["id"])),
        "maintainer": Api(client, user_token(admin, maintainer["id"])),
        "outsider": Api(client, user_token(admin, outsider["id"])),
    }


def test_lists_show_only_the_members_projects(admin: Api, world: dict[str, Any]) -> None:
    a = world["a"]
    viewer, outsider = world["viewer"], world["outsider"]
    a_id = a["project"]["id"]
    assert [p["name"] for p in admin.get("/api/v1/projects").json()] == ["Alpha", "Beta"]
    assert [p["name"] for p in viewer.get("/api/v1/projects").json()] == ["Alpha"]
    assert outsider.get("/api/v1/projects").json() == []
    # repositories by path
    assert [r["id"] for r in viewer.get("/api/v1/repositories", params={"path": "group/alpha"}).json()] == [
        a["repo"]["id"]
    ]
    assert viewer.get("/api/v1/repositories", params={"path": "group/beta"}).json() == []
    # findings and their groupings
    findings = viewer.get("/api/v1/findings").json()
    assert findings["total"] > 0 and {f["project_id"] for f in findings["items"]} == {a_id}
    assert outsider.get("/api/v1/findings").json()["total"] == 0
    files = viewer.get("/api/v1/findings/files").json()
    assert files and {g["repository_id"] for g in files} == {a["repo"]["id"]}
    assert outsider.get("/api/v1/findings/files").json() == []
    assert outsider.get("/api/v1/findings/rules").json() == []
    assert viewer.get("/api/v1/findings/rules").json() != []
    # events and problems
    assert [e["project"]["id"] for e in viewer.get("/api/v1/events").json()["items"]] == [a_id]
    assert outsider.get("/api/v1/events", params={"state": "all"}).json()["total"] == 0
    # searches
    for url, params in (("/api/v1/search/packages", {"name": "x"}), ("/api/v1/search/cves", {"id": "CVE-2021-1"})):
        assert outsider.get(url, params=params).json() == []
    # subscriptions: maintainers see their projects', viewers none, admins every one
    assert len(admin.get("/api/v1/subscriptions").json()) == 3
    assert [s["project_id"] for s in world["maintainer"].get("/api/v1/subscriptions").json()] == [a_id]
    assert viewer.get("/api/v1/subscriptions").json() == []


def test_objects_of_other_projects_do_not_exist(world: dict[str, Any]) -> None:
    b, viewer = world["b"], world["viewer"]
    for url in (
        f"/api/v1/projects/{b['project']['id']}",
        f"/api/v1/projects/{b['project']['id']}/kpis",
        f"/api/v1/projects/{b['project']['id']}/repositories",
        f"/api/v1/projects/{b['project']['id']}/releases",
        f"/api/v1/projects/{b['project']['id']}/members",
        f"/api/v1/projects/{b['project']['id']}/profile",
        f"/api/v1/repositories/{b['repo']['id']}",
        f"/api/v1/repositories/{b['repo']['id']}/scans",
        f"/api/v1/scans/{b['scan_id']}",
        f"/api/v1/findings/{b['finding']['id']}",
        f"/api/v1/events/{b['event']['id']}",
        f"/api/v1/events/{b['event']['id']}/prompt",
    ):
        r = viewer.get(url)
        assert r.status_code == 404, url
    a = world["a"]
    for url in (
        f"/api/v1/projects/{a['project']['id']}",
        f"/api/v1/repositories/{a['repo']['id']}/scans",
        f"/api/v1/scans/{a['scan_id']}",
        f"/api/v1/findings/{a['finding']['id']}",
        f"/api/v1/events/{a['event']['id']}",
    ):
        assert viewer.get(url).status_code == 200, url


def test_viewers_handle_problems_and_findings(world: dict[str, Any]) -> None:
    a, b, viewer = world["a"], world["b"], world["viewer"]
    triage = {"status": "false_positive", "justification": "test code"}
    r = viewer.post("/api/v1/findings/triage", json={**triage, "finding_ids": [a["finding"]["id"]]})
    assert r.status_code == 200 and r.json()["updated"] == 1
    r = viewer.post("/api/v1/findings/triage", json={**triage, "finding_ids": [b["finding"]["id"]]})
    assert r.status_code == 404
    assert viewer.post(f"/api/v1/events/{a['event']['id']}/state", json={"state": "dismissed"}).status_code == 200
    assert viewer.post(f"/api/v1/events/{b['event']['id']}/state", json={"state": "dismissed"}).status_code == 404
    r = viewer.post(f"/api/v1/problems/{a['event']['problem_id']}/state", json={"state": "fixed"})
    assert r.status_code == 200 and r.json()["state"] == "fixed"


def test_viewers_mute_by_session_too(admin: Api, world: dict[str, Any]) -> None:
    a = world["a"]
    web = browser_login("dana", USER_PASSWORD)
    problem = web.get(f"/api/v1/problems/{a['event']['problem_id']}").json()
    assert problem["state"] == "open" and problem["prompt"]
    r = web.post(f"/api/v1/problems/{a['event']['problem_id']}/state", json={"state": "dismissed"})
    assert r.status_code == 200 and r.json()["state"] == "dismissed"
    rows = admin.get("/api/v1/admin/audit", params={"action": "problem.state_changed"}).json()["items"]
    assert rows[0]["token_name"] == "dana"


def test_viewers_cannot_manage_the_project(world: dict[str, Any]) -> None:
    a, viewer = world["a"], world["viewer"]
    pid, rid = a["project"]["id"], a["repo"]["id"]
    for method, url, body in (
        ("patch", f"/api/v1/projects/{pid}", {"description": "x"}),
        ("put", f"/api/v1/projects/{pid}/profile", {"override": {}}),
        ("post", f"/api/v1/projects/{pid}/repositories", {"path": "group/new", "provider": "gitlab"}),
        ("patch", f"/api/v1/repositories/{rid}", {"default_branch": "dev"}),
        ("get", f"/api/v1/repositories/{rid}/ci-tokens", None),
        ("post", f"/api/v1/repositories/{rid}/ci-tokens", {"name": "x"}),
        ("post", f"/api/v1/repositories/{rid}/pipeline", {"ci": "gitlab", "stack": {}}),
        ("post", f"/api/v1/projects/{pid}/releases", {"version": "1.0.0", "images": []}),
        ("post", "/api/v1/subscriptions", {"kind": "email", "email": "d@example.com", "project_id": pid}),
    ):
        r = getattr(viewer, method)(url, **({"json": body} if body is not None else {}))
        assert r.status_code == 403 and r.json()["code"] == "project_role_required", (url, r.text)


def test_maintainers_manage_the_project_admins_the_rest(world: dict[str, Any]) -> None:
    a, b, maintainer = world["a"], world["b"], world["maintainer"]
    pid, rid = a["project"]["id"], a["repo"]["id"]
    assert maintainer.patch(f"/api/v1/projects/{pid}", json={"services": ["alpha/web"]}).status_code == 200
    r = maintainer.post(f"/api/v1/projects/{pid}/repositories", json={"path": "group/new", "provider": "gitlab"})
    assert r.status_code == 201
    r = maintainer.post(f"/api/v1/repositories/{rid}/ci-tokens", json={"name": "second"})
    assert r.status_code == 201
    assert maintainer.delete(f"/api/v1/ci-tokens/{r.json()['id']}").status_code == 204
    sub = {"kind": "email", "email": "d@example.com", "project_id": pid}
    assert maintainer.post("/api/v1/subscriptions", json=sub).status_code == 201
    assert maintainer.post(f"/api/v1/projects/{pid}/releases", json={"version": "1.0.0"}).status_code == 201
    # another project's: not found; admin things: refused
    sub_b = {**sub, "project_id": b["project"]["id"]}
    assert maintainer.post("/api/v1/subscriptions", json=sub_b).status_code == 404
    assert maintainer.post("/api/v1/subscriptions", json={"kind": "email", "email": "d@example.com"}).status_code == 403
    for method, url in (
        ("delete", f"/api/v1/projects/{pid}"),
        ("delete", f"/api/v1/repositories/{rid}"),
        ("get", "/api/v1/admin/users"),
        ("get", "/api/v1/settings"),
        ("get", "/api/v1/admin/audit"),
    ):
        r = getattr(maintainer, method)(url)
        assert r.status_code == 403 and r.json()["code"] == "admin_required", url
