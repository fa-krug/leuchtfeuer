"""What an integrating client reads with the admin token: problems by repository, branch and commit, the scan of a
commit with its gate details, findings of a branch, a repository's SBOM and vulnerabilities, a pen test's results as
a DAST upload, and the event payload."""

from __future__ import annotations

import gzip
import json
import uuid
from typing import Any

from app.core.canonical import canonical_json
from app.models import Event, Package, Repository, Scan, ScanArtifact, VulnerabilityMatch
from app.services import problems, webhooks
from tests.conftest import Api, db_session
from tests.sarif_factory import result, run, upload
from tests.test_scans import SHA1, SHA2, SHA3, baseline_runs, post_scan
from tests.test_staging import TARGET, dyn_result, dyn_sarif, zap

FEATURE_RUNS = [
    *baseline_runs(),
    run("opengrep", "sast", [result("opengrep", "python.sql-injection", "app/db.py", 4, "sql concat", level="error")]),
]


def _feature_scan(admin: Api, tok: str) -> dict[str, Any]:
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    return post_scan(admin, tok, upload(SHA2, branch="feature/y", runs=FEATURE_RUNS))


def test_the_scan_of_a_commit_carries_its_gate_and_the_new_findings_that_failed_it(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    scans = f"/api/v1/repositories/{repo_id}/scans"
    # no scan of the commit yet: an empty page
    none = admin.get(scans, params={"commit": SHA2}).json()
    assert none["total"] == 0 and none["items"] == []
    res = _feature_scan(admin, tok)
    for commit in (SHA2, SHA2[:7], SHA2.upper()):
        page = admin.get(scans, params={"commit": commit}).json()
        assert page["total"] == 1 and page["items"][0]["id"] == res["scan_id"], commit
        assert page["items"][0]["gate_status"] == "failed"
    assert admin.get(scans, params={"commit": "xyz"}).status_code == 422
    detail = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
    assert detail["gate_status"] == "failed" and detail["new_findings_total"] == 1
    [new] = detail["new_findings"]
    assert (new["file"], new["start_line"], new["rule_id"], new["message"]) == (
        "app/db.py",
        4,
        "python.sql-injection",
        "sql concat",
    )
    failed = [g for g in detail["gate_results"] if not g["passed"] and not g["advisory"]]
    assert failed and all(g["type"] == "new_findings" for g in failed)
    assert all(g["fingerprints"] == [new["fingerprint"]] for g in failed)
    assert "new_fingerprints" not in detail["summary"] and "event_ids" not in detail["summary"]
    # the passed scan of the default branch: a verdict without new findings
    main = admin.get(scans, params={"commit": SHA1}).json()["items"][0]
    passed = admin.get(f"/api/v1/scans/{main['id']}").json()
    assert passed["gate_status"] == "passed" and passed["new_findings"] == []


def test_findings_of_a_branch_are_those_of_its_latest_scan(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    _feature_scan(admin, tok)
    params: dict[str, Any] = {"repository_id": repo_id, "branch": "feature/y"}
    branch = admin.get("/api/v1/findings", params=params).json()
    assert branch["total"] == 4
    new = admin.get("/api/v1/findings", params={**params, "new_only": True}).json()
    assert [f["rule_id"] for f in new["items"]] == ["python.sql-injection"]
    legacy = admin.get("/api/v1/findings", params={"repository_id": repo_id, "legacy": True}).json()
    assert legacy["total"] == 3
    assert admin.get("/api/v1/findings", params={**params, "branch": "gone"}).json()["total"] == 0
    r = admin.get("/api/v1/findings", params={"branch": "feature/y"})
    assert r.status_code == 422 and r.json()["code"] == "invalid_filter"


def test_problems_are_listed_by_repository_branch_commit_type_and_state(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    repo_id, pid, tok = repo_with_token["repo"]["id"], repo_with_token["project"]["id"], repo_with_token["token"]
    _feature_scan(admin, tok)
    page = admin.get("/api/v1/problems", params={"repository_id": repo_id}).json()
    assert page["total"] >= 1
    gate = admin.get(
        "/api/v1/problems", params={"repository_id": repo_id, "branch": "feature/y", "type": "gate_failed"}
    ).json()
    [item] = gate["items"]
    assert item["state"] == "open" and item["commit"] == SHA2 and item["branch"] == "feature/y"
    assert item["repository"] == {
        "id": repo_id,
        "path": "group/app",
        "provider": "gitlab",
        "web_url": "https://gitlab.example.com/group/app",
    }
    assert item["project"]["id"] == pid
    by_commit = admin.get("/api/v1/problems", params={"commit": SHA2[:8], "type": "gate_failed"}).json()
    assert [p["problem_id"] for p in by_commit["items"]] == [item["problem_id"]]
    assert admin.get("/api/v1/problems", params={"repository_id": repo_id, "branch": "main"}).json()["items"] == [
        p for p in page["items"] if p["branch"] == "main"
    ]
    assert admin.get("/api/v1/problems", params={"repository_id": repo_id, "state": "fixed"}).json()["total"] == 0
    one = admin.get(f"/api/v1/problems/{item['problem_id']}").json()
    assert one["repository"]["id"] == repo_id and one["prompt"]
    # the fix: the branch's next scan passes and closes it
    post_scan(admin, tok, upload(SHA3, branch="feature/y", runs=baseline_runs()))
    assert admin.get("/api/v1/problems", params={"commit": SHA2, "type": "gate_failed"}).json()["total"] == 0
    closed = admin.get("/api/v1/problems", params={"repository_id": repo_id, "state": "closed"}).json()
    assert item["problem_id"] in {p["problem_id"] for p in closed["items"]}


def test_problems_list_only_what_the_caller_may_see(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from tests.conftest import make_user, user_token

    _feature_scan(admin, repo_with_token["token"])
    outsider = make_user(admin, f"u{uuid.uuid4().hex[:6]}")
    other = admin.as_token(user_token(admin, outsider["id"]))
    assert other.get("/api/v1/problems").json()["total"] == 0


def test_event_payload_names_the_repository_and_dispatch_keeps_ten_keys(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    _feature_scan(admin, repo_with_token["token"])
    item = admin.get("/api/v1/problems", params={"type": "gate_failed"}).json()["items"][0]
    db = db_session()
    try:
        event = db.get(Event, uuid.UUID(item["id"]))
        assert event is not None
        body = problems.payload(db, event, "https://lf.example.com")
    finally:
        db.close()
    repo = repo_with_token["repo"]
    assert body["repository"] == {
        "id": repo["id"],
        "path": "group/app",
        "provider": "gitlab",
        "web_url": "https://gitlab.example.com/group/app",
    }
    assert body["project"]["id"] == repo_with_token["project"]["id"] and body["project"]["name"]
    assert body["problem_id"] == item["problem_id"] and body["branch"] == "feature/y" and body["commit"] == SHA2
    client = webhooks.dispatch_payload(body)["client_payload"]
    assert len(client) <= 10
    assert {"problem_id", "repository", "project", "branch", "commit", "prompt", "url"} <= set(client)
    assert client["repository"]["path"] == "group/app"


def _source_sbom(repo_id: str) -> tuple[str, str]:
    """A default-branch scan with a source SBOM, a package and a vulnerability match; (scan id, match id)."""
    db = db_session()
    try:
        repo = db.get(Repository, uuid.UUID(repo_id))
        assert repo is not None
        scan = Scan(
            repository_id=repo.id,
            commit_sha=SHA1,
            branch="main",
            is_default_branch=True,
            status="done",
            gate_status="passed",
        )
        db.add(scan)
        db.flush()
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "jinja2", "version": "3.1.2"}]}
        db.add(
            ScanArtifact(
                scan_id=scan.id,
                kind="sbom",
                fmt="cyclonedx",
                sha256="0" * 64,
                content_gz=gzip.compress(canonical_json(doc)),
            )
        )
        db.add(Package(scan_id=scan.id, name="jinja2", version="3.1.2", type="pypi", licenses=["BSD-3-Clause"]))
        match = VulnerabilityMatch(
            repository_id=repo.id,
            target_key=f"repo:{repo.id}:CVE-2024-0001:jinja2",
            vuln_id="CVE-2024-0001",
            aliases=[],
            package_name="jinja2",
            package_version="3.1.2",
            severity="high",
        )
        db.add(match)
        db.commit()
        return str(scan.id), str(match.id)
    finally:
        db.close()


def test_a_repositorys_source_sbom_and_vulnerabilities_with_vex(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id = repo_with_token["repo"]["id"]
    assert admin.get(f"/api/v1/repositories/{repo_id}/packages").json() == []
    assert admin.get(f"/api/v1/repositories/{repo_id}/sbom").json()["code"] == "no_sbom"
    scan_id, vuln_id = _source_sbom(repo_id)
    [pkg] = admin.get(f"/api/v1/repositories/{repo_id}/packages", params={"q": "jin"}).json()
    assert (pkg["name"], pkg["version"]) == ("jinja2", "3.1.2")
    sbom = admin.get(f"/api/v1/repositories/{repo_id}/sbom")
    assert sbom.status_code == 200 and sbom.headers["x-leuchtfeuer-scan"] == scan_id
    assert json.loads(sbom.content)["components"][0]["name"] == "jinja2"
    [vuln] = admin.get(f"/api/v1/repositories/{repo_id}/vulnerabilities").json()
    assert vuln["id"] == vuln_id and vuln["vex_status"] == "under_investigation"
    actor = Api(admin.c, admin.token, "dana")
    r = actor.patch(
        f"/api/v1/vulnerabilities/{vuln_id}", json={"vex_status": "not_affected", "justification": "unused"}
    )
    assert r.status_code == 200, r.text
    one = admin.get(f"/api/v1/vulnerabilities/{vuln_id}").json()
    assert one["vex_status"] == "not_affected" and one["vex_justification"] == "unused"
    assert admin.get(f"/api/v1/vulnerabilities/{uuid.uuid4()}").status_code == 404


def _pentest(*results: dict[str, Any]) -> dict[str, Any]:
    return {"tool": "pentest", "category": "dast", "sarif": dyn_sarif("pentest", list(results))}


def test_a_pen_test_uploads_its_findings_as_a_dast_run(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    h = {"Authorization": f"Bearer {tok}"}
    finding = dyn_result("pentest", "idor", "GET /orders/{id}", severity="critical")
    finding["message"] = {"text": "Orders of other users are readable. Evidence: GET /orders/7 as user 2 returned 200."}
    body = {
        "target_url": TARGET,
        "branch": "main",
        "commit_sha": SHA1,
        "modes": ["pentest"],
        "runs": [_pentest(finding)],
    }
    r = admin.c.post("/api/v1/ci/dast", json=body, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["new_count"] == 1 and [e["type"] for e in r.json()["events"]] == ["dast_findings"]
    [f] = admin.get("/api/v1/findings", params={"repository_id": repo_id, "category": "dast"}).json()["items"]
    assert (f["tool"], f["severity"], f["route"]) == ("pentest", "critical", "GET /orders/{id}")
    assert "Evidence" in f["message"]
    # the scheduled DAST job's run of the same target neither fixes nor renews the pen test's findings
    zap_body = {**body, "modes": ["baseline"], "runs": [zap(dyn_result("zap", "10020", "GET /"))]}
    assert admin.c.post("/api/v1/ci/dast", json=zap_body, headers=h).json()["new_count"] == 1
    assert admin.c.post("/api/v1/ci/dast", json=body, headers=h).json()["new_count"] == 0
    assert admin.c.post("/api/v1/ci/dast", json=zap_body, headers=h).json()["new_count"] == 0
    staging = admin.get(f"/api/v1/repositories/{repo_id}/scans", params={"kind": "staging"}).json()
    assert staging["total"] == 4


def test_ci_config_names_the_image_mirror(admin: Api, repo_with_token: dict[str, Any]) -> None:
    h = {"Authorization": f"Bearer {repo_with_token['token']}"}
    assert admin.c.get("/api/v1/ci/config", headers=h).json()["image_mirror"] == ""
    r = admin.patch("/api/v1/settings", json={"image_mirror": "registry.internal/mirror"})
    assert r.status_code == 200, r.text
    assert admin.c.get("/api/v1/ci/config", headers=h).json()["image_mirror"] == "registry.internal/mirror"


def test_outdated_base_images_are_reported_with_ecosystem_docker(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    h = {"Authorization": f"Bearer {tok}"}
    image = {
        "ecosystem": "docker",
        "name": "python",
        "current": "3.12.7-slim",
        "latest": "3.12.9-slim",
        "manifest": "docker/app.Dockerfile",
    }
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": [image]}, headers=h)
    assert r.status_code == 200, r.text
    [event] = r.json()["events"]
    assert event["type"] == "dependencies_outdated"
    prompt = event["prompt"]
    assert "`python` (docker): 3.12.7-slim → **3.12.9-slim** in `docker/app.Dockerfile`" in prompt
    assert "FROM" in prompt and "builds the image" in prompt
    assert "leuchtfeuer deps update" not in prompt and "package manager" not in prompt
    # a base image can be held back like any dependency
    hold = admin.post(
        f"/api/v1/repositories/{repo_id}/dependency-holds",
        json={"ecosystem": "docker", "name": "python", "below": "3.13", "reason": "waits for the 3.13 wheels"},
    )
    assert hold.status_code == 200, hold.text
