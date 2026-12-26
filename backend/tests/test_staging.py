"""Staging scans: dynamic findings of a staging target, its scans as their reference and baseline."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import select

from app.models import Finding, Repository, Scan
from app.services.dast.ingest import ingest_staging, unmasked
from tests.conftest import Api, db_session
from tests.sarif_factory import result, run
from tests.test_scans import post_scan

SHA1 = "1" * 40
SHA2 = "2" * 40
TARGET = "https://staging.example.com"


def dyn_fp(tool: str, rule: str, route: str, place: str = "", name: str = "") -> str:
    inner = hashlib.sha256("\x00".join([route, place, name]).encode()).hexdigest()
    return hashlib.sha256("\x00".join([tool, rule, "", inner]).encode()).hexdigest()


def dyn_result(tool: str, rule: str, route: str, param: str = "", level: str = "warning", **props: Any) -> dict:
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": f"{rule} on {route}"},
        "locations": [{"logicalLocations": [{"kind": "resource", "name": route}]}],
        "relatedLocations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "app/orders.py", "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": 42},
                }
            }
        ],
        "partialFingerprints": {"leuchtfeuer/v1": dyn_fp(tool, rule, route, "query" if param else "", param)},
        "properties": {
            "leuchtfeuer/route": route,
            "leuchtfeuer/parameter": param,
            "leuchtfeuer/parameterIn": "query" if param else "",
            **props,
        },
    }


def dyn_sarif(tool: str, results: list[dict], ok: bool = True) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool, "version": "1.0"}},
                "invocations": [{"executionSuccessful": ok}],
                "results": results,
            }
        ],
    }


def stage(repo_id: str, runs: list[dict[str, Any]], sha: str = SHA1, target: str = TARGET) -> tuple[str, int]:
    """Store a staging scan of ``runs`` (``[{tool, category, sarif}]``); its id and number of new findings."""
    db = db_session()
    try:
        repo = db.get(Repository, uuid.UUID(repo_id))
        assert repo is not None
        scan, new = ingest_staging(db, repo, target_url=target, branch="main", commit_sha=sha, runs=runs)
        db.commit()
        return str(scan.id), len(new)
    finally:
        db.close()


def _findings(repo_id: str) -> dict[str, Finding]:
    db = db_session()
    try:
        return {f.rule_id: f for f in db.scalars(select(Finding).where(Finding.repository_id == uuid.UUID(repo_id)))}
    finally:
        db.close()


def zap(*results: dict[str, Any]) -> dict[str, Any]:
    return {"tool": "zap", "category": "dast", "sarif": dyn_sarif("zap", list(results))}


def authcheck(*results: dict[str, Any], ok: bool = True) -> dict[str, Any]:
    sarif = dyn_sarif("leuchtfeuer-authcheck", list(results), ok=ok)
    return {"tool": "leuchtfeuer-authcheck", "category": "dast", "sarif": sarif}


def test_a_pipeline_upload_with_dynamic_results_is_refused(admin: Api, repo_with_token: dict[str, Any]) -> None:
    h = {"Authorization": f"Bearer {repo_with_token['token']}"}
    for tool, category in (("zap", "dast"), ("sarif-import", "dast"), ("nuclei", "sast")):
        body_ = {"commit_sha": SHA1, "branch": "main", "runs": [run(tool, category, [])]}
        assert admin.c.post("/api/v1/ci/scans", json=body_, headers=h).status_code == 422


def test_a_staging_scan_is_the_reference_of_dynamic_findings(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project_id, repo_id = repo_with_token["project"]["id"], repo_with_token["repo"]["id"]
    scan_id, new = stage(
        repo_id,
        [
            zap(dyn_result("zap", "zap/40018", "GET /orders/{id}", "q", level="error")),
            authcheck(dyn_result("leuchtfeuer-authcheck", "authcheck/jwt-alg-none", "GET /api/me")),
        ],
    )
    assert new == 2
    scan = admin.get(f"/api/v1/scans/{scan_id}").json()
    assert scan["kind"] == "staging" and scan["commit_sha"] == SHA1
    assert scan["gate_status"] == "not_evaluated" and scan["target_url"] == TARGET
    found = _findings(repo_id)
    z = found["zap/40018"]
    assert z.route == "GET /orders/{id}" and z.file == "" and z.on_default_branch is True
    assert z.category == "dast" and z.kpi == "security"
    assert z.properties["leuchtfeuer/handler"] == {"file": "app/orders.py", "line": 42}
    detail = admin.get(f"/api/v1/findings/{z.id}").json()
    assert detail["route"] == "GET /orders/{id}"
    assert detail["properties"] == {
        "leuchtfeuer/parameter": "q",
        "leuchtfeuer/parameterIn": "query",
        "leuchtfeuer/handler": {"file": "app/orders.py", "line": 42},
    }
    listed = admin.get(f"/api/v1/findings?project_id={project_id}&route=GET /orders/{{id}}").json()
    assert [f["route"] for f in listed["items"]] == ["GET /orders/{id}"]
    assert admin.get(f"/api/v1/projects/{project_id}/kpis").json()["staging"]["commit_sha"] == SHA1
    breakdown = admin.get(f"/api/v1/projects/{project_id}/kpis/security").json()
    assert breakdown["by_scan_type"]["dast"]["high"] == 1

    # The next scan: ZAP no longer reports it, the authentication checks failed this time.
    scan2, new = stage(repo_id, [zap(), authcheck(ok=False)], sha=SHA2)
    found = _findings(repo_id)
    assert found["zap/40018"].status == "fixed" and found["zap/40018"].on_default_branch is False
    assert found["authcheck/jwt-alg-none"].status == "open"  # its tool failed: nothing of it is fixed
    assert admin.get(f"/api/v1/scans/{scan2}").json()["baseline_scan_id"] == scan_id
    # Another target of the same repository has a baseline of its own.
    other, _ = stage(repo_id, [zap()], target="https://other.example.com")
    assert admin.get(f"/api/v1/scans/{other}").json()["baseline_scan_id"] is None
    # It shows up again: open again.
    stage(repo_id, [zap(dyn_result("zap", "zap/40018", "GET /orders/{id}", "q", level="error"))])
    assert _findings(repo_id)["zap/40018"].status == "open"


def test_pipeline_scans_neither_fix_nor_take_staging_scans_as_baseline(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    repo_id = repo_with_token["repo"]["id"]
    staging, _ = stage(repo_id, [zap(dyn_result("zap", "zap/10038", "GET /"))])
    ci = post_scan(
        admin,
        repo_with_token["token"],
        {"commit_sha": SHA1, "branch": "main", "runs": [run("ruff", "lint", [result("ruff", "F1", "a.py", 1)])]},
    )
    assert _findings(repo_id)["zap/10038"].status == "open"
    db = db_session()
    try:
        scan = db.get(Scan, uuid.UUID(ci["scan_id"]))
        assert scan is not None and str(scan.baseline_scan_id) != staging
    finally:
        db.close()


def test_unmasked_traffic_is_refused() -> None:
    clean = dyn_sarif("zap", [{**dyn_result("zap", "r", "GET /"), "webRequest": {"headers": {"Cookie": "****"}}}])
    assert unmasked(clean) is None
    leak = dyn_sarif("zap", [{**dyn_result("zap", "r", "GET /"), "webRequest": {"headers": {"Cookie": "sid=1"}}}])
    assert unmasked(leak) == "the Cookie header"
    jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".c2lnbmF0dXJlLXNpZ25hdHVyZQ"
    assert unmasked(dyn_sarif("zap", [dyn_result("zap", "r", "GET /", evidence=jwt)])) == "a token (JWT)"
