"""Project KPIs: dynamic findings in the security KPI and the open finding counts."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import update

from app.models import KpiState
from app.services import kpistate
from tests.conftest import Api, add_repository, db_session
from tests.sarif_factory import result, run, upload
from tests.test_scans import SHA1, baseline_runs, post_scan
from tests.test_staging import dyn_result, stage, zap

ZERO = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def _kpis(admin: Api, project_id: str) -> dict[str, Any]:
    r = admin.get(f"/api/v1/projects/{project_id}/kpis")
    assert r.status_code == 200, r.text
    return dict(r.json())


def _grades(body: dict[str, Any]) -> dict[str, str | None]:
    return {k["key"]: k["grade"] for k in body["kpis"]}


def test_dynamic_findings_count_for_security_from_the_first_staging_scan(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    pid, repo_id = repo_with_token["project"]["id"], repo_with_token["repo"]["id"]
    style = [run("ruff", "lint", [result("ruff", "E501", "app/a.py", 9, "line too long")])]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=style, stats={"loc": 1000}))
    body = _kpis(admin, pid)
    assert body["dynamic"] is None and _grades(body)["security"] == "A"

    # A staging scan without findings: the running application is graded, and clean.
    stage(repo_id, [zap()])
    body = _kpis(admin, pid)
    assert body["dynamic"] == {"grade": "A", "value": 0, "counts": ZERO}
    assert _grades(body)["security"] == "A"

    # A high dynamic finding makes the project's security D; the repository's static security stays A.
    stage(repo_id, [zap(dyn_result("zap", "zap/40018", "GET /orders/{id}", "q", level="error"))])
    kpistate.refresh_all_pending()
    body = _kpis(admin, pid)
    assert body["dynamic"] == {"grade": "D", "value": 1, "counts": {**ZERO, "high": 1}}
    security = next(k for k in body["kpis"] if k["key"] == "security")
    assert security["grade"] == "D" and security["value"] == 1 and security["counts"]["high"] == 1
    breakdown = admin.get(f"/api/v1/projects/{pid}/kpis/security").json()
    assert breakdown["dynamic"]["grade"] == "D"
    assert [(r["grade"], r["value"]) for r in breakdown["by_repository"]] == [("A", 0)]
    assert admin.get(f"/api/v1/projects/{pid}/kpis/reliability").json()["dynamic"] is None
    assert admin.get(f"/api/v1/projects/{pid}").json()["kpis"]["security"]["grade"] == "D"
    # The stored snapshot carries it.
    with db_session() as db:
        state = db.get(KpiState, uuid.UUID(pid))
        assert state is not None and state.data is not None and state.data["dynamic"]["grade"] == "D"

    # A finding accepted as false positive no longer counts.
    items = admin.get("/api/v1/findings", params={"project_id": pid, "category": "dast"}).json()["items"]
    r = admin.post(
        "/api/v1/findings/triage",
        json={"finding_ids": [f["id"] for f in items], "status": "false_positive", "justification": "test target"},
    )
    assert r.status_code == 200, r.text
    assert _kpis(admin, pid)["dynamic"]["grade"] == "A"


def test_a_repository_scanned_only_on_staging_still_grades_the_project_s_security(admin: Api) -> None:
    pid = admin.post("/api/v1/projects", json={"name": "dyn-only", "owner": "team"}).json()["id"]
    repo = add_repository(admin, pid, "group/dyn-only")
    stage(repo["id"], [zap(dyn_result("zap", "zap/10038", "GET /", level="warning"))])
    body = _kpis(admin, pid)
    assert body["dynamic"]["grade"] == "C"
    assert _grades(body) == {
        "security": "C",
        "reliability": None,
        "maintainability": None,
        "coverage": None,
        "supply_chain": None,
    }


def test_open_finding_counts_by_severity(admin: Api, repo_with_token: dict[str, Any]) -> None:
    pid, repo_id = repo_with_token["project"]["id"], repo_with_token["repo"]["id"]
    assert _kpis(admin, pid)["findings"] == {"open": ZERO, "new": ZERO, "legacy": ZERO}
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    stage(repo_id, [zap(dyn_result("zap", "zap/40018", "GET /orders/{id}", "q", level="error"))])
    found = _kpis(admin, pid)["findings"]
    items = admin.get("/api/v1/findings", params={"project_id": pid}).json()["items"]
    for key, legacy in (("legacy", True), ("new", False)):
        expected = dict(ZERO)
        for f in items:
            if f["is_legacy"] is legacy:
                expected[f["severity"]] += 1
        assert found[key] == expected, key
    assert found["open"] == {s: found["new"][s] + found["legacy"][s] for s in ZERO}
    assert sum(found["open"].values()) == len(items) and found["open"]["high"] >= 2  # opengrep and ZAP


def test_a_snapshot_stored_without_the_new_parts_is_computed_live(admin: Api, repo_with_token: dict[str, Any]) -> None:
    pid = repo_with_token["project"]["id"]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    kpistate.refresh_all_pending()
    with db_session() as db:
        state = db.get(KpiState, uuid.UUID(pid))
        assert state is not None and kpistate.is_fresh(state)
        old = {k: v for k, v in (state.data or {}).items() if k not in ("dynamic", "findings")}
        db.execute(update(KpiState).where(KpiState.project_id == state.project_id).values(data=old))
        db.commit()
        state = db.get(KpiState, uuid.UUID(pid))
        db.refresh(state)
        assert not kpistate.is_fresh(state)
    body = _kpis(admin, pid)
    assert body["dynamic"] is None and sum(body["findings"]["open"].values()) > 0
