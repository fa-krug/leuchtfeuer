"""The KPI snapshot follows every change."""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from app.models import KpiState
from app.services import kpichanges, kpis, kpistate
from tests.conftest import Api, db_session
from tests.sarif_factory import upload
from tests.test_scans import SHA1, SHA2, baseline_runs, post_scan


def _state(project_id: str) -> KpiState | None:
    with db_session() as db:
        return db.get(KpiState, uuid.UUID(project_id))


def _pending(project_id: str) -> bool:
    state = _state(project_id)
    return state is not None and state.requested > state.covered


def test_a_pipeline_marks_the_project_and_the_worker_refreshes_its_snapshot(
    admin: Api, repo_with_token: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = repo_with_token["project"]["id"]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs(), stats={"loc": 1000}))
    assert _pending(pid)
    # While the refresh is pending the API computes the KPIs live: nobody sees less than was committed.
    assert admin.get("/api/v1/projects").json()[0]["kpis"]["security"]["grade"] == "D"

    assert kpistate.refresh_all_pending() >= 1
    state = _state(pid)
    assert state is not None and not _pending(pid) and state.version >= 1
    assert state.data is not None and state.data["kpis"]["security"]["grade"] == "D"

    # From now on the API reads the stored snapshot instead of computing.
    def no_live_computation(*_: Any, **__: Any) -> Any:
        raise AssertionError("computed live although the snapshot is fresh")

    monkeypatch.setattr(kpis, "project_kpis", no_live_computation)
    monkeypatch.setattr(kpis, "repository_kpis", no_live_computation)
    assert admin.get("/api/v1/projects").json()[0]["kpis"]["security"]["grade"] == "D"
    assert admin.get(f"/api/v1/projects/{pid}").json()["kpis"]["reliability"]["grade"] == "C"
    k = admin.get(f"/api/v1/projects/{pid}/kpis").json()
    assert {x["key"]: x["grade"] for x in k["kpis"]}["maintainability"] == "A"
    assert admin.get(f"/api/v1/projects/{pid}/kpis/security").json()["by_repository"][0]["grade"] == "D"
    repos = admin.get(f"/api/v1/projects/{pid}/repositories").json()
    assert repos[0]["kpis"]["security"]["grade"] == "D"


def test_triage_marks_the_project_and_a_merge_request_scan_does_not(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    pid, tok = repo_with_token["project"]["id"], repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    kpistate.refresh_all_pending()
    assert not _pending(pid)

    mr = upload(SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, mr_id="7", runs=baseline_runs())
    post_scan(admin, tok, mr)
    assert not _pending(pid), "a merge request's scan changes none of the project's KPIs"

    items = admin.get("/api/v1/findings", params={"project_id": pid}).json()["items"]
    high = [f["id"] for f in items if f["severity"] == "high"]
    r = admin.post(
        "/api/v1/findings/triage",
        json={"finding_ids": high, "status": "false_positive", "justification": "test fixture only"},
    )
    assert r.status_code == 200, r.text
    assert _pending(pid)
    kpistate.refresh_all_pending()
    state = _state(pid)
    assert state is not None and state.data is not None
    assert state.data["kpis"]["security"]["grade"] == "A"


def test_a_change_during_the_refresh_keeps_the_project_pending(
    admin: Api, repo_with_token: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    pid = repo_with_token["project"]["id"]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    compute = kpis.project_kpis

    def change_while_computing(db: Any, project: Any) -> Any:
        data = compute(db, project)
        with db_session() as other:  # another request commits a change meanwhile
            kpichanges.request(other, kpichanges.Changes(projects={project.id}))
            other.commit()
        return data

    monkeypatch.setattr(kpis, "project_kpis", change_while_computing)
    assert kpistate.refresh_next()
    state = _state(pid)
    assert state is not None and state.data is not None, "the computed snapshot is stored"
    assert state.requested > state.covered, "the change after the claim is not lost"
    monkeypatch.setattr(kpis, "project_kpis", compute)
    assert kpistate.refresh_next() and not _pending(pid)
