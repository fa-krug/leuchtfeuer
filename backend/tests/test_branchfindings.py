"""Findings of branches that ended: a finding only other branches showed ends ``branch_closed`` once none of
them lives (as the repository's pipeline reports), and opens again when a scan shows it again."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update

from app.core.db import utcnow
from app.models import AuditEvent, Finding
from tests.conftest import Api, add_repository, db_session
from tests.sarif_factory import result, run, upload
from tests.test_scans import post_scan

#: What the pipeline reports: merge request 8's branch is open, ``pushed-alive`` exists, every other branch is gone.
ALIVE = ["main", "feature/open", "pushed-alive"]


def _ruff(*files: str) -> list[dict[str, Any]]:
    return [run("ruff", "lint", [result("ruff", "E501", f, 1, f"long line in {f}") for f in files])]


def _setup(admin: Api) -> tuple[str, str]:
    p = admin.post("/api/v1/projects", json={"name": "Shop"}).json()
    repo = add_repository(admin, p["id"], "group/app")
    token = admin.post(f"/api/v1/repositories/{repo['id']}/ci-tokens", json={}).json()["token"]
    post_scan(admin, token, upload("a" * 40, runs=_ruff("main.py")))
    scans = [
        ("b", "feature/closed", "7", ["closed.py", "both.py"]),
        ("c", "feature/open", "8", ["open.py", "both.py"]),
        ("d", "pushed-gone", None, ["gone.py"]),
        ("e", "pushed-alive", None, ["alive.py"]),
        ("f", "feature/deleted-mr", "9", ["deleted.py"]),
    ]
    for sha, branch, mr_id, files in scans:
        post_scan(admin, token, upload(sha * 40, branch=branch, mr_id=mr_id, runs=_ruff("main.py", *files)))
    db = db_session()
    try:  # all seen two days ago
        db.execute(update(Finding).values(last_seen_at=utcnow() - timedelta(days=2)))
        db.commit()
    finally:
        db.close()
    return repo["id"], token


def _statuses(repo_id: str) -> dict[str, tuple[str, bool]]:
    db = db_session()
    try:
        rows = db.scalars(select(Finding).where(Finding.repository_id == uuid.UUID(repo_id)))
        return {f.file: (f.status, f.on_default_branch) for f in rows}
    finally:
        db.close()


def _close(admin: Api, token: str, alive: list[str]) -> int:
    r = admin.post("/api/v1/ci/branches", json={"branches": alive}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    return int(r.json()["closed"])


def test_findings_of_ended_branches_close_and_open_again(admin: Api) -> None:
    repo_id, token = _setup(admin)
    assert _close(admin, token, ALIVE) == 3
    assert _statuses(repo_id) == {
        "main.py": ("open", True),  # the default branch's: not this job's
        "closed.py": ("branch_closed", False),  # its merge request was closed: the branch is not reported
        "both.py": ("open", False),  # still in an open merge request
        "open.py": ("open", False),
        "gone.py": ("branch_closed", False),  # pushed without a merge request, branch deleted
        "alive.py": ("open", False),
        "deleted.py": ("branch_closed", False),  # its merge request is gone
    }
    db = db_session()
    try:
        entries = db.scalars(select(AuditEvent).where(AuditEvent.action == "finding.branch_closed")).all()
        assert sorted(e.after["branches"][0] for e in entries) == [
            "feature/closed",
            "feature/deleted-mr",
            "pushed-gone",
        ]
        assert {e.before["status"] for e in entries} == {"open"}
        assert {e.token_name for e in entries} == {f"ci:{token[:12]}"}
    finally:
        db.close()

    # Not in the repository's findings; nothing left to close.
    files = {f["file"] for f in admin.get("/api/v1/findings", params={"repository_id": repo_id}).json()["items"]}
    assert files == {"main.py"}
    assert _close(admin, token, ALIVE) == 0

    # It shows up again (here on the default branch: the merge came after all): open again, audited.
    post_scan(admin, token, upload("1" * 40, runs=_ruff("main.py", "closed.py")))
    assert _statuses(repo_id)["closed.py"] == ("open", True)
    db = db_session()
    try:
        reopened = db.scalars(select(AuditEvent).where(AuditEvent.action == "finding.reopened")).all()
        assert [e.after["reason"] for e in reopened] == ["reappeared"]
    finally:
        db.close()

    # Not for triage: Leuchtfeuer sets it.
    some = admin.get("/api/v1/findings", params={"repository_id": repo_id}).json()["items"][0]["id"]
    r = admin.post("/api/v1/findings/triage", json={"finding_ids": [some], "status": "branch_closed"})
    assert r.status_code == 422 and r.json()["code"] == "invalid_status"


def test_recent_findings_wait(admin: Api) -> None:
    repo_id, token = _setup(admin)
    post_scan(admin, token, upload("b" * 40, branch="feature/closed", mr_id="7", runs=_ruff("main.py", "closed.py")))
    assert _close(admin, token, ALIVE) == 2
    statuses = _statuses(repo_id)
    assert statuses["closed.py"] == ("open", False)  # seen just now: it waits a day
    assert statuses["gone.py"][0] == statuses["deleted.py"][0] == "branch_closed"


def test_only_the_repositorys_ci_token_reports_branches(admin: Api, repo_with_token: dict[str, Any]) -> None:
    assert admin.post("/api/v1/ci/branches", json={"branches": []}).status_code == 401
    r = admin.post(
        "/api/v1/ci/branches",
        json={"branches": ["main"]},
        headers={"Authorization": f"Bearer {repo_with_token['token']}"},
    )
    assert r.status_code == 200 and r.json() == {"closed": 0}
