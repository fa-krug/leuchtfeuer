"""Problems and events: raised by uploads and CI checks, fixed by later uploads, raised again, the inbox, problem
URLs and subscriptions."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select, update

from app.core.db import utcnow
from app.models import Event, Finding, FindingOccurrence, Job, Problem, TriageDecision
from app.services import problems
from tests.conftest import Api, db_session, named_token
from tests.sarif_factory import result, upload
from tests.test_scans import SHA1, SHA2, SHA3, SHA4, baseline_runs, post_scan

SQLI = result("opengrep", "python.sql-injection", "app/db.py", 4, "sql concat", level="error")


def _ci(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _runs(*extra: dict[str, Any]) -> list[dict[str, Any]]:
    base = baseline_runs()
    if extra:
        base[1]["sarif"]["runs"][0]["results"] = [*base[1]["sarif"]["runs"][0]["results"], *extra]
    return base


def _inbox(admin: Api, **params: Any) -> list[dict[str, Any]]:
    r = admin.get("/api/v1/events", params=params)
    assert r.status_code == 200, r.text
    return list(r.json()["items"])


def _jobs() -> list[Job]:
    db = db_session()
    try:
        return list(db.scalars(select(Job).where(Job.kind == problems.DELIVERY_JOB).order_by(Job.id)))
    finally:
        db.close()


def test_gate_failed_is_raised_fixed_by_a_later_upload_and_raised_again(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    assert _inbox(admin) == []

    body = upload(SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, runs=_runs(SQLI))
    r = admin.c.post("/api/v1/ci/scans", json=body, headers=_ci(tok))
    assert r.status_code == 202, r.text
    event_id = r.json()["events"][0]["id"]
    assert len(r.json()["events"]) == 1
    [event] = _inbox(admin)
    assert event["id"] == event_id and event["type"] == "gate_failed" and event["state"] == "open"
    assert event["branch"] == "feature/x" and event["commit"] == SHA2
    assert event["project"]["repository"] == "group/app" and event["project"]["provider"] == "gitlab"
    assert event["details"]["findings"][0]["rule_id"] == "python.sql-injection"
    assert f"leuchtfeuer prompt {event_id[:8]}" in event["handoff"]
    detail = admin.get(f"/api/v1/events/{event_id}").json()
    assert "app/db.py:4" in detail["prompt"] and "## Done when" in detail["prompt"]
    prompt = admin.get(f"/api/v1/events/{event_id}/prompt")
    assert prompt.headers["content-type"].startswith("text/markdown") and prompt.text == detail["prompt"]
    # The CI token cannot read /events: the upload and the scan's result carry the event and the gate's prompt.
    raised = r.json()["events"][0]
    assert raised["type"] == "gate_failed" and raised["prompt"] == detail["prompt"] == r.json()["prompt"]
    assert raised["summary"] == detail["summary"] and raised["handoff"] == event["handoff"]
    result = admin.c.get(f"/api/v1/ci/scans/{r.json()['scan_id']}", headers=_ci(tok)).json()
    assert result["events"] == r.json()["events"] and result["prompt"] == detail["prompt"]
    assert "event_ids" not in result["summary"]

    # the same failure again: counted, no second event
    r = admin.c.post("/api/v1/ci/scans", json=body, headers=_ci(tok))
    assert r.json()["events"] == []
    assert _inbox(admin)[0]["occurrences"] == 2

    # a later scan of the branch passes the gate: fixed, out of the inbox
    fixed = upload(SHA3, branch="feature/x", target_branch="main", merge_base_sha=SHA1, runs=_runs())
    assert post_scan(admin, tok, fixed)["gate"]["status"] == "passed"
    assert _inbox(admin) == []
    [closed] = _inbox(admin, state="fixed")
    assert closed["id"] == event_id and "gate passed" in closed["resolution"]

    # it comes back: raised again with a new event
    r = admin.c.post(
        "/api/v1/ci/scans",
        json=upload(SHA4, branch="feature/x", target_branch="main", merge_base_sha=SHA1, runs=_runs(SQLI)),
        headers=_ci(tok),
    )
    again = r.json()["events"][0]["id"]
    assert len(r.json()["events"]) == 1
    assert again != event_id
    assert [e["id"] for e in _inbox(admin)] == [again]
    everything = _inbox(admin, state="all")
    assert {e["id"] for e in everything} == {event_id, again}
    assert next(e for e in everything if e["id"] == event_id)["latest"] is False


def test_new_findings_on_the_open_problem_raise_an_update(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    mr = {"branch": "feature/x", "target_branch": "main", "merge_base_sha": SHA1}
    first = admin.c.post("/api/v1/ci/scans", json=upload(SHA2, runs=_runs(SQLI), **mr), headers=_ci(tok)).json()
    other = result("opengrep", "python.exec", "app/run.py", 8, "exec is dangerous", level="error")
    second = admin.c.post("/api/v1/ci/scans", json=upload(SHA3, runs=_runs(other), **mr), headers=_ci(tok)).json()
    assert len(first["events"]) == 1 and len(second["events"]) == 1
    [latest] = _inbox(admin)
    assert latest["id"] == second["events"][0]["id"] and latest["occurrences"] == 2


def test_a_scheduled_scan_raises_findings_new_and_triage_closes_it(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    r = admin.c.post("/api/v1/ci/scans", json=upload(SHA2, runs=_runs(SQLI), trigger="schedule"), headers=_ci(tok))
    event_id = r.json()["events"][0]["id"]
    assert len(r.json()["events"]) == 1
    [event] = _inbox(admin)
    assert event["type"] == "findings_new" and event["details"]["findings_total"] == 1
    finding_id = event["details"]["findings"][0]["id"]
    r = admin.post(
        "/api/v1/findings/triage",
        json={"finding_ids": [finding_id], "status": "false_positive", "justification": "test data only"},
    )
    assert r.status_code == 200, r.text
    assert _inbox(admin) == []
    assert _inbox(admin, state="triaged")[0]["id"] == event_id
    # a scheduled scan without anything new raises nothing
    r = admin.c.post("/api/v1/ci/scans", json=upload(SHA3, runs=_runs(SQLI), trigger="schedule"), headers=_ci(tok))
    assert r.json()["events"] == []


def test_findings_new_is_fixed_when_the_default_branch_no_longer_reports_them(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    admin.c.post("/api/v1/ci/scans", json=upload(SHA2, runs=_runs(SQLI), trigger="schedule"), headers=_ci(tok))
    assert len(_inbox(admin)) == 1
    post_scan(admin, tok, upload(SHA3, runs=_runs(), trigger="push"))
    assert _inbox(admin) == []
    assert _inbox(admin, state="fixed")[0]["type"] == "findings_new"


def test_inbox_filters_paging_and_scopes(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    admin.c.post(
        "/api/v1/ci/scans",
        json=upload(SHA2, branch="f", target_branch="main", merge_base_sha=SHA1, runs=_runs(SQLI)),
        headers=_ci(tok),
    )
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    assert len(_inbox(admin)) == 2
    assert [e["type"] for e in _inbox(admin, type="dependencies_outdated")] == ["dependencies_outdated"]
    assert _inbox(admin, project_id=repo_with_token["project"]["id"], page_size=1, page=2)[0]["type"]
    assert _inbox(admin, since=(utcnow() + timedelta(minutes=1)).isoformat()) == []
    reader = admin.as_token(named_token(admin, "reader", ["read"]))
    assert len(reader.get("/api/v1/events").json()["items"]) == 2
    event_id = _inbox(admin)[0]["id"]
    assert reader.post(f"/api/v1/events/{event_id}/state", json={"state": "dismissed"}).status_code == 403
    assert admin.c.get("/api/v1/events", headers=_ci(tok)).status_code == 403
    assert admin.get("/api/v1/events/00000000-0000-0000-0000-000000000000").status_code == 404


def test_dismiss_reopen_and_mark_fixed_are_audited(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    [event] = _inbox(admin)
    writer = admin.as_token(named_token(admin, "writer", ["write"]), actor="dana")
    r = writer.post(f"/api/v1/events/{event['id']}/state", json={"state": "dismissed", "reason": "vendored on purpose"})
    assert r.status_code == 200 and r.json()["state"] == "dismissed"
    # the same report again: stays dismissed; a new package raises it again
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    assert _inbox(admin) == []
    r = admin.c.post(
        "/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad"), _pkg("is-even")]}, headers=_ci(tok)
    )
    assert len(r.json()["events"]) == 1 and _inbox(admin)[0]["state"] == "open"
    latest = _inbox(admin)[0]["id"]
    assert writer.post(f"/api/v1/events/{latest}/state", json={"state": "fixed"}).json()["state"] == "fixed"
    assert writer.post(f"/api/v1/events/{latest}/state", json={"state": "open"}).json()["state"] == "open"
    audit = admin.get("/api/v1/admin/audit", params={"action": "problem.state_changed"}).json()["items"]
    assert len(audit) == 3 and audit[-1]["token_name"] == "writer" and audit[-1]["actor"] == "dana"


def _pkg(name: str, latest: str = "2.0.0") -> dict[str, str]:
    return {"ecosystem": "npm", "name": name, "current": "1.0.0", "latest": latest, "manifest": "package.json"}


def test_dependencies_outdated_is_fixed_by_an_empty_report(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    assert r.status_code == 200 and r.json()["outdated"] == 1 and len(r.json()["events"]) == 1
    [event] = _inbox(admin)
    assert "left-pad" in event["summary"] or "1 outdated dependency" in event["summary"]
    prompt = admin.get(f"/api/v1/events/{event['id']}/prompt").text
    assert "`left-pad` (npm): 1.0.0 → **2.0.0** in `package.json`" in prompt and "leuchtfeuer daily" in prompt
    admin.c.post("/api/v1/ci/dependencies", json={"packages": []}, headers=_ci(tok))
    assert _inbox(admin) == []


def test_pipeline_failed_is_diagnosed_and_fixed_by_the_next_pipeline(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    tok = repo_with_token["token"]
    token_value = "glpat-" + "x" * 20
    body = {
        "system": "gitlab",
        "branch": "main",
        "commit_sha": SHA1,
        "pipeline_id": "41",
        "pipeline_url": "https://gitlab.example.com/group/app/-/pipelines/41",
        "ci_content": "stages: [test]\nunit:\n  script: [pytest]\n",
        "jobs": [{"name": "unit", "url": "https://gitlab.example.com/j/1", "log_tail": f"TOKEN={token_value}\nboom"}],
    }
    r = admin.c.post("/api/v1/ci/failures", json=body, headers=_ci(tok))
    assert r.status_code == 200, r.text
    assert r.json()["diagnosis"][0]["cause"] == "own" and len(r.json()["events"]) == 1
    [event] = _inbox(admin)
    assert event["type"] == "pipeline_failed"
    prompt = admin.get(f"/api/v1/events/{event['id']}/prompt").text
    assert "boom" in prompt and token_value not in prompt and token_value not in json.dumps(event)
    # a gate-only failure (the scan arrived) raises nothing
    gate = {**body, "scan_received": True, "jobs": [{"name": "leuchtfeuer"}], "ci_content": _gitlab_with_upload()}
    assert admin.c.post("/api/v1/ci/failures", json=gate, headers=_ci(tok)).json()["events"] == []
    # the next pipeline uploads its scan: fixed
    post_scan(admin, tok, upload(SHA2, runs=_runs(), pipeline_id="42"))
    assert _inbox(admin) == []


def _gitlab_with_upload() -> str:
    from app.services import pipelines

    return pipelines.render_gitlab(["ruff"], None)


def test_pipeline_standard_from_the_pipeline_check(admin: Api, repo_with_token: dict[str, Any]) -> None:
    import yaml

    from app.services import pipelines
    from tests.test_pipeline_standard import CONFIG, TEAM_CI, TOOLS

    tok = repo_with_token["token"]

    def check(ci: str) -> dict[str, Any]:
        body = {"system": "gitlab", "ci_content": ci, "config_content": CONFIG, "languages": ["python"]}
        r = admin.c.post("/api/v1/ci/pipeline-check", json=body, headers=_ci(tok))
        assert r.status_code == 200, r.text
        return dict(r.json())

    current = pipelines.render_gitlab(TOOLS, TEAM_CI)
    assert check(current)["events"] == []
    doc = yaml.safe_load(current)
    doc["leuchtfeuer:ruff"]["image"]["name"] = "ghcr.io/astral-sh/ruff:0.1.0-alpine"
    out = check(yaml.safe_dump(doc))
    assert out["state"] == "outdated" and len(out["events"]) == 1
    [event] = _inbox(admin)
    assert event["type"] == "pipeline_standard" and ".gitlab-ci.yml" in event["handoff"]
    prompt = admin.get(f"/api/v1/events/{event['id']}/prompt").text
    assert "```diff" in prompt and "ruff:0.17.5-alpine" in prompt
    assert check(current)["state"] == "current"
    assert _inbox(admin) == [] and _inbox(admin, state="fixed")[0]["id"] == event["id"]


def test_events_link_to_their_problem_page(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    [event] = _inbox(admin)
    # no public URL configured: the request's origin
    assert event["url"] == f"http://testserver/problems/{event['problem_id']}"
    assert admin.get(f"/api/v1/events/{event['id']}").json()["url"] == event["url"]
    # one stable URL per problem: raised again, the new event links to the same page
    admin.c.post("/api/v1/ci/dependencies", json={"packages": []}, headers=_ci(tok))
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    [again] = _inbox(admin)
    assert again["id"] != event["id"] and again["url"] == event["url"]
    # the problem resolves to its latest event, with the prompt
    problem = admin.get(f"/api/v1/problems/{event['problem_id']}").json()
    assert problem["id"] == again["id"] and problem["latest"] and "left-pad" in problem["prompt"]
    assert admin.get(f"/api/v1/problems/{uuid.uuid4()}").status_code == 404
    # with a public URL setting, links use it
    assert admin.patch("/api/v1/settings", json={"public_url": "https://lf.example.com/"}).status_code == 200
    assert _inbox(admin)[0]["url"] == f"https://lf.example.com/problems/{event['problem_id']}"


def test_problem_state_by_its_url(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    [event] = _inbox(admin)
    r = admin.post(f"/api/v1/problems/{event['problem_id']}/state", json={"state": "fixed", "reason": "deployed"})
    assert r.status_code == 200 and r.json()["state"] == "fixed" and r.json()["resolution"] == "deployed"
    # fixed: raised again when it comes back
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    assert len(r.json()["events"]) == 1
    [again] = _inbox(admin)
    assert admin.post(f"/api/v1/problems/{again['problem_id']}/state", json={"state": "dismissed"}).status_code == 200
    assert _inbox(admin) == [] and _inbox(admin, state="dismissed")[0]["id"] == again["id"]
    # muted: the same items are not raised again, a new one is
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    assert r.json()["events"] == []
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad"), _pkg("is-odd")]}, headers=_ci(tok))
    assert len(r.json()["events"]) == 1
    rows = admin.get("/api/v1/admin/audit", params={"action": "problem.state_changed"}).json()["items"]
    assert sorted(row["after"]["state"] for row in rows) == ["dismissed", "fixed"]


def test_events_resolve_by_id_prefix(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    [event] = _inbox(admin)
    short = event["id"][:8]
    found = _inbox(admin, id_prefix=short, state="all")
    assert [e["id"] for e in found] == [event["id"]]
    assert _inbox(admin, id_prefix=event["id"].upper(), state="all")[0]["id"] == event["id"]  # full id, any case
    assert admin.get("/api/v1/events", params={"id_prefix": "abc12"}).status_code == 422  # fewer than 6
    assert admin.get("/api/v1/events", params={"id_prefix": "xyzxyzxy"}).status_code == 422  # not hex
    # ambiguous: every match is returned
    db = db_session()
    try:
        problem = db.scalar(select(Problem))
        assert problem is not None
        for suffix in ("1", "2"):
            db.add(
                Event(
                    id=uuid.UUID(f"abcdef12-0000-4000-8000-00000000000{suffix}"),
                    problem_id=problem.id,
                    project_id=problem.project_id,
                    type=problem.type,
                    summary="x",
                    prompt="x",
                    handoff="x",
                )
            )
        db.commit()
    finally:
        db.close()
    assert len(_inbox(admin, id_prefix="abcdef12", state="all")) == 2
    assert len(_inbox(admin, id_prefix="abcdef12-0000-4000-8000-000000000001", state="all")) == 1
    assert _inbox(admin, id_prefix="abcdef13", state="all") == []


def test_subscriptions_receive_matching_events(admin: Api, repo_with_token: dict[str, Any]) -> None:
    pid = repo_with_token["project"]["id"]
    hook = {"kind": "webhook", "url": "https://hooks.example.com/lf", "secret": "fake-" + "secret", "project_id": pid}
    r = admin.post("/api/v1/subscriptions", json={**hook, "event_types": ["bug"]})
    assert r.status_code == 201, r.text
    r = admin.post("/api/v1/subscriptions", json={**hook, "headers": {"Authorization": "Bearer fake"}})
    assert r.status_code == 201
    out = r.json()
    assert out["secret_set"] is True and out["header_names"] == ["Authorization"]
    assert "fake" not in json.dumps(out)
    assert admin.post("/api/v1/subscriptions", json={"kind": "email", "email": "dev@example.com"}).status_code == 201
    tok = repo_with_token["token"]
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("left-pad")]}, headers=_ci(tok))
    jobs = _jobs()
    # the bug-only subscription gets nothing; a job carries ids only (the body is built when it is sent)
    assert len(jobs) == 2
    assert all(set(j.payload) == {"subscription_id", "event_id", "delivery_id"} for j in jobs)


def test_subscription_scopes_and_validation(admin: Api, repo_with_token: dict[str, Any]) -> None:
    pid = repo_with_token["project"]["id"]
    writer = admin.as_token(named_token(admin, "writer", ["write"]))
    reader = admin.as_token(named_token(admin, "reader", ["read"]))
    hook = {"kind": "webhook", "url": "http://192.168.1.20:8123/api/webhook/abc"}
    assert writer.post("/api/v1/subscriptions", json=hook).status_code == 403  # instance-wide: admin only
    r = writer.post("/api/v1/subscriptions", json={**hook, "project_id": pid, "secret": "s"})
    assert r.status_code == 201, r.text
    sub_id = r.json()["id"]
    assert reader.get("/api/v1/subscriptions").status_code == 403
    assert len(writer.get("/api/v1/subscriptions").json()) == 1
    for bad in (
        "http://127.0.0.1/x",
        "http://localhost/x",
        "http://169.254.169.254/latest",
        "http://[::1]/x",
        "ftp://example.com/x",
        "http://0.0.0.0/x",
        "https://user:pw@example.com/x",
    ):
        r = writer.post("/api/v1/subscriptions", json={**hook, "project_id": pid, "url": bad})
        assert r.status_code == 422 and r.json()["code"] == "unsafe_url", bad
    r = writer.post("/api/v1/subscriptions", json={**hook, "project_id": pid, "headers": {"Host": "evil"}})
    assert r.status_code == 422 and r.json()["code"] == "invalid_headers"
    r = writer.post(
        "/api/v1/subscriptions",
        json={**hook, "project_id": pid, "format": "gitlab-trigger", "url": "https://gl.example.com/t"},
    )
    assert r.status_code == 422  # needs the trigger token
    # moving to another host needs the credentials again
    r = writer.patch(f"/api/v1/subscriptions/{sub_id}", json={"url": "https://other.example.com/hook"})
    assert r.status_code == 422 and r.json()["code"] == "credentials_required"
    r = writer.patch(
        f"/api/v1/subscriptions/{sub_id}", json={"url": "https://other.example.com/hook", "secret": "", "headers": {}}
    )
    assert r.status_code == 200 and r.json()["secret_set"] is False
    r = writer.patch(f"/api/v1/subscriptions/{sub_id}", json={"event_types": ["bug", "cve_new"], "enabled": False})
    assert r.json()["event_types"] == ["bug", "cve_new"] and r.json()["enabled"] is False
    assert writer.delete(f"/api/v1/subscriptions/{sub_id}").status_code == 204
    actions = [e["action"] for e in admin.get("/api/v1/admin/audit").json()["items"]]
    assert {"subscription.created", "subscription.updated", "subscription.deleted"} <= set(actions)


def test_vulnerabilities_raise_cve_new_and_are_fixed_and_triaged(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}],
    }
    res = post_scan(admin, tok, upload(SHA1, runs=_runs(), sbom=sbom))
    # the first check is the baseline (clean here); what later checks find is new
    r = admin.c.post(
        "/api/v1/ci/vulnerabilities", json={"scan_id": res["scan_id"], "grype": {"matches": []}}, headers=_ci(tok)
    )
    assert r.status_code == 200 and r.json()["events"] == []
    grype = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2021-23337", "severity": "High", "fix": {"versions": ["4.17.21"]}},
                "artifact": {"name": "lodash", "version": "4.17.20", "type": "npm", "purl": "pkg:npm/lodash@4.17.20"},
            }
        ]
    }
    r = admin.c.post("/api/v1/ci/vulnerabilities", json={"scan_id": res["scan_id"], "grype": grype}, headers=_ci(tok))
    assert r.status_code == 200, r.text
    assert r.json()["new"] == 1 and len(r.json()["events"]) == 1
    [event] = _inbox(admin)
    assert event["type"] == "cve_new" and "CVE-2021-23337" in event["summary"]
    prompt = admin.get(f"/api/v1/events/{event['id']}/prompt").text
    assert "Upgrade `lodash` to 4.17.21" in prompt
    # the same report again: nothing new
    r = admin.c.post("/api/v1/ci/vulnerabilities", json={"scan_id": res["scan_id"], "grype": grype}, headers=_ci(tok))
    assert r.json()["events"] == [] and r.json()["new"] == 0
    # VEX: not affected -> triaged
    vulns = admin.get("/api/v1/search/cves", params={"id": "CVE-2021-23337"})
    assert vulns.status_code == 200
    db = db_session()
    try:
        from app.models import VulnerabilityMatch

        match_id = db.scalar(select(VulnerabilityMatch.id))
    finally:
        db.close()
    r = admin.patch(
        f"/api/v1/vulnerabilities/{match_id}", json={"vex_status": "not_affected", "justification": "not used"}
    )
    assert r.status_code == 200, r.text
    assert _inbox(admin) == [] and _inbox(admin, state="triaged")[0]["id"] == event["id"]
    # gone from the next check: fixed
    admin.c.post(
        "/api/v1/ci/vulnerabilities", json={"scan_id": res["scan_id"], "grype": {"matches": []}}, headers=_ci(tok)
    )
    assert _inbox(admin, state="fixed")[0]["id"] == event["id"]
    # validation
    r = admin.c.post("/api/v1/ci/vulnerabilities", json={"grype": grype}, headers=_ci(tok))
    assert r.status_code == 422
    r = admin.c.post(
        "/api/v1/ci/vulnerabilities", json={"image_digest": "sha256:" + "0" * 64, "grype": grype}, headers=_ci(tok)
    )
    assert r.status_code == 404


def test_dast_upload_raises_dast_findings(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from tests.test_staging import TARGET, dyn_result, dyn_sarif

    tok = repo_with_token["token"]
    sarif = dyn_sarif("zap", [dyn_result("zap", "40012", "GET /search", "q", level="error")])
    body = {
        "target_url": TARGET,
        "branch": "main",
        "commit_sha": SHA1,
        "runs": [{"tool": "zap", "category": "dast", "sarif": sarif}],
    }
    r = admin.c.post("/api/v1/ci/dast", json=body, headers=_ci(tok))
    assert r.status_code == 200, r.text
    assert r.json()["new_count"] == 1 and len(r.json()["events"]) == 1
    [event] = _inbox(admin)
    assert event["type"] == "dast_findings" and event["details"]["findings"][0]["route"] == "GET /search"
    # a later staging scan without it: fixed
    body["runs"][0]["sarif"] = dyn_sarif("zap", [])
    assert admin.c.post("/api/v1/ci/dast", json=body, headers=_ci(tok)).status_code == 200
    assert _inbox(admin) == []
    # unmasked traffic is refused
    leaky = dyn_result("zap", "40012", "GET /x")
    leaky["webRequest"] = {"headers": {"Authorization": "Bearer abc"}}
    body["runs"][0]["sarif"] = dyn_sarif("zap", [leaky])
    r = admin.c.post("/api/v1/ci/dast", json=body, headers=_ci(tok))
    assert r.status_code == 422 and r.json()["code"] == "unmasked"


def test_expired_risks_raise_accepted_risk_expired(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from app.workers.jobs import HANDLERS

    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    finding = admin.get("/api/v1/findings", params={"repository_id": repo_with_token["repo"]["id"]}).json()["items"][0]
    r = admin.post(
        "/api/v1/findings/triage",
        json={
            "finding_ids": [finding["id"]],
            "status": "accepted_risk",
            "justification": "until the refactoring",
            "expires_at": (utcnow() + timedelta(days=1)).isoformat(),
        },
    )
    assert r.status_code == 200
    db = db_session()
    try:
        from app.models import Finding

        db.execute(update(Finding).values(accepted_until=utcnow() - timedelta(minutes=1)))
        db.commit()
        out = HANDLERS["risk_expiry"](db, {})
        db.commit()
    finally:
        db.close()
    assert out == {"reopened": 1, "events": 1}
    [event] = _inbox(admin)
    assert event["type"] == "accepted_risk_expired" and event["details"]["findings"][0]["accepted_by"] == "admin"


def test_problem_rows_carry_first_and_last_seen(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("a")]}, headers=_ci(tok))
    admin.c.post("/api/v1/ci/dependencies", json={"packages": [_pkg("a")]}, headers=_ci(tok))
    db = db_session()
    try:
        [p] = list(db.scalars(select(Problem)))
        assert p.occurrences == 2 and p.last_seen_at >= p.first_seen_at and p.state == "open"
        assert p.key == f"dependencies:{repo_with_token['repo']['id']}"
    finally:
        db.close()


def _match(vuln: str, name: str, version: str = "1.0.0") -> dict[str, Any]:
    return {
        "vulnerability": {"id": vuln, "severity": "High", "fix": {"versions": ["9.9.9"]}},
        "artifact": {"name": name, "version": version, "type": "npm", "purl": f"pkg:npm/{name}@{version}"},
    }


def test_the_first_vulnerability_check_is_a_silent_baseline(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """The first check of a target records its matches and opens their problems without events or notifications;
    later checks raise cve_new only for what is new."""
    from app.models import Problem

    tok = repo_with_token["token"]
    pid = repo_with_token["project"]["id"]
    sub = {"project_id": pid, "kind": "webhook", "url": "https://hooks.example.com/x", "secret": "fake-" + "secret"}
    assert admin.post("/api/v1/subscriptions", json=sub).status_code == 201
    jobs_before = len(_jobs())
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "a"}]}
    res = post_scan(admin, tok, upload(SHA1, runs=_runs(), sbom=sbom))

    def check(*matches: dict[str, Any]) -> dict[str, Any]:
        r = admin.c.post(
            "/api/v1/ci/vulnerabilities",
            json={"scan_id": res["scan_id"], "grype": {"matches": list(matches)}},
            headers=_ci(tok),
        )
        assert r.status_code == 200, r.text
        return dict(r.json())

    first = check(_match("CVE-2026-0001", "left-pad"), _match("CVE-2026-0002", "lodash"))
    assert first["new"] == 2 and first["events"] == []
    assert _inbox(admin) == [] and len(_jobs()) == jobs_before
    db = db_session()
    try:
        opened = {
            p.key.rsplit("/", 1)[-1]: p.state for p in db.scalars(select(Problem).where(Problem.type == "cve_new"))
        }
    finally:
        db.close()
    assert opened == {"left-pad": "open", "lodash": "open"}  # recorded, so they count and can be fixed later

    # the same matches again: nothing new
    assert check(_match("CVE-2026-0001", "left-pad"), _match("CVE-2026-0002", "lodash"))["events"] == []
    # a new vulnerability of a known package and a new package: one event each, the baseline stays quiet
    later = check(
        _match("CVE-2026-0001", "left-pad"),
        _match("CVE-2026-0002", "lodash"),
        _match("CVE-2026-0003", "lodash"),
        _match("CVE-2026-0004", "express"),
    )
    assert sorted(e["summary"].split(" ")[0] for e in later["events"]) == ["CVE-2026-0002,", "CVE-2026-0004"]
    assert {e["type"] for e in later["events"]} == {"cve_new"}
    assert len(_inbox(admin)) == 2 and len(_jobs()) == jobs_before + 2


def test_findings_resolve_by_id_prefix(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    pid, rid = repo_with_token["project"]["id"], repo_with_token["repo"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=_runs()))
    # a finding of a branch: not listed by default, found by its prefix
    post_scan(admin, tok, upload(SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, runs=_runs(SQLI)))
    db = db_session()
    try:
        branch_finding = db.scalar(select(Finding).where(Finding.rule_id == "python.sql-injection"))
        assert branch_finding is not None and not branch_finding.on_default_branch
        fid = str(branch_finding.id)
    finally:
        db.close()
    listed = admin.get("/api/v1/findings", params={"project_id": pid}).json()["items"]
    assert fid not in [f["id"] for f in listed]
    for params in ({}, {"project_id": pid}, {"repository_id": rid}):
        found = admin.get("/api/v1/findings", params={**params, "id_prefix": fid[:8]}).json()["items"]
        assert [f["id"] for f in found] == [fid], params
    assert admin.get("/api/v1/findings", params={"id_prefix": fid[:5]}).status_code == 422
    # triaged, suppressed and with the CLI's include_fixed: still found
    r = admin.post(
        "/api/v1/findings/triage",
        json={"finding_ids": [fid], "status": "false_positive", "justification": "test fixture"},
    )
    assert r.status_code == 200, r.text
    db = db_session()
    try:
        db.execute(update(Finding).where(Finding.id == uuid.UUID(fid)).values(suppressed=True))
        db.commit()
    finally:
        db.close()
    found = admin.get("/api/v1/findings", params={"id_prefix": fid[:8], "include_fixed": "true"}).json()["items"]
    assert [(f["id"], f["status"], f["suppressed"]) for f in found] == [(fid, "false_positive", True)]
    # ambiguous: every match is returned
    db = db_session()
    try:
        ids = [str(f.id) for f in db.scalars(select(Finding).order_by(Finding.id))]
        db.execute(delete(FindingOccurrence))  # they reference the ids changed below
        db.execute(delete(TriageDecision))
        for i, old in enumerate(ids[:2]):
            db.execute(
                update(Finding)
                .where(Finding.id == uuid.UUID(old))
                .values(id=uuid.UUID(f"facade00-0000-4000-8000-00000000000{i}"))
            )
        db.commit()
    finally:
        db.close()
    assert admin.get("/api/v1/findings", params={"id_prefix": "facade00"}).json()["total"] == 2
    assert (
        admin.get("/api/v1/findings", params={"id_prefix": "facade00-0000-4000-8000-000000000001"}).json()["total"] == 1
    )
