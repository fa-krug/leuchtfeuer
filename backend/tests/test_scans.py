from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select

from app.core.db import any_of
from app.models import AuditEvent, Finding, Repository, Scan
from tests.conftest import Api, add_repository, db_session
from tests.sarif_factory import fp, result, run, upload

SHA1 = "a" * 40
SHA2 = "b" * 40
SHA3 = "c" * 40
SHA4 = "d" * 40


def _ci(admin: Api, token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def post_scan(admin: Api, token: str, body: dict[str, Any]) -> dict[str, Any]:
    r = admin.c.post("/api/v1/ci/scans", json=body, headers=_ci(admin, token))
    assert r.status_code == 202, r.text
    scan_id = r.json()["scan_id"]
    res = admin.c.get(f"/api/v1/ci/scans/{scan_id}", headers=_ci(admin, token))
    assert res.status_code == 200, res.text
    return res.json()


def baseline_runs() -> list[dict[str, Any]]:
    return [
        run(
            "ruff",
            "lint",
            [
                result("ruff", "F401", "app/a.py", 3, "unused import", level="error"),
                result("ruff", "E501", "app/a.py", 9, "line too long"),
            ],
            rules=[
                {
                    "id": "F401",
                    "name": "unused-import",
                    "helpUri": "https://docs.astral.sh/ruff/rules/F401",
                    "properties": {"tags": ["CWE-561"]},
                }
            ],
        ),
        run(
            "opengrep", "sast", [result("opengrep", "python.eval", "app/b.py", 12, "eval is dangerous", level="error")]
        ),
    ]


def test_ci_whoami_and_config(admin: Api, repo_with_token: dict[str, Any]) -> None:
    h = _ci(admin, repo_with_token["token"])
    r = admin.c.get("/api/v1/ci/whoami", headers=h)
    assert r.status_code == 200
    assert r.json()["repository_path"] == "group/app"
    cfg = admin.c.get("/api/v1/ci/config", headers=h).json()
    assert cfg["tools"]["ruff"]["enabled"] is True
    assert cfg["profile_version"] == "g1.p0"
    # CI tokens are limited to the CI endpoints, named tokens are not accepted there
    r = admin.c.get("/api/v1/projects", headers=h)
    assert r.status_code == 403 and r.json()["code"] == "insufficient_scope"
    assert admin.c.get("/api/v1/ci/whoami", headers={"Authorization": "Bearer lfp_x"}).status_code == 401
    assert admin.get("/api/v1/ci/whoami").status_code == 401


def test_first_scan_sets_baseline_and_marks_legacy(admin: Api, repo_with_token: dict[str, Any]) -> None:
    res = post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    assert res["status"] == "done"
    assert res["gate"]["status"] == "passed"
    assert res["new_findings"] == []
    assert res["summary"]["total"] == 3
    repo = admin.get(f"/api/v1/repositories/{repo_with_token['repo']['id']}").json()
    assert repo["baseline_scan_id"] == res["scan_id"]
    findings = admin.get("/api/v1/findings", params={"repository_id": repo["id"]}).json()
    assert findings["total"] == 3
    assert all(f["is_legacy"] for f in findings["items"])
    # severity mapping: ruff reports everything as "error"; profile maps ruff:F* → medium, KPI ruff:F* → reliability
    f401 = next(f for f in findings["items"] if f["rule_id"] == "F401")
    assert f401["kpi"] == "reliability"
    assert f401["severity"] == "medium"
    assert f401["cwe"] == ["CWE-561"]
    eval_f = next(f for f in findings["items"] if f["tool"] == "opengrep")
    assert eval_f["kpi"] == "security"


def test_a_branch_scanned_without_a_merge_request_is_compared_with_the_default_branch(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    """A feature branch scanned outside a merge request (a custom CI job, ``leuchtfeuer run`` by hand) is compared
    with the default branch, never with its own earlier scan: a second run must not take the first run's new
    findings as existing and pass with them."""
    tok = repo_with_token["token"]
    first = post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    branch_runs = [
        *baseline_runs(),
        run(
            "opengrep",
            "sast",
            [result("opengrep", "python.sql-injection", "app/db.py", 4, "sql concat", level="error")],
        ),
    ]
    for sha in (SHA2, SHA3):  # the same finding on two runs of the branch
        res = post_scan(admin, tok, upload(sha, branch="feature/y", runs=branch_runs))
        assert res["gate"]["status"] == "failed", sha
        assert [f["rule_id"] for f in res["new_findings"]] == ["python.sql-injection"], sha
        scan = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
        assert scan["baseline_scan_id"] == first["scan_id"], sha


def test_a_renamed_default_branch_keeps_its_scans_as_the_baseline(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """The default branch's earlier scans stay the baseline of branches scanned without a merge request after the
    default branch was renamed: they are found by the flag their import set, not by the branch's name."""
    tok = repo_with_token["token"]
    first = post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    db = db_session()
    try:
        repo = db.get(Repository, uuid.UUID(repo_with_token["repo"]["id"]))
        assert repo is not None
        repo.default_branch = "trunk"
        db.commit()
    finally:
        db.close()
    res = post_scan(admin, tok, upload(SHA2, branch="feature/y", runs=baseline_runs()))
    scan = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
    assert scan["baseline_scan_id"] == first["scan_id"]
    assert res["new_findings"] == []


def test_mr_gate_fails_on_new_high_and_reproducible_hash(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    mr_runs = [
        *baseline_runs(),
        run(
            "opengrep",
            "sast",
            [result("opengrep", "python.sql-injection", "app/db.py", 4, "sql concat", level="error")],
        ),
    ]
    body = upload(SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, mr_id="7", runs=mr_runs)
    res = post_scan(admin, tok, body)
    assert res["gate"]["status"] == "failed"
    assert [f["rule_id"] for f in res["new_findings"]] == ["python.sql-injection"]
    gate = next(g for g in res["gate"]["results"] if g["id"] == "no_new_critical_high")
    assert gate["passed"] is False
    # same commit, same runs in a different order → identical SARIF hash (reproducibility gate)
    body2 = upload(
        SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, mr_id="7", runs=list(reversed(mr_runs))
    )
    res2 = post_scan(admin, tok, body2)
    assert res2["sarif_hash"] == res["sarif_hash"]
    # MR-only findings do not pollute default-branch KPIs
    listed = admin.get("/api/v1/findings", params={"repository_id": repo_with_token["repo"]["id"]}).json()
    assert listed["total"] == 3
    new_only = admin.get("/api/v1/findings", params={"scan_id": res["scan_id"], "new_only": True}).json()
    assert new_only["total"] == 1


def test_duplicates_count_on_changed_lines_and_point_at_the_changed_copy(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=[*baseline_runs(), run("jscpd", "complexity", [])]))

    def dup(uri: str, line: int, others: list[tuple[str, int]]) -> dict[str, Any]:
        r = result("jscpd", "jscpd:duplicate", uri, line, f"duplicate {uri}", level="note")
        r["relatedLocations"] = [
            {"physicalLocation": {"artifactLocation": {"uri": u}, "region": {"startLine": s, "endLine": s + 9}}}
            for u, s in others
        ]
        return r

    # 11 new duplicate groups, more than limit_new_findings allows (10): one copies the existing
    # test setup into the new helper, ten are in files the merge request does not touch.
    dups = [dup("test/a.test.ts", 3, [("test/b.test.ts", 3), ("test/helpers/ctx.ts", 1)])]
    dups += [dup(f"old/f{i}.ts", 1, [(f"old/g{i}.ts", 1)]) for i in range(10)]
    body = upload(
        SHA2,
        branch="feature/dup",
        target_branch="main",
        merge_base_sha=SHA1,
        mr_id="8",
        runs=[*baseline_runs(), run("jscpd", "complexity", dups)],
        changed_lines={"test/helpers/ctx.ts": [[1, 30]]},
    )
    res = post_scan(admin, tok, body)
    gate = next(g for g in res["gate"]["results"] if g["id"] == "limit_new_findings")
    assert gate["passed"] is True and gate["value"] == 1, gate
    assert len(res["new_findings"]) == 11
    helper = next(f for f in res["new_findings"] if f["message"] == "duplicate test/a.test.ts")
    assert (helper["file"], helper["start_line"], helper["end_line"]) == ("test/helpers/ctx.ts", 1, 10)


def test_line_shift_keeps_fingerprint_and_fixed_detection(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    # same findings, lines shifted (fingerprint uses the region hash, not the line) and E501 fixed
    shifted = [
        run("ruff", "lint", [result("ruff", "F401", "app/a.py", 30, "unused import", level="error")]),
        run(
            "opengrep", "sast", [result("opengrep", "python.eval", "app/b.py", 40, "eval is dangerous", level="error")]
        ),
    ]
    res = post_scan(admin, tok, upload(SHA3, runs=shifted))
    assert res["summary"]["fixed"] == 1
    assert res["new_findings"] == []
    repo_id = repo_with_token["repo"]["id"]
    fixed = admin.get("/api/v1/findings", params={"repository_id": repo_id, "status": "fixed"}).json()
    assert [f["rule_id"] for f in fixed["items"]] == ["E501"]
    f401 = admin.get("/api/v1/findings", params={"repository_id": repo_id, "rule_id": "F401"}).json()["items"][0]
    assert f401["start_line"] == 30
    # a failed tool run does not mark its findings as fixed
    broken = [run("ruff", "lint", [], ok=False), shifted[1]]
    res = post_scan(admin, tok, upload(SHA4, runs=broken))
    assert res["summary"]["fixed"] == 0


def test_secret_masking_and_suppressions(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    # Gitleaks runs in every pipeline; in the baseline it found nothing.
    post_scan(admin, tok, upload(SHA1, runs=[*baseline_runs(), run("gitleaks", "secrets", [])]))
    secret = "AKIAIOSFODNN7EXAMPLE"
    leak = result(
        "gitleaks",
        "aws-access-token",
        "config.py",
        2,
        "AWS key detected",
        level="error",
        properties={"leuchtfeuer/secretHash": "f" * 64, "Secret": secret},
    )
    leak["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": f"KEY = '{secret}'"}
    suppressed = result(
        "ruff",
        "S101",
        "tests/t.py",
        5,
        "assert used",
        suppressions=[{"kind": "inSource", "justification": "asserts are fine in tests"}],
    )
    runs = [*baseline_runs(), run("gitleaks", "secrets", [leak]), run("ruff", "lint", [suppressed])]
    res = post_scan(admin, tok, upload(SHA2, branch="feature/y", target_branch="main", merge_base_sha=SHA1, runs=runs))
    assert res["gate"]["status"] == "failed"
    secrets_gate = next(g for g in res["gate"]["results"] if g["id"] == "no_secrets")
    assert secrets_gate["passed"] is False
    assert [f["rule_id"] for f in res["new_findings"]] == ["aws-access-token"]
    db = db_session()
    try:
        f = db.scalar(select(Finding).where(Finding.rule_id == "aws-access-token"))
        assert f is not None
        assert f.snippet == "****"
        assert secret not in (f.message + str(f.properties))
        assert f.secret_hash == "f" * 64
        s = db.scalar(select(Finding).where(Finding.rule_id == "S101"))
        assert s is not None and s.suppressed and s.suppression_reason == "asserts are fine in tests"
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "suppression.recorded")) is not None
    finally:
        db.close()
    # the raw secret is nowhere in the stored SARIF either
    sarif = admin.get(f"/api/v1/scans/{res['scan_id']}/sarif").text
    assert secret not in sarif


def test_coverage_and_tests_gates(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    cobertura = """<?xml version="1.0"?><coverage><packages><package><classes>
      <class filename="app/a.py"><lines>
        <line number="1" hits="1"/><line number="2" hits="0"/><line number="3" hits="0"/><line number="4" hits="1"/>
      </lines></class></classes></package></packages></coverage>"""
    junit = """<testsuite tests="2"><testcase name="ok"/><testcase name="bad"><failure message="boom"/></testcase>
      </testsuite>"""
    res = post_scan(
        admin,
        tok,
        upload(
            SHA2,
            branch="f",
            target_branch="main",
            merge_base_sha=SHA1,
            runs=baseline_runs(),
            coverage=[{"format": "cobertura", "path": "coverage.xml", "content": cobertura}],
            junit=[{"path": "junit.xml", "content": junit}],
            changed_lines={"app/a.py": [[2, 3]]},
        ),
    )
    gates = {g["id"]: g for g in res["gate"]["results"]}
    assert gates["coverage_changed_lines"]["passed"] is False
    assert gates["coverage_changed_lines"]["value"] == 0.0
    assert gates["no_failing_tests"]["passed"] is False
    scan = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
    assert scan["coverage_overall"] == 50.0
    assert scan["summary"]["tests"]["failed"] == 1


def _lcov(path: str, hit: int, lines: int) -> dict[str, str]:
    body = "".join(f"DA:{n},{1 if n <= hit else 0}\n" for n in range(1, lines + 1))
    return {"format": "lcov", "path": f"{path}/lcov.info", "content": f"SF:{path}/a.ts\n{body}end_of_record\n"}


def test_coverage_drop_is_judged_against_the_latest_scan_with_complete_coverage(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    """A test run that fails writes no Vitest coverage: that scan's overall coverage is only the other jobs'
    part and must not become the baseline of the next green scan."""
    tok = repo_with_token["token"]
    failing = [
        {"path": "junit.xml", "content": '<testsuite tests="1"><testcase name="t"><failure/></testcase></testsuite>'}
    ]
    relay = _lcov("relay", 2, 2)  # 100 %
    both = [_lcov("server", 9, 10), relay]  # 11 of 12 lines: 91.7 %

    def drop_gate(sha: str, **kw: Any) -> dict[str, Any]:
        res = post_scan(admin, tok, upload(sha, runs=baseline_runs(), **kw))
        return next(g for g in res["gate"]["results"] if g["id"] == "no_coverage_drop")

    # the first scan's server tests fail: only the relay's coverage, and no baseline
    assert drop_gate("1" * 40, coverage=[relay], junit=failing)["evaluated"] is False
    # the first green scan has nothing complete to compare with: not evaluated, as without a baseline
    gate = drop_gate("2" * 40, coverage=both)
    assert gate["evaluated"] is False
    assert gate["message"] == "No coverage data for this scan, or no earlier scan with complete coverage"
    # failing tests again (100 % of the relay alone), then green: judged against the green scan before
    drop_gate("3" * 40, coverage=[relay], junit=failing)
    gate = drop_gate("4" * 40, coverage=both)
    assert gate["evaluated"] is True and gate["passed"] is True and gate["value"] == 0.0
    assert "vs. baseline 91.7%" in gate["message"]
    # a failed test job, though its reports show 100 %: skipped as a baseline as well
    drop_gate("5" * 40, coverage=[_lcov("server", 10, 10), relay], test_jobs=[{"id": "server", "status": "failure"}])
    gate = drop_gate("6" * 40, coverage=both)
    assert gate["passed"] is True and "vs. baseline 91.7%" in gate["message"]
    # fewer coverage reports than the scan judged (a test job that did not report), without a failure
    drop_gate("7" * 40, coverage=[relay])
    gate = drop_gate("8" * 40, coverage=both)
    assert gate["passed"] is True and "vs. baseline 91.7%" in gate["message"]
    # a real drop against a complete baseline still fails
    gate = drop_gate("9" * 40, coverage=[_lcov("server", 7, 10), relay])
    assert gate["passed"] is False and "vs. baseline 91.7%" in gate["message"]


# JUnit reports as the generated test jobs write them (Vitest's junit reporter, gotestsum), downloaded by the
# upload job into .leuchtfeuer/tests/<job>/junit/.
VITEST_JUNIT = """<?xml version="1.0" encoding="UTF-8" ?>
<testsuites name="vitest tests" tests="3" failures="1" errors="0" time="0.5">
    <testsuite name="src/a.test.ts" timestamp="2026-12-14T10:00:00.000Z" tests="3" failures="1" errors="0"
      skipped="1" time="0.4">
        <testcase classname="src/a.test.ts" name="adds" time="0.01"></testcase>
        <testcase classname="src/a.test.ts" name="later" time="0"><skipped/></testcase>
        <testcase classname="src/a.test.ts" name="divides" time="0.02">
            <failure message="expected 2 to be 3" type="AssertionError">AssertionError: expected 2 to be 3</failure>
        </testcase>
    </testsuite>
</testsuites>"""
GOTESTSUM_JUNIT = """<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="2" failures="0" errors="0" time="0.3">
	<testsuite tests="2" failures="0" skipped="1" time="0.3" name="example.com/x" timestamp="2026-12-14T10:00:00Z">
		<testcase classname="example.com/x" name="TestOK" time="0.000000"></testcase>
		<testcase classname="example.com/x" name="TestSkip" time="0"><skipped message="later"></skipped></testcase>
	</testsuite>
</testsuites>"""


def test_the_test_jobs_junit_reports_are_judged(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    junit = [
        {"path": ".leuchtfeuer/tests/test/junit/vitest-1.xml", "content": VITEST_JUNIT},
        {"path": ".leuchtfeuer/tests/go-cli/junit/go-1.xml", "content": GOTESTSUM_JUNIT},
    ]
    res = post_scan(admin, tok, upload(SHA2, runs=baseline_runs(), junit=junit))
    gates = {g["id"]: g for g in res["gate"]["results"]}
    assert gates["no_failing_tests"]["passed"] is False
    assert gates["no_failing_tests"]["message"] == "1 failing tests"
    assert gates["no_skipped_tests"]["evaluated"] is True and gates["no_skipped_tests"]["passed"] is False
    assert gates["no_skipped_tests"]["message"] == "2 skipped tests (allowed: 0)"
    scan = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
    assert scan["summary"]["tests"]["total"] == 5 and scan["summary"]["tests"]["failed"] == 1
    # only the passing Go report: both test gates pass but the skipped one
    res = post_scan(admin, tok, upload("c" * 40, runs=baseline_runs(), junit=junit[1:]))
    gates = {g["id"]: g for g in res["gate"]["results"]}
    assert gates["no_failing_tests"]["passed"] is True and gates["no_failing_tests"]["evaluated"] is True


def test_a_failed_test_job_fails_the_gate(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    jobs = [
        {"id": "typecheck-test", "status": "failure"},
        {"id": "python", "status": "failed", "allow_failure": True},
        {"id": "go", "status": "success"},
    ]
    res = post_scan(admin, tok, upload(SHA2, runs=baseline_runs(), test_jobs=jobs))
    gates = {g["id"]: g for g in res["gate"]["results"]}
    assert res["gate"]["status"] == "failed"
    assert gates["no_failing_tests"]["passed"] is False
    assert gates["no_failing_tests"]["message"] == "Test job typecheck-test failed"
    assert gates["coverage_overall"]["evaluated"] is False
    assert gates["coverage_overall"]["message"] == "Coverage incomplete: test job typecheck-test, python failed"
    # without results (older CLI, or the test jobs did not run) the gate judges as before
    assert post_scan(admin, tok, upload("c" * 40, runs=baseline_runs()))["gate"]["status"] == "passed"


def test_kpis_breakdown_and_drilldown(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs(), stats={"loc": 1000}))
    pid = repo_with_token["project"]["id"]
    k = admin.get(f"/api/v1/projects/{pid}/kpis").json()
    by = {x["key"]: x for x in k["kpis"]}
    assert by["security"]["grade"] == "D"  # one open high SAST finding
    assert by["reliability"]["grade"] == "C"  # one medium (ruff F401)
    assert by["maintainability"]["grade"] == "A"  # one medium (2 points) per 1,000 LOC
    assert len(by["security"]["trend"]) == 1
    assert k["recent_scans"][0]["gate_status"] == "passed"
    portfolio = admin.get("/api/v1/projects").json()
    assert portfolio[0]["kpis"]["security"]["grade"] == "D"
    br = admin.get(f"/api/v1/projects/{pid}/kpis/security").json()
    assert br["by_repository"][0]["path"] == "group/app"
    rb = admin.get(f"/api/v1/repositories/{repo_with_token['repo']['id']}/breakdown").json()
    assert {r["key"] for r in rb["by_tool"]} == {"ruff", "opengrep"}
    rules = admin.get("/api/v1/findings/rules", params={"project_id": pid}).json()
    assert rules[0]["severity"] == "high"
    files = admin.get("/api/v1/findings/files", params={"project_id": pid}).json()
    assert {f["file"] for f in files} == {"app/a.py", "app/b.py"}


def test_triage_rules(admin: Api, repo_with_token: dict[str, Any]) -> None:
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    items = admin.get("/api/v1/findings", params={"project_id": repo_with_token["project"]["id"]}).json()["items"]
    ids = [f["id"] for f in items]
    r = admin.post("/api/v1/findings/triage", json={"finding_ids": ids, "status": "accepted_risk"})
    assert r.status_code == 422 and r.json()["code"] == "justification_required"
    r = admin.post(
        "/api/v1/findings/triage",
        json={
            "finding_ids": ids,
            "status": "accepted_risk",
            "justification": "legacy module, replaced in Q1",
            "expires_at": "2099-01-01T00:00:00Z",
            "labels_add": ["legacy", "customer X"],
        },
    )
    assert r.json() == {"updated": 3}
    detail = admin.get(f"/api/v1/findings/{ids[0]}").json()
    assert detail["status"] == "accepted_risk"
    assert detail["labels"] == ["legacy", "customer X"]
    assert detail["triage"][0]["justification"] == "legacy module, replaced in Q1"
    assert admin.get("/api/v1/findings", params={"label": "legacy"}).json()["total"] == 3
    r = admin.post("/api/v1/findings/triage", json={"finding_ids": ids[:1], "status": "fixed"})
    assert r.status_code == 422


def test_expired_risk_reopens_and_counts_against_gate(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from datetime import timedelta

    from app.core.db import utcnow
    from app.workers.jobs import risk_expiry

    tok = repo_with_token["token"]
    # clean baseline (opengrep ran and found nothing): later findings are new
    post_scan(admin, tok, upload(SHA1, runs=[run("opengrep", "sast", [])]))
    new = [run("opengrep", "sast", [result("opengrep", "python.eval", "app/b.py", 12, "eval", level="error")])]
    res = post_scan(admin, tok, upload(SHA2, branch="f", target_branch="main", merge_base_sha=SHA1, runs=new))
    assert res["gate"]["status"] == "failed"
    fid = res["new_findings"][0]["id"]
    admin.post(
        "/api/v1/findings/triage",
        json={
            "finding_ids": [fid],
            "status": "accepted_risk",
            "justification": "temporary",
            "expires_at": "2099-01-01T00:00:00Z",
        },
    )
    res = post_scan(admin, tok, upload(SHA3, branch="f", target_branch="main", merge_base_sha=SHA1, runs=new))
    assert res["gate"]["status"] == "passed"
    db = db_session()
    try:
        f = db.get(Finding, __import__("uuid").UUID(fid))
        assert f is not None
        assert f.accepted_by == "admin"
        f.accepted_until = utcnow() + timedelta(hours=12)
        db.commit()
        assert risk_expiry(db, {})["reopened"] == 0
        db.commit()
        f.accepted_until = utcnow() - timedelta(minutes=1)
        db.commit()
        out = risk_expiry(db, {})
        db.commit()
        assert out["reopened"] == 1
    finally:
        db.close()
    res = post_scan(admin, tok, upload(SHA4, branch="f", target_branch="main", merge_base_sha=SHA1, runs=new))
    assert res["gate"]["status"] == "failed"


def test_profile_override_changes_gate(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    pid = repo_with_token["project"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=[]))
    r = admin.put(
        f"/api/v1/projects/{pid}/profile",
        json={"override": {"gates": [{"id": "no_new_critical_high", "max_count": 5}]}},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["overridden_paths"] == ["gates.no_new_critical_high.max_count"]
    assert body["version"] == "g1.p1"
    new = [run("opengrep", "sast", [result("opengrep", "python.eval", "app/b.py", 12, "eval", level="error")])]
    res = post_scan(admin, tok, upload(SHA2, branch="f", target_branch="main", merge_base_sha=SHA1, runs=new))
    assert res["gate"]["status"] == "passed"
    scan = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
    assert scan["profile_version"] == "g1.p1"
    bad = admin.put(f"/api/v1/projects/{pid}/profile", json={"override": {"gates": [{"id": "x", "type": "nope"}]}})
    assert bad.status_code == 422


def test_ci_upload_validation(admin: Api, repo_with_token: dict[str, Any]) -> None:
    h = _ci(admin, repo_with_token["token"])
    r = admin.c.post("/api/v1/ci/scans", json={"commit_sha": "not-a-sha", "branch": "main"}, headers=h)
    assert r.status_code == 422
    import gzip
    import json

    body = gzip.compress(json.dumps(upload(SHA1)).encode())
    r = admin.c.post(
        "/api/v1/ci/scans", content=body, headers={**h, "Content-Encoding": "gzip", "Content-Type": "application/json"}
    )
    assert r.status_code == 202
    # another repository's scan is not visible to this token
    other = add_repository(admin, repo_with_token["project"]["id"], "group/other")
    tok2 = admin.post(f"/api/v1/repositories/{other['id']}/ci-tokens", json={}).json()["token"]
    assert (
        admin.c.get(f"/api/v1/ci/scans/{r.json()['scan_id']}", headers={"Authorization": f"Bearer {tok2}"}).status_code
        == 404
    )


def test_evidence_export(admin: Api, repo_with_token: dict[str, Any]) -> None:
    import io
    import json
    import zipfile

    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    r = admin.get(f"/api/v1/projects/{repo_with_token['project']['id']}/evidence")
    assert r.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert set(z.namelist()) >= {"scans.json", "triage.json", "audit.json", "profiles.json", "README.txt"}
    scans = json.loads(z.read("scans.json"))
    assert scans[0]["sarif_hash"] and scans[0]["tool_versions"] == {"ruff": "0.17.5"}


def test_scanner_added_later_is_legacy_not_new(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """A scanner the baseline did not run has nothing to compare with: its findings are debt, not new."""
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))  # first scan with ruff and opengrep
    added = run("bandit", "sast", [result("bandit", "B307", "app/b.py", 12, "eval", level="error")])
    # the merge request that adds the scanner passes its own gate
    res = post_scan(
        admin,
        tok,
        upload(SHA2, branch="lf-update", target_branch="main", merge_base_sha=SHA1, runs=[*baseline_runs(), added]),
    )
    assert res["gate"]["status"] == "passed", res["gate"]
    assert res["new_findings"] == []
    # after the merge, the first default-branch scan with it marks its findings legacy
    post_scan(admin, tok, upload(SHA3, runs=[*baseline_runs(), added]))
    db = db_session()
    try:
        f = db.scalar(select(Finding).where(Finding.rule_id == "B307"))
        assert f is not None and f.is_legacy
        ev = db.scalar(select(AuditEvent).where(AuditEvent.action == "repository.legacy_marked"))
        assert ev is not None and ev.after["tools"] == ["bandit"] and ev.after["legacy_findings"] == 1
    finally:
        db.close()
    # from now on the scanner is in the baseline: what it finds in a merge request is new
    more = run(
        "bandit",
        "sast",
        [
            result("bandit", "B307", "app/b.py", 12, "eval", level="error"),
            result("bandit", "B307", "app/c.py", 3, "eval", level="error"),
        ],
    )
    res = post_scan(
        admin, tok, upload(SHA4, branch="f", target_branch="main", merge_base_sha=SHA3, runs=[*baseline_runs(), more])
    )
    assert res["gate"]["status"] == "failed"
    assert [f["file"] for f in res["new_findings"]] == ["app/c.py"]


def test_project_last_gate_context_and_unevaluated_gates(admin: Api, repo_with_token: dict[str, Any]) -> None:
    res = post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    gates = {g["id"]: g for g in res["gate"]["results"]}
    # no coverage, test or secrets report: shown as not evaluated, and still not failing the gate
    for gid in ("coverage_changed_lines", "coverage_overall", "no_failing_tests", "no_secrets"):
        assert gates[gid]["evaluated"] is False and gates[gid]["passed"] is True, gates[gid]
    assert gates["no_new_critical_high"]["evaluated"] is True
    scan = admin.get(f"/api/v1/scans/{res['scan_id']}").json()
    assert {g["id"] for g in scan["gate_results"] if not g["evaluated"]} >= {"coverage_overall", "no_secrets"}
    p = admin.get(f"/api/v1/projects/{repo_with_token['project']['id']}").json()
    assert p["last_gate_status"] == "passed"
    assert p["last_gate_scan_id"] == res["scan_id"]
    assert p["last_gate_repository_path"] == "group/app"
    assert p["last_gate_at"] is not None
    listed = next(x for x in admin.get("/api/v1/projects").json() if x["id"] == p["id"])
    assert listed["last_gate_scan_id"] == res["scan_id"]


def test_finding_advisory_from_release_images(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from app.models import Release, ReleaseImage, VulnerabilityMatch

    sca = run(
        "grype",
        "sca",
        [
            result("grype", "CVE-2026-1234", "requirements.txt", 1, "requests 2.31.0 is vulnerable", level="error"),
            result("grype", "GHSA-aaaa-bbbb-cccc", "requirements.txt", 2, "flask vulnerable", level="error"),
        ],
    )
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=[*baseline_runs(), sca]))
    db = db_session()
    try:
        rel = Release(project_id=repo_with_token["project"]["id"], name="Shop", version="1.0")
        db.add(rel)
        db.flush()
        img = ReleaseImage(release_id=rel.id, ref="registry.example.com/shop:1.0", status="ready")
        db.add(img)
        db.flush()
        db.add(
            VulnerabilityMatch(
                release_image_id=img.id,
                target_key=f"{img.id}:CVE-2026-1234:requests",
                vuln_id="CVE-2026-1234",
                package_name="requests",
                package_version="2.31.0",
                fixed_version="2.32.0, 2.31.1",
                severity="high",
                epss=0.42,
                kev=True,
            )
        )
        db.commit()
    finally:
        db.close()
    items = admin.get("/api/v1/findings", params={"repository_id": repo_with_token["repo"]["id"]}).json()["items"]
    by_rule = {f["rule_id"]: f for f in items}
    cve = admin.get(f"/api/v1/findings/{by_rule['CVE-2026-1234']['id']}").json()
    assert cve["advisory"] == {
        "id": "CVE-2026-1234",
        "url": "https://osv.dev/vulnerability/CVE-2026-1234",
        "package": "requests",
        "version": "2.31.0",
        "fixed_versions": ["2.32.0", "2.31.1"],
        "epss": 0.42,
        "kev": True,
        "source": "release_images",
    }
    ghsa = admin.get(f"/api/v1/findings/{by_rule['GHSA-aaaa-bbbb-cccc']['id']}").json()
    assert ghsa["advisory"]["url"] == "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"
    assert ghsa["advisory"]["package"] is None and ghsa["advisory"]["source"] is None
    assert admin.get(f"/api/v1/findings/{by_rule['F401']['id']}").json()["advisory"] is None


def test_fingerprint_lookups_are_not_limited_by_the_parameter_count() -> None:
    # PostgreSQL allows 65,535 parameters per statement: a scan with more findings than that must not
    # fail its lookups (ingest, CI result, merge request comments, new findings of a scan).
    fps = [f"fp-{i}" for i in range(70_000)]
    with db_session() as db:
        assert list(db.scalars(select(Finding.id).where(Finding.fingerprint == any_of(fps)))) == []


def _keyed(tool: str, rule: str, uri: str, line: int, region: str, **keys: str) -> dict[str, Any]:
    """A result with the CLI's continuity keys."""
    r = result(tool, rule, uri, line, f"{rule} at {uri}", region=region)
    r["partialFingerprints"].update({f"leuchtfeuer/{k}": v for k, v in keys.items()})
    return r


def test_code_moved_to_another_file_and_an_edited_function_are_carried_over_not_new(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    """Splitting a file moves its findings to a new file: they get new fingerprints (the file is part of them), and
    editing a complex function changes its finding's region. Neither is a new problem: a new finding that shares a
    continuity key with a finding the baseline had and the scan no longer reports is that finding carried over,
    legacy if it was; anything else stays new."""
    tok = repo_with_token["token"]
    name = _keyed("swiftlint", "identifier_name", "Big.swift", 30, "var c = 1", moved="m-c")
    complex_fn = _keyed("lizard", "CCN", "Model.swift", 598, "init(from decoder: Decoder) { let a", scope="s-init")
    other = _keyed("swiftlint", "identifier_name", "Other.swift", 3, "let q = 2", moved="m-q")
    post_scan(
        admin,
        tok,
        upload(SHA1, runs=[run("swiftlint", "lint", [name, other]), run("lizard", "complexity", [complex_fn])]),
    )
    post_scan(
        admin,
        tok,
        upload(SHA2, runs=[run("swiftlint", "lint", [name, other]), run("lizard", "complexity", [complex_fn])]),
    )

    moved = _keyed("swiftlint", "identifier_name", "BigParts.swift", 4, "var c = 1", moved="m-c")
    edited = _keyed("lizard", "CCN", "Model.swift", 598, "init(from decoder: Decoder) { let answer", scope="s-init")
    fresh = _keyed("swiftlint", "identifier_name", "BigParts.swift", 9, "var d = 1", moved="m-d")
    twin = _keyed("swiftlint", "identifier_name", "Twin.swift", 2, "let q = 2", moved="m-q")  # Other.swift stays
    res = post_scan(
        admin,
        tok,
        upload(
            SHA3,
            branch="feature/split",
            target_branch="main",
            merge_base_sha=SHA2,
            mr_id="9",
            runs=[run("swiftlint", "lint", [moved, fresh, other, twin]), run("lizard", "complexity", [edited])],
            changed_lines={"BigParts.swift": [[1, 40]], "Model.swift": [[598, 640]], "Twin.swift": [[1, 5]]},
        ),
    )
    new = {(f["file"], f["start_line"]) for f in res["new_findings"]}
    assert new == {("BigParts.swift", 9), ("Twin.swift", 2)}  # a copy of code still reported elsewhere is new
    db = db_session()
    try:
        scan = db.scalar(select(Scan).where(Scan.commit_sha == SHA3))
        assert scan is not None
        carried = scan.summary["carried"]
        legacy = {f.fingerprint: f.is_legacy for f in db.scalars(select(Finding))}
    finally:
        db.close()
    f_moved = fp("swiftlint", "identifier_name", "BigParts.swift", "var c = 1")
    f_edited = fp("lizard", "CCN", "Model.swift", "init(from decoder: Decoder) { let answer")
    assert carried == {
        f_moved: fp("swiftlint", "identifier_name", "Big.swift", "var c = 1"),
        f_edited: fp("lizard", "CCN", "Model.swift", "init(from decoder: Decoder) { let a"),
    }
    assert legacy[f_moved] and legacy[f_edited]  # the baseline's findings were legacy (first scan)


def test_without_continuity_keys_a_moved_finding_stays_new(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """A baseline uploaded by a CLI from before the continuity keys matches nothing: as before, a finding in another
    file is new."""
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=[run("ruff", "lint", [])]))
    old = result("ruff", "F401", "a.py", 1, "unused", region="import os")
    post_scan(admin, tok, upload(SHA2, runs=[run("ruff", "lint", [old])]))
    moved = result("ruff", "F401", "b.py", 1, "unused", region="import os")
    moved["partialFingerprints"]["leuchtfeuer/moved"] = "m-os"
    res = post_scan(
        admin,
        tok,
        upload(
            SHA3, branch="f", target_branch="main", merge_base_sha=SHA2, mr_id="3", runs=[run("ruff", "lint", [moved])]
        ),
    )
    assert [f["file"] for f in res["new_findings"]] == ["b.py"]
