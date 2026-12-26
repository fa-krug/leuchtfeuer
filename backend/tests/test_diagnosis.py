"""The diagnosis of a failed pipeline: which failed jobs count, the roles of the generated jobs and the known
causes in a job's log."""

from __future__ import annotations

from typing import Any

import yaml

from app.services import pipeline_check, pipelines, testjobs
from tests.conftest import Api

GITLAB_TEAM = """stages: [test, deploy]
unit:
  stage: test
  script: [pytest]
lint:
  stage: test
  script: [ruff check .]
  allow_failure: true
flaky:
  stage: test
  script: [./e2e.sh]
  allow_failure:
    exit_codes: [3]
deploy:
  stage: deploy
  script: [echo deploy]
"""
GITHUB_TEAM = """name: Leuchtfeuer
on: push
jobs:
  unit:
    runs-on: ubuntu-latest
    steps: [{run: pytest}]
  lint:
    runs-on: ubuntu-latest
    continue-on-error: true
    steps: [{run: ruff check .}]
  matrix-lint:
    runs-on: ubuntu-latest
    continue-on-error: ${{ matrix.experimental }}
    steps: [{run: ruff check .}]
"""
GITHUB_DAST = "Leuchtfeuer: dynamic test of the staging target"
GITHUB_REPORT = "Leuchtfeuer: report the failed pipeline"


def job(name: str, status: str = "failed", *, log: str = "", **extra: Any) -> dict[str, Any]:
    return {"name": name, "status": status, "url": f"https://ci.example.com/{name}", "log_tail": log, **extra}


def gitlab_ci(dast: bool = False) -> str:
    return pipelines.render_gitlab(["ruff"], GITLAB_TEAM, dast=dast)


def github_ci(dast: bool = False, scan_may_fail: bool = False) -> str:
    text = pipelines.render_github(["ruff"], "main", GITHUB_TEAM, dast=dast)
    if not scan_may_fail:
        return text
    doc = pipelines.load(text)
    assert doc is not None
    doc["jobs"]["lf-ruff"]["continue-on-error"] = True
    return pipelines.dump(doc)


def diagnose(kind: str, jobs: list[dict[str, Any]], ci: str, scan_received: bool = False) -> list[dict[str, Any]]:
    path = testjobs.LEUCHTFEUER_WORKFLOW if kind == "github" else ".gitlab-ci.yml"
    return pipeline_check.diagnose(kind, jobs, ci_text=ci, scan_received=scan_received, ci_path=path)


def by_job(diagnosis: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {d["job"] or d["name"]: d for d in diagnosis}


# --- which failed jobs count ---------------------------------------------------------------------------------
def test_may_fail_reads_the_ci_file() -> None:
    gl, gh = gitlab_ci(), github_ci()
    assert pipeline_check.may_fail("gitlab", "lint", gl) is True
    assert pipeline_check.may_fail("gitlab", "flaky", gl) is True  # allow_failure: {exit_codes: …}
    assert pipeline_check.may_fail("gitlab", "unit", gl) is False
    assert pipeline_check.may_fail("gitlab", "leuchtfeuer:ruff", gl) is True  # generated with allow_failure
    assert pipeline_check.may_fail("gitlab", "missing", gl) is False
    assert pipeline_check.may_fail("gitlab", "unit", None) is False
    assert pipeline_check.may_fail("github", "lint", gh) is True
    assert pipeline_check.may_fail("github", "matrix-lint", gh) is False  # an expression: not known to be allowed
    assert pipeline_check.may_fail("github", "unit", gh) is False


def test_gitlab_scan_job_counts_although_it_may_fail_team_jobs_that_may_fail_do_not() -> None:
    ci = gitlab_ci()
    jobs = [
        job("leuchtfeuer:ruff", allow_failure=True),  # as the CI system reported it
        job("lint"),  # allowed to fail in the CI file
        job("flaky"),
        job("unit"),
        job("deploy", allow_failure=True),  # the CI system's word wins over the file
    ]
    found = by_job(diagnose("gitlab", jobs, ci))
    assert set(found) == {"leuchtfeuer:ruff", "unit"}
    ruff = found["leuchtfeuer:ruff"]
    assert (ruff["role"], ruff["cause"], ruff["fix"], ruff["tool"]) == ("scan", "leuchtfeuer", "disable_scan", "ruff")
    assert found["unit"]["cause"] == "own"
    # the scan job also counts without the CI system's flag (the file allows it to fail)
    assert [d["job"] for d in diagnose("gitlab", [job("leuchtfeuer:ruff")], ci)] == ["leuchtfeuer:ruff"]
    # a team job reported as not allowed to fail counts, whatever the file says
    assert [d["job"] for d in diagnose("gitlab", [job("lint", allow_failure=False)], ci)] == ["lint"]


def test_github_scan_job_counts_although_it_may_fail_team_jobs_that_may_fail_do_not() -> None:
    ci = github_ci(scan_may_fail=True)
    assert pipeline_check.may_fail("github", "lf-ruff", ci) is True
    jobs = [job("Leuchtfeuer: Ruff", "failure"), job("lint", "failure"), job("unit", "failure")]
    found = by_job(diagnose("github", jobs, ci))
    assert set(found) == {"lf-ruff", "unit"}
    assert found["lf-ruff"]["fix"] == "disable_scan" and found["lf-ruff"]["role"] == "scan"


def test_jobs_that_did_not_fail_are_left_out() -> None:
    ci = gitlab_ci()
    assert diagnose("gitlab", [job("unit", "success"), job("leuchtfeuer:ruff", "skipped")], ci) == []
    assert diagnose("gitlab", [{"name": "unit"}], ci)[0]["job"] == "unit"  # no status: reported as failed


# --- roles of the generated jobs -----------------------------------------------------------------------------
def test_roles_of_the_generated_jobs() -> None:
    gl, gh = gitlab_ci(dast=True), github_ci(dast=True)
    assert pipeline_check.job_key("gitlab", "leuchtfeuer:dast", gl) == "leuchtfeuer:dast"
    assert pipeline_check.job_key("github", GITHUB_DAST, gh) == "lf-dast"
    assert pipeline_check.job_key("github", GITHUB_REPORT, gh) == "lf-report-failure"
    roles = {
        ("gitlab", "leuchtfeuer:ruff"): "scan",
        ("gitlab", "leuchtfeuer"): "upload",
        ("gitlab", "leuchtfeuer:dast"): "dast",
        ("gitlab", "leuchtfeuer:report-failure"): "report",
        ("gitlab", "leuchtfeuer:test:unit"): "test",
        ("gitlab", "leuchtfeuer:mine"): "own",  # the reserved prefix, but not generated
        ("gitlab", ""): "own",
        ("github", "lf-ruff"): "scan",
        ("github", "leuchtfeuer"): "upload",
        ("github", "lf-dast"): "dast",
        ("github", "lf-report-failure"): "report",
        ("github", "lf-test-unit"): "test",
        ("github", "unit"): "own",
    }
    for (kind, key), role in roles.items():
        assert pipeline_check.role_of(kind, key) == role, (kind, key)


def test_dast_job_gets_its_own_role_and_causes() -> None:
    for kind, name, ci in (
        ("gitlab", "leuchtfeuer:dast", gitlab_ci(dast=True)),
        ("github", GITHUB_DAST, github_ci(dast=True)),
    ):
        [d] = diagnose(kind, [job(name)], ci)
        assert (d["role"], d["cause"], d["fix"]) == ("dast", "leuchtfeuer", "")
        assert "tool" not in d and "dast.target" in d["detail"] and "known" not in d
        assert pipeline_check.fixes_of([d]) == [] and pipeline_check.actionable([d]) == [d]
        logs = {
            "no target: set dast.target in .leuchtfeuer.yml (or --target)": "dast_target",
            'Error: dast.target "staging" is not a URL': "dast_target",
            "dast.identities[admin].password: LF_DAST_ADMIN_PASSWORD is not set": "dast_identity",
            'level=WARN msg="identity login failed" identity=admin': "dast_login",
            "Error: upload: HTTP 401 invalid_token: the token is not valid": "dast_token",
            "Error: upload: Post https://lf.example.com/api/v1/ci/dast: dial tcp: connection refused": "dast_server",
            "GET https://staging.example.com/: dial tcp 10.0.0.5:443: connect: connection refused": "dast_unreachable",
            "Error: upload: cannot reach https://lf.example.com (no answer within 5m0s): Post "
            '"https://lf.example.com/api/v1/ci/dast": context deadline exceeded (Client.Timeout exceeded while '
            "awaiting headers) — check LEUCHTFEUER_URL or run leuchtfeuer doctor": "dast_server",
            "Error: LEUCHTFEUER_URL and LEUCHTFEUER_TOKEN must be set to upload (--no-upload writes the SARIF only)": (
                "variables"
            ),
        }
        for log, code in logs.items():
            [d] = diagnose(kind, [job(name, log=log)], ci)
            assert d["known"] == code, log
            assert d["detail"].startswith("the scheduled dynamic test of the staging target failed: ")
        [d] = diagnose(kind, [job(name, log="dial tcp: connection refused")], ci)
        assert "staging target `dast.target`" in d["detail"]


def test_failure_job_raises_no_report_of_its_own() -> None:
    for kind, name, other, ci in (
        ("gitlab", "leuchtfeuer:report-failure", "unit", gitlab_ci()),
        ("github", GITHUB_REPORT, "unit", github_ci()),
    ):
        [d] = diagnose(kind, [job(name, allow_failure=True)], ci)
        assert (d["role"], d["cause"], d["fix"]) == ("report", "leuchtfeuer", "")
        assert d["detail"].endswith("it raises no report of its own") and "leuchtfeuer doctor" in d["detail"]
        assert pipeline_check.actionable([d]) == []
        both = diagnose(kind, [job(name), job(other)], ci)
        assert [e["job"] for e in pipeline_check.actionable(both)] == ["unit"]
        [d] = diagnose(kind, [job(name, log="report failure: HTTP 401 invalid_token")], ci)
        assert d["known"] == "token_rejected" and "LEUCHTFEUER_TOKEN" in d["detail"]


# --- known causes in the log ---------------------------------------------------------------------------------
def test_upload_job_causes_from_its_log() -> None:
    ci = gitlab_ci()

    def upload(log: str, scan_received: bool = False) -> dict[str, Any]:
        [d] = diagnose("gitlab", [job("leuchtfeuer", log=log)], ci, scan_received)
        assert d["role"] == "upload" and d["fix"] == ""
        return d

    d = upload("Error: LEUCHTFEUER_URL and LEUCHTFEUER_TOKEN must be set to upload (use --no-upload for offline mode)")
    assert (d["cause"], d["known"]) == ("upload", "variables") and "protected variables" in d["detail"]
    assert upload("Error: upload failed: HTTP 401 invalid_token")["known"] == "token_rejected"
    assert upload("Error: upload failed: HTTP 403 forbidden: another repository")["known"] == "token_refused"
    assert upload("Error: upload failed: POST /api/v1/ci/scans failed after 3 attempts: HTTP 502")["known"] == (
        "server_error"
    )
    d = upload("Cannot download the Leuchtfeuer CLI from https://lf/api/v1/downloads/cli/linux/amd64. Check …")
    assert d["known"] == "cli_download" and "LEUCHTFEUER_URL" in d["detail"]
    assert upload("The downloaded CLI does not match the server's SHA256SUMS")["known"] == "cli_checksum"
    assert upload("dial tcp: lookup lf.example.com: no such host")["known"] == "server_unreachable"
    timeout = "Error: upload: cannot reach https://lf (no answer within 5m0s): context deadline exceeded"
    assert upload(timeout + " (Client.Timeout exceeded while awaiting headers)")["known"] == "server_unreachable"
    # the gate message counts even when the CLI did not mark the scan as received
    d = upload("\nThe quality gate failed:\n\n- 2 new findings")
    assert d["cause"] == "gate"
    assert upload("", scan_received=True)["cause"] == "gate"
    # the scheduled run: the gate passed, a daily check failed
    d = upload("✗ dependencies: grype printed no JSON\nError: 1 daily check(s) failed", scan_received=True)
    assert (d["cause"], d["known"]) == ("leuchtfeuer", "daily") and "leuchtfeuer daily" in d["detail"]
    d = upload("Error: the server did not finish within 10m0s (wait.timeout_seconds)", scan_received=True)
    assert (d["cause"], d["known"]) == ("upload", "server_timeout")
    assert d["detail"].startswith("the scan was uploaded, then the job failed: ")
    d = upload("something else broke")
    assert d["cause"] == "upload" and "known" not in d and "leuchtfeuer doctor" in d["detail"]


def test_a_scan_that_failed_for_the_runner_is_not_turned_off() -> None:
    gl = gitlab_ci()
    [d] = diagnose(
        "gitlab", [job("leuchtfeuer:ruff", log='ERROR: Job failed: failed to pull image "x": manifest unknown')], gl
    )
    assert (d["role"], d["cause"], d["fix"], d["known"]) == ("scan", "leuchtfeuer", "", "image_pull")
    assert "not of the scans" in d["detail"] and pipeline_check.fixes_of([d]) == []
    [d] = diagnose("github", [job("Leuchtfeuer: Ruff", "timed_out")], github_ci())
    assert (d["fix"], d["known"]) == ("", "timeout") and "timeout-minutes" in d["detail"]
    # a shared job that ran out of memory: its scans one after another, not turned off
    ci = pipelines.render_github(["eslint", "tsc"], "main")
    log = "Failed steps: eslint (the other reports were written)\nError: Process completed with exit code 137."
    [d] = diagnose("github", [job("Leuchtfeuer: ESLint, TypeScript (tsc --noEmit)", "failure", log=log)], ci)
    assert (d["job"], d["fix"], d["known"]) == ("lf-node", "", "out_of_memory") and "LF_PARALLEL=1" in d["detail"]
    # a scan's own failure still gets its fix
    [d] = diagnose("gitlab", [job("leuchtfeuer:ruff", log="Found 3 errors.")], gl)
    assert d["fix"] == "disable_scan" and "known" not in d


def test_known_causes_extend_the_detail_of_team_jobs() -> None:
    [d] = diagnose("gitlab", [job("unit", log="write /tmp/x: No space left on device")], gitlab_ci())
    assert d["cause"] == "own" and d["known"] == "disk_full"
    assert d["detail"] == "your own job; Leuchtfeuer did not change it; the runner ran out of disk space"
    # the messages of the Leuchtfeuer jobs are not read into a team job's log
    [d] = diagnose("gitlab", [job("unit", log="GET /api/users: HTTP 401")], gitlab_ci())
    assert "known" not in d
    assert pipeline_check.known_cause("own", "HTTP 401") is None
    assert pipeline_check.known_cause("upload", "HTTP 401") is not None
    assert pipeline_check.known_cause("own", "Killed") == ("out_of_memory", "the job ran out of memory on the runner")
    assert pipeline_check.known_cause("own", "Killed 3 mutants") is None


def test_unknown_failed_jobs_say_how_to_name_them() -> None:
    log = "The failed jobs are unknown: give report-failure LEUCHTFEUER_GITLAB_TOKEN."
    [d] = diagnose("gitlab", [job("pipeline", log=log)], gitlab_ci())
    assert (d["role"], d["cause"], d["known"]) == ("own", "leuchtfeuer", "jobs_unknown")
    assert "LEUCHTFEUER_GITLAB_TOKEN" in d["detail"] and "actions: read" in d["detail"]


def test_describe_names_cause_detail_and_fix() -> None:
    diagnosis = diagnose("gitlab", [job("leuchtfeuer:ruff"), job("unit")], gitlab_ci())
    text = pipeline_check.describe(diagnosis)
    assert text.splitlines()[0].startswith("- leuchtfeuer:ruff: a job Leuchtfeuer generated fails here: the Ruff")
    assert "Fix: turn the scan off in `.leuchtfeuer.yml`" in text
    assert text.splitlines()[1] == "- unit: a job of the team fails: your own job; Leuchtfeuer did not change it"


# --- the fix -------------------------------------------------------------------------------------------------
def test_gitlab_restore_takes_the_highest_numbered_hidden_job() -> None:
    """The team had a `.unit` template already, so the original was hidden as `.unit-2`."""
    ci = (
        ".unit:\n  script: [echo template]\n"
        ".unit-2:\n  stage: test\n  script: [pytest]\n"
        "leuchtfeuer:test:unit:\n  extends: .unit-2\n  script: [pytest --cov]\n"
        "deploy:\n  needs: [leuchtfeuer:test:unit]\n  script: [echo deploy]\n"
        "leuchtfeuer:\n  needs: [{job: 'leuchtfeuer:test:unit', artifacts: true}]\n  script: [run]\n"
    )
    fixes = [{"kind": "restore_test", "job": "leuchtfeuer:test:unit", "original": "unit"}]
    changed, problems = pipeline_check.apply_fixes(
        "gitlab", {".gitlab-ci.yml": ci}, fixes, ci_path=".gitlab-ci.yml", config_path=".leuchtfeuer.yml"
    )
    assert problems == []
    doc = yaml.safe_load(changed[".gitlab-ci.yml"])
    assert doc["unit"] == {"stage": "test", "script": ["pytest"]}
    assert doc[".unit"] == {"script": ["echo template"]} and ".unit-2" not in doc
    assert doc["deploy"]["needs"] == ["unit"] and doc["leuchtfeuer"]["needs"] == []


# --- the endpoint --------------------------------------------------------------------------------------------
def test_failure_report_of_the_failure_job_alone_raises_nothing(admin: Api, repo_with_token: dict[str, Any]) -> None:
    headers = {"Authorization": f"Bearer {repo_with_token['token']}"}
    body = {
        "system": "gitlab",
        "branch": "main",
        "ci_content": gitlab_ci(),
        "jobs": [{"name": "leuchtfeuer:report-failure", "log_tail": "HTTP 401"}, {"name": "lint"}],
    }
    r = admin.c.post("/api/v1/ci/failures", json=body, headers=headers)
    assert r.status_code == 200, r.text
    assert [(d["job"], d["role"]) for d in r.json()["diagnosis"]] == [("leuchtfeuer:report-failure", "report")]
    assert r.json()["events"] == []  # `lint` may fail (the CI file says so)
    body["jobs"] = [{"name": "leuchtfeuer:ruff", "log_tail": "Found 3 errors."}]
    r = admin.c.post("/api/v1/ci/failures", json=body, headers=headers)
    assert r.json()["diagnosis"][0]["fix"] == "disable_scan" and len(r.json()["events"]) == 1
