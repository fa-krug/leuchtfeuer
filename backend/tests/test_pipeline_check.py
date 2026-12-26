"""Why a pipeline with the Leuchtfeuer jobs failed, and the changes to the CI files that fix it."""

from __future__ import annotations

from typing import Any

import yaml

from app.services import pipeline_check, pipelines, testjobs
from tests.test_testjobs import stack

CI_YML = """name: CI
on: [push, pull_request]
jobs:
  # unit tests
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        py: ["3.12", "3.13"]
    steps:
      - uses: actions/checkout@v4
      - run: pip install -e .[test]
      - run: pytest -q
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: ruff check .
"""
GITLAB_CI = """stages: [test, deploy]
unit:
  stage: test
  image: python:3.12
  before_script: [cd backend]
  script:
    - uv sync
    - uv run pytest -q tests
deploy:
  stage: deploy
  needs: [unit]
  script: [echo deploy]
"""
CONFIG = """# our config
version: 1
tools:
  bandit:  # Python · Security
    enabled: true
  ruff:  # Python · Lint
    enabled: true   # keep
reports:
  coverage: []
"""


def job(name: str, status: str, allow_failure: bool | None = False, log: str = "") -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "url": f"https://ci.example.com/{name}",
        "allow_failure": allow_failure,
        "log_tail": log,
    }


def github_plan() -> testjobs.Plan:
    st = stack(["pyproject.toml", "tests/test_a.py"], "github", {"pyproject.toml": "[project]\n"}, ci=CI_YML)
    return testjobs.plan("github", pipelines.render_github(["ruff"], "main"), st)


def gitlab_plan() -> testjobs.Plan:
    st = stack(["backend/pyproject.toml", "backend/tests/test_api.py"])
    return testjobs.plan("gitlab", pipelines.render_gitlab(["bandit", "ruff"], GITLAB_CI), st)


def no_earlier(_: str | None) -> None:
    return None


def test_provider_job_names_map_to_ci_jobs() -> None:
    p = github_plan()
    assert pipeline_check.job_key("github", "Leuchtfeuer tests: test (3.12)", p.ci) == "lf-test-test"
    assert pipeline_check.job_key("github", "Leuchtfeuer: Ruff", p.ci) == "lf-ruff"
    assert pipeline_check.job_key("github", "Leuchtfeuer: upload and quality gate", p.ci) == "leuchtfeuer"
    assert pipeline_check.job_key("github", "Something else", p.ci) == ""
    g = gitlab_plan()
    assert pipeline_check.job_key("gitlab", "leuchtfeuer:test:unit 1/2", g.ci) == "leuchtfeuer:test:unit"
    assert pipeline_check.job_key("gitlab", "deploy: [eu, us]", g.ci) == "deploy"
    assert pipeline_check.job_key("gitlab", "unit", g.ci) == ""  # hidden as .unit


def test_failed_copy_of_a_passing_github_test_job_is_restored() -> None:
    p = github_plan()
    asked: list[str | None] = []

    def earlier(workflow: str | None) -> tuple[str, list[dict[str, Any]]]:
        asked.append(workflow)
        return "https://github.com/o/r/actions/runs/1", [job("test (3.12)", "success"), job("test (3.13)", "success")]

    jobs = [
        job("Leuchtfeuer: Ruff", "success"),
        job("Leuchtfeuer tests: test (3.12)", "failure"),
        job("Leuchtfeuer tests: test (3.13)", "failure"),
        job("Leuchtfeuer: upload and quality gate", "success"),
    ]
    diagnosis = pipeline_check.diagnose(
        "github",
        jobs,
        ci_text=p.ci,
        tests=p.outcomes,
        workflows={".github/workflows/ci.yml": CI_YML},
        scan_received=True,
        before=earlier,
        ci_path=testjobs.LEUCHTFEUER_WORKFLOW,
    )
    assert asked == [".github/workflows/ci.yml"]  # the original's workflow, looked at once
    assert len(diagnosis) == 1  # one entry for both matrix jobs
    d = diagnosis[0]
    assert (d["job"], d["role"], d["cause"], d["fix"], d["before"]) == (
        "lf-test-test",
        "test",
        "leuchtfeuer",
        "restore_test",
        "passed",
    )
    assert d["original"] == "test" and d["file"] == ".github/workflows/ci.yml"
    assert d["detail"].startswith(
        "the copy of your job test with coverage and JUnit options fails, while the original passed"
    )

    files = {
        testjobs.LEUCHTFEUER_WORKFLOW: p.ci,
        ".github/workflows/ci.yml": p.files[".github/workflows/ci.yml"],
        ".leuchtfeuer.yml": CONFIG,
    }
    changed, problems = pipeline_check.apply_fixes(
        "github",
        files,
        pipeline_check.fixes_of(diagnosis),
        ci_path=testjobs.LEUCHTFEUER_WORKFLOW,
        config_path=".leuchtfeuer.yml",
    )
    assert problems == [] and set(changed) == {testjobs.LEUCHTFEUER_WORKFLOW, ".github/workflows/ci.yml"}
    assert changed[".github/workflows/ci.yml"] == CI_YML  # exactly as before, comments included
    doc = pipelines.load(changed[testjobs.LEUCHTFEUER_WORKFLOW])
    assert "lf-test-test" not in doc["jobs"] and "lf-ruff" in doc["jobs"]
    upload = doc["jobs"]["leuchtfeuer"]
    assert upload["needs"] == ["lf-ruff"]
    assert not any((s.get("with") or {}).get("pattern") == "lf-test-*" for s in upload["steps"])


def test_tests_that_failed_before_are_not_blamed_on_leuchtfeuer() -> None:
    p = github_plan()
    diagnosis = pipeline_check.diagnose(
        "github",
        [job("Leuchtfeuer tests: test (3.12)", "failure")],
        ci_text=p.ci,
        tests=p.outcomes,
        workflows={".github/workflows/ci.yml": CI_YML},
        scan_received=True,
        before=lambda _: ("https://github.com/o/r/actions/runs/1", [job("test (3.12)", "failure")]),
        ci_path=testjobs.LEUCHTFEUER_WORKFLOW,
    )
    assert diagnosis[0]["cause"] == "tests" and diagnosis[0]["fix"] == "" and diagnosis[0]["before"] == "failed"
    assert "failed before as well (https://github.com/o/r/actions/runs/1)" in diagnosis[0]["detail"]
    assert pipeline_check.fixes_of(diagnosis) == []


def test_gitlab_failed_copy_and_scan_get_fixed_own_jobs_are_left_alone() -> None:
    g = gitlab_plan()
    jobs = [
        job("leuchtfeuer:python", "failed"),  # Bandit alone in the Python job; the team removed allow_failure
        job("leuchtfeuer:ruff", "success"),
        job("leuchtfeuer:test:unit", "failed"),
        job("deploy", "failed"),
        job("leuchtfeuer", "success"),
    ]
    diagnosis = pipeline_check.diagnose(
        "gitlab",
        jobs,
        ci_text=g.ci,
        tests=g.outcomes,
        workflows={},
        scan_received=True,
        before=lambda wf: ("https://gl/p/3", [job("unit", "success"), job("deploy", "failed")]) if wf is None else None,
        ci_path=".gitlab-ci.yml",
    )
    by_job = {d["job"]: d for d in diagnosis}
    assert set(by_job) == {"leuchtfeuer:python", "leuchtfeuer:test:unit", "deploy"}
    assert by_job["leuchtfeuer:python"]["fix"] == "disable_scan" and by_job["leuchtfeuer:python"]["tool"] == "bandit"
    assert by_job["leuchtfeuer:test:unit"]["fix"] == "restore_test"
    assert by_job["leuchtfeuer:test:unit"]["original"] == "unit"
    assert by_job["deploy"]["cause"] == "own" and "failed before as well" in by_job["deploy"]["detail"]

    files = {".gitlab-ci.yml": g.ci, ".leuchtfeuer.yml": CONFIG}
    changed, problems = pipeline_check.apply_fixes(
        "gitlab", files, pipeline_check.fixes_of(diagnosis), ci_path=".gitlab-ci.yml", config_path=".leuchtfeuer.yml"
    )
    assert problems == []
    doc = yaml.safe_load(changed[".gitlab-ci.yml"])
    assert "unit" in doc and ".unit" not in doc and "leuchtfeuer:test:unit" not in doc
    assert "leuchtfeuer:python" not in doc and "leuchtfeuer:ruff" in doc
    assert list(doc).index("unit") < list(doc).index("deploy")  # back where it was
    assert doc["deploy"]["needs"] == ["unit", {"job": "leuchtfeuer", "artifacts": False, "optional": True}]
    assert doc["unit"] == yaml.safe_load(GITLAB_CI)["unit"]
    needs = [n["job"] for n in doc["leuchtfeuer"]["needs"]]
    assert needs == ["leuchtfeuer:ruff"]
    config = changed[".leuchtfeuer.yml"]
    assert "  bandit:  # Python · Security\n    enabled: false\n" in config
    assert "  ruff:  # Python · Lint\n    enabled: true   # keep\n" in config and config.startswith("# our config\n")


def test_shared_scan_job_is_explained_not_fixed() -> None:
    """A job several scanners share: which one failed is only in its log, so nothing is turned off."""
    ci = pipelines.render_github(["eslint", "tsc", "ruff"], "main")
    diagnosis = pipeline_check.diagnose(
        "github",
        [job("Leuchtfeuer: ESLint, TypeScript (tsc --noEmit)", "failure")],
        ci_text=ci,
        tests=[],
        workflows={},
        scan_received=True,
        before=no_earlier,
        ci_path=testjobs.LEUCHTFEUER_WORKFLOW,
    )
    assert len(diagnosis) == 1
    d = diagnosis[0]
    assert d["job"] == "lf-node" and d["role"] == "scan" and d["cause"] == "leuchtfeuer" and d["fix"] == ""
    assert "ESLint, TypeScript (tsc --noEmit)" in d["detail"] and "Failed steps" in d["detail"]
    assert pipeline_check.fixes_of(diagnosis) == []
    assert pipeline_check.tools_of("github", "lf-node", ci) == ["eslint", "tsc"]
    assert pipeline_check.tools_of("github", "lf-eslint", None) == ["eslint"]  # a pipeline from before grouping


def test_shared_scan_job_log_names_the_scans_to_turn_off() -> None:
    """With the job's log, only the scans its last line names are turned off; the others keep running."""
    ci = pipelines.render_github(["eslint", "tsc", "ruff"], "main")
    log = (
        "2026-11-20T10:00:00.0000000Z == eslint\n...\n"
        "2026-11-20T10:00:01.0000000Z Failed steps: tsc rm-rf (the other reports were written)\n"
    )
    diagnosis = pipeline_check.diagnose(
        "github",
        [job("Leuchtfeuer: ESLint, TypeScript (tsc --noEmit)", "failure")],
        ci_text=ci,
        tests=[],
        workflows={},
        scan_received=True,
        before=no_earlier,
        ci_path=testjobs.LEUCHTFEUER_WORKFLOW,
        logs=lambda j: log,
    )
    d = diagnosis[0]
    assert d["fix"] == "disable_scan" and d["tools"] == ["tsc"]  # an id not of this job is ignored
    assert d["detail"].startswith("TypeScript (tsc --noEmit) failed in this repository")
    fixes = pipeline_check.fixes_of(diagnosis)
    assert fixes[0]["tools"] == ["tsc"]
    files = {testjobs.LEUCHTFEUER_WORKFLOW: ci, ".leuchtfeuer.yml": "version: 1\ntools:\n  tsc:\n    enabled: true\n"}
    changed, problems = pipeline_check.apply_fixes(
        "github", files, fixes, ci_path=testjobs.LEUCHTFEUER_WORKFLOW, config_path=".leuchtfeuer.yml"
    )
    assert problems == []
    doc = yaml.safe_load(changed[testjobs.LEUCHTFEUER_WORKFLOW])
    node = doc["jobs"]["lf-node"]
    script = next(s for s in node["steps"] if "env" in s)["env"]["LF_SCRIPT"]
    assert node["name"] == "Leuchtfeuer: ESLint" and "$LF_REPORTS/eslint." in script and "tsc" not in script
    assert "lf-ruff" in doc["jobs"] or any("ruff" in k for k in doc["jobs"])
    assert "lf-node" in doc["jobs"]["leuchtfeuer"]["needs"]
    assert "  tsc:\n    enabled: false\n" in changed[".leuchtfeuer.yml"]
    # every scan of the job failed: the job goes
    all_failed = [{**fixes[0], "tools": ["eslint", "tsc"]}]
    changed, _ = pipeline_check.apply_fixes(
        "github", files, all_failed, ci_path=testjobs.LEUCHTFEUER_WORKFLOW, config_path=".leuchtfeuer.yml"
    )
    doc = yaml.safe_load(changed[testjobs.LEUCHTFEUER_WORKFLOW])
    assert "lf-node" not in doc["jobs"] and "lf-node" not in (doc["jobs"]["leuchtfeuer"].get("needs") or [])


def test_failed_steps_reads_only_the_last_summary() -> None:
    assert pipeline_check.failed_steps(None, ["a"]) == []
    assert pipeline_check.failed_steps("no summary here", ["a"]) == []
    log = "Failed steps: a (the other reports were written)\nretry\nFailed steps: b c (the other reports were written)"
    assert pipeline_check.failed_steps(log, ["a", "b", "c"]) == ["b", "c"]


def test_gitlab_shared_job_keeps_its_other_scans() -> None:
    ci = pipelines.render_gitlab(["eslint", "tsc"], None)
    fixes = [{"kind": "disable_scan", "job": "leuchtfeuer:node", "tools": ["eslint"]}]
    changed, problems = pipeline_check.apply_fixes(
        "gitlab",
        {".gitlab-ci.yml": ci, ".leuchtfeuer.yml": None},
        fixes,
        ci_path=".gitlab-ci.yml",
        config_path=".leuchtfeuer.yml",
    )
    doc = yaml.safe_load(changed[".gitlab-ci.yml"])
    script = "\n".join(doc["leuchtfeuer:node"]["script"])
    assert "$LF_REPORTS/tsc." in script and "eslint" not in script and problems == []


def test_upload_failure_tells_gate_from_setup() -> None:
    ci = pipelines.render_gitlab(["ruff"], None)
    args = {"ci_text": ci, "tests": [], "workflows": {}, "before": no_earlier, "ci_path": ".gitlab-ci.yml"}
    gate = pipeline_check.diagnose("gitlab", [job("leuchtfeuer", "failed")], scan_received=True, **args)
    assert gate[0]["cause"] == "gate"
    setup = pipeline_check.diagnose("gitlab", [job("leuchtfeuer", "failed")], scan_received=False, **args)
    assert setup[0]["cause"] == "upload" and setup[0]["fix"] == ""
    assert "leuchtfeuer doctor" in setup[0]["detail"]


def test_disable_tool_keeps_the_rest_of_the_config() -> None:
    assert pipeline_check.disable_tool(CONFIG, "mypy").endswith(
        "tools:\n  mypy:\n    enabled: false\n  bandit:  # Python · Security\n    enabled: true\n"
        "  ruff:  # Python · Lint\n    enabled: true   # keep\nreports:\n  coverage: []\n"
    )
    assert pipeline_check.disable_tool("version: 1\nignore: []\n", "ruff") == (
        "version: 1\ntools:\n  ruff:\n    enabled: false\nignore: []\n"
    )
    assert pipeline_check.disable_tool("version: 1\ntools:\n  ruff:\n    args: [-q]\n", "ruff") == (
        "version: 1\ntools:\n  ruff:\n    enabled: false\n    args: [-q]\n"
    )


def test_enable_github_job_restores_an_earlier_condition() -> None:
    text = (
        "on: push\njobs:\n  test:\n"
        "    if: ${{ false }}  # Leuchtfeuer: runs as lf-test-test in leuchtfeuer.yml"
        " (was: github.event_name == 'push')\n"
        "    runs-on: ubuntu-latest\n    steps: [{run: pytest}]\n"
    )
    out = pipeline_check.enable_github_job(text, "test", "lf-test-test")
    assert out is not None and "    if: github.event_name == 'push'\n" in out
    assert pipeline_check.enable_github_job(out, "test", "lf-test-test") is None  # not disabled (any more)
