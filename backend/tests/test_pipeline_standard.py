"""Does a repository still run the standard Leuchtfeuer pipeline?"""

from __future__ import annotations

import re
from typing import Any

import yaml

from app.core.catalog import load_catalog
from app.services import pipeline_standard, pipelines, testjobs
from tests.conftest import Api
from tests.test_testjobs import stack

TOOLS = ["bandit", "mypy", "ruff", "gitleaks"]
TEAM_CI = "stages: [build, test]\nbuild:\n  stage: build\n  script: [make]\n"
# `leuchtfeuer init` lists every tool, so the profile does not add any (repoconfig.render_config).
CONFIG = "version: 1\ntools:\n" + "".join(
    f"  {t['id']}:\n    enabled: {'true' if t['id'] in TOOLS else 'false'}\n" for t in load_catalog()["tools"]
)


def gitlab(tools: list[str] = TOOLS, existing: str = TEAM_CI) -> dict[str, Any]:
    return yaml.safe_load(pipelines.render_gitlab(tools, existing))


def check(doc: dict[str, Any] | str, kind: str = "gitlab", tools: list[str] = TOOLS) -> dict[str, Any]:
    text = doc if isinstance(doc, str) else yaml.safe_dump(doc, sort_keys=False)
    return pipeline_standard.compare(kind, text, tools)


def kinds(result: dict[str, Any]) -> list[tuple[str, str]]:
    return [(d["job"], d["kind"]) for d in result["differences"]]


def test_a_generated_pipeline_is_current_with_the_teams_settings() -> None:
    assert check(gitlab()) == {"state": "current", "differences": []}
    doc = gitlab()
    # settings a team may change on Leuchtfeuer jobs are kept by an update, so they are no difference
    doc["leuchtfeuer:ruff"]["tags"] = ["docker"]
    doc["leuchtfeuer:python"]["rules"] = [{"if": "$CI_COMMIT_BRANCH"}]
    doc["leuchtfeuer"]["timeout"] = "30m"
    doc["build"]["script"] = ["make all"]  # the team's own jobs are theirs
    assert check(doc)["state"] == "current"


def test_an_older_image_or_version_diverges() -> None:
    doc = gitlab()
    doc["leuchtfeuer:ruff"]["image"]["name"] = "ghcr.io/astral-sh/ruff:0.1.0-alpine"
    doc["leuchtfeuer:ruff"]["script"] = [line.replace("0.17.5", "0.1.0") for line in doc["leuchtfeuer:ruff"]["script"]]
    result = check(doc)
    assert result["state"] == "outdated"
    image = result["differences"][0]
    assert image["kind"] == "image" and image["job"] == "leuchtfeuer:ruff"
    assert image["expected"] == "ghcr.io/astral-sh/ruff:0.17.5-alpine"
    assert image["actual"] == "ghcr.io/astral-sh/ruff:0.1.0-alpine"

    doc = gitlab()
    doc["leuchtfeuer:python"]["script"] = [
        line for line in doc["leuchtfeuer:python"]["script"] if "mypy.version" not in line
    ]
    result = check(doc)
    assert result["state"] == "outdated"
    assert [(d["kind"], d["tools"], d["actual"]) for d in result["differences"]] == [
        ("version", ["mypy"], "no version line")
    ]


def test_an_older_version_line_diverges() -> None:
    """A version line that records the wrong output is no adaptation: the daily check proposes the generated one.
    Before it was grouped, ``/grype version && /grype db status -o json > grype.version`` recorded only the DB
    status, and the CLI read its schema version (6.1.10) as Grype's."""
    tools = [*TOOLS, "grype"]
    doc = gitlab(tools)
    assert check(doc, tools=tools)["state"] == "current"
    grype = next(t for t in load_catalog()["tools"] if t["id"] == "grype")
    line = pipelines.version_line(grype)
    assert line.startswith("{ /grype version && /grype db status -o json; } > ")
    doc["leuchtfeuer:grype"]["script"] = [
        f'{grype["ci"]["version"]} > "$LF_REPORTS/grype.version" 2>&1 || true' if s == line else s
        for s in doc["leuchtfeuer:grype"]["script"]
    ]
    result = check(doc, tools=tools)
    assert result["state"] == "outdated"
    assert [(d["job"], d["kind"], d["actual"]) for d in result["differences"]] == [
        ("leuchtfeuer:grype", "version", "an older version line")
    ]


def test_scripts_adapted_to_the_repository_are_fine() -> None:
    doc = gitlab()
    doc["leuchtfeuer:python"]["script"] = [
        line.replace("bandit -r .", "cd backend && bandit -r .") for line in doc["leuchtfeuer:python"]["script"]
    ]
    assert doc != gitlab()
    result = check(doc)
    assert result["state"] == "adapted"
    assert result["differences"] == [
        {"job": "leuchtfeuer:python", "kind": "adapted", "tools": ["bandit", "mypy"], "expected": "", "actual": ""}
    ]
    # ... but the upload job's script is not adapted: it downloads the CLI and enforces the gate
    doc["leuchtfeuer"]["script"] = doc["leuchtfeuer"]["script"][-1:]
    assert check(doc)["state"] == "outdated"
    assert ("leuchtfeuer", "script") in kinds(check(doc))


def test_settings_missing_and_unexpected_jobs() -> None:
    doc = gitlab()
    doc["leuchtfeuer:ruff"]["artifacts"]["expire_in"] = "1 day"
    result = check(doc)
    assert result["state"] == "outdated"
    assert result["differences"][0] == {
        "job": "leuchtfeuer:ruff",
        "kind": "settings",
        "tools": [],
        "expected": "artifacts",
        "actual": "",
    }
    # a pipeline from before the shared jobs (older generated pipelines): per-tool jobs instead of one per image
    old = gitlab(["ruff", "gitleaks"])
    old["leuchtfeuer:bandit"] = {"stage": "leuchtfeuer", "script": ["bandit -r ."]}
    result = check(old)
    assert ("leuchtfeuer:python", "missing") in kinds(result)
    assert ("leuchtfeuer:bandit", "unexpected") in kinds(result)
    assert next(d for d in result["differences"] if d["kind"] == "missing")["tools"] == ["bandit", "mypy"]
    assert check(TEAM_CI)["state"] == "missing"


def test_github_with_test_jobs_is_current() -> None:
    ci = "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n"
    st = stack(["pyproject.toml", "tests/test_a.py"], "github", {"pyproject.toml": "[project]\n"}, ci=ci)
    plan = testjobs.plan("github", pipelines.render_github(["ruff", "gitleaks"], "main"), st)
    workflow = testjobs.wire("github", plan.ci, plan.jobs)
    assert plan.jobs, "the plan copies the test job"
    assert check(workflow, "github", ["ruff", "gitleaks"])["state"] == "current"
    doc = pipelines.load(workflow)
    assert doc is not None
    doc["jobs"]["lf-ruff"]["steps"][0]["uses"] = "actions/checkout@v3"
    result = check(doc, "github", ["ruff", "gitleaks"])
    assert result["state"] == "outdated" and kinds(result) == [("lf-ruff", "settings")]


def test_a_leuchtfeuer_test_job_without_junit_reports_diverges() -> None:
    """A test job an older generator wrote (coverage only) makes the pipeline outdated; the proposal adds the
    JUnit options to it and leaves the rest of the job, and the team's own test jobs, as they are."""
    ci = "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n"
    st = stack(["pyproject.toml", "tests/test_a.py"], "github", {"pyproject.toml": "[project]\n"}, ci=ci)
    plan = testjobs.plan("github", pipelines.render_github(["ruff", "gitleaks"], "main"), st)
    current = testjobs.wire("github", plan.ci, plan.jobs)
    doc = pipelines.load(current)
    assert doc is not None
    step = next(s for s in doc["jobs"]["lf-test-test"]["steps"] if "pytest" in str(s.get("run")))
    step["run"] = re.sub(r' --junitxml="[^"]+"', "", step["run"])  # as an older generator wrote it
    old = yaml.safe_dump(doc, sort_keys=False)
    result = pipeline_standard.propose("github", old, ["ruff", "gitleaks"])
    assert result["state"] == "outdated" and kinds(result) == [("lf-test-test", "script")]
    assert result["differences"][0]["expected"] == "JUnit reports"
    new = pipelines.load(result["text"])
    assert new is not None
    run = next(s["run"] for s in new["jobs"]["lf-test-test"]["steps"] if "pytest" in str(s.get("run")))
    assert '--junitxml="$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/junit/junit-1.xml"' in run
    assert check(result["text"], "github", ["ruff", "gitleaks"])["state"] == "current"


def test_the_standard_changes_with_the_catalog() -> None:
    assert len(pipeline_standard.standard()) == 16
    assert pipeline_standard.standard() == pipeline_standard.standard()


def test_the_proposal_regenerates_what_differs_and_keeps_adapted_jobs() -> None:
    doc = gitlab()
    # the team adapted the Python scans to a monorepo; ruff runs an older image
    doc["leuchtfeuer:python"]["script"] = [
        line.replace("bandit -r .", "cd backend && bandit -r .") for line in doc["leuchtfeuer:python"]["script"]
    ]
    doc["leuchtfeuer:ruff"]["image"]["name"] = "ghcr.io/astral-sh/ruff:0.1.0-alpine"
    doc["leuchtfeuer:ruff"]["tags"] = ["docker"]
    text = yaml.safe_dump(doc, sort_keys=False)
    p = pipeline_standard.propose("gitlab", text, TOOLS)
    assert p["state"] == "outdated" and p["kept"] == ["leuchtfeuer:python"] and p["replaced"] == []
    new = yaml.safe_load(p["text"])
    assert new["leuchtfeuer:ruff"]["image"]["name"] == "ghcr.io/astral-sh/ruff:0.17.5-alpine"
    assert new["leuchtfeuer:ruff"]["tags"] == ["docker"]  # the team's settings stay
    assert new["leuchtfeuer:python"] == doc["leuchtfeuer:python"]  # adapted, kept as it is
    assert new["build"] == doc["build"]
    # the proposal is what the standard is: checked again, only the adapted job remains
    assert pipeline_standard.compare("gitlab", p["text"], TOOLS)["state"] == "adapted"

    # an adapted job that is also outdated is regenerated, and the reviewer is told
    doc["leuchtfeuer:python"]["image"]["name"] = "python:3.11-slim"
    outdated = yaml.safe_dump(doc, sort_keys=False)
    p = pipeline_standard.propose("gitlab", outdated, TOOLS)
    assert p["replaced"] == ["leuchtfeuer:python"] and p["kept"] == []
    diff = pipeline_standard.unified_diff(".gitlab-ci.yml", outdated, p["text"])
    assert (
        diff.startswith("--- a/.gitlab-ci.yml\n+++ b/.gitlab-ci.yml\n") and "+    name: python:3.12-slim-trixie" in diff
    )

    assert pipeline_standard.propose("gitlab", pipelines.render_gitlab(TOOLS, TEAM_CI), TOOLS)["text"] is None
    # no CI file: the whole pipeline is proposed
    assert yaml.safe_load(pipeline_standard.propose("gitlab", None, TOOLS)["text"])["leuchtfeuer"]


def _before_caches(kind: str, doc: dict[str, Any]) -> dict[str, Any]:
    """A pipeline generated before the tool caches: no cache settings, steps or export lines."""
    jobs = doc["jobs"] if kind == "github" else doc
    for name, job in jobs.items():
        if not pipelines.is_leuchtfeuer_job(kind, name) or not isinstance(job, dict):
            continue
        job.pop("cache", None)
        job.pop("interruptible", None)
        if kind == "gitlab":
            job["script"] = [line for line in job["script"] if not line.startswith(f"mkdir -p {pipelines.CACHE_DIR}")]
            continue
        job["steps"] = [s for s in job["steps"] if not str(s.get("uses", "")).startswith("actions/cache/")]
        for s in job["steps"]:
            if "LF_SCRIPT" in (s.get("env") or {}):
                lines = s["env"]["LF_SCRIPT"].split("\n")
                s["env"]["LF_SCRIPT"] = "\n".join(
                    line for line in lines if not line.startswith(f"mkdir -p {pipelines.CACHE_DIR}")
                )
    return doc


def test_caches_are_added_without_undoing_adapted_commands() -> None:
    standard = gitlab()
    doc = _before_caches("gitlab", gitlab())
    doc["leuchtfeuer:python"]["script"] = [
        line.replace("bandit -r .", "cd backend && bandit -r .") for line in doc["leuchtfeuer:python"]["script"]
    ]
    assert "cache" in standard["leuchtfeuer:python"], "the Python job has a tool cache"
    p = pipeline_standard.propose("gitlab", yaml.safe_dump(doc, sort_keys=False), TOOLS)
    assert p["state"] == "outdated" and ("leuchtfeuer:python", "settings") in kinds(p)
    assert p["carried"] == ["leuchtfeuer:python"] and p["replaced"] == []
    py = yaml.safe_load(p["text"])["leuchtfeuer:python"]
    assert py["cache"] == standard["leuchtfeuer:python"]["cache"] and py["rules"] == pipelines.GITLAB_RULES
    assert py["script"][1] == standard["leuchtfeuer:python"]["script"][1]  # the cache setup
    assert py["script"][1].startswith(f"mkdir -p {pipelines.CACHE_DIR} && export ")
    assert any("cd backend && bandit -r ." in line for line in py["script"])  # the adaptation stays
    assert pipeline_standard.compare("gitlab", p["text"], TOOLS)["state"] == "adapted"


def test_github_caches_are_added_without_undoing_adapted_commands() -> None:
    tools = ["bandit", "mypy", "gitleaks"]
    standard = pipelines.load(pipelines.render_github(tools, "main"))
    assert standard is not None
    doc = _before_caches("github", pipelines.load(pipelines.render_github(tools, "main")) or {})
    run = doc["jobs"]["lf-python"]["steps"][1]
    run["env"]["LF_SCRIPT"] = run["env"]["LF_SCRIPT"].replace("bandit -r .", "cd backend && bandit -r .")
    text = pipelines.GITHUB_HEADER + pipelines.dump(doc)
    p = pipeline_standard.propose("github", text, tools)
    assert p["state"] == "outdated" and p["carried"] == ["lf-python"] and p["replaced"] == []
    new = pipelines.load(p["text"])
    assert new is not None
    steps = new["jobs"]["lf-python"]["steps"]
    assert [s.get("uses", "run") for s in steps] == [
        s.get("uses", "run") for s in standard["jobs"]["lf-python"]["steps"]
    ]  # restore and save steps added
    script = next(s for s in steps if "env" in s)["env"]["LF_SCRIPT"]
    assert "cd backend && bandit -r ." in script and f"mkdir -p {pipelines.CACHE_DIR} && export " in script
    assert pipeline_standard.compare("github", p["text"], tools)["state"] == "adapted"


def _upload(admin: Api, token: str, ci: str | None, config: str | None = CONFIG) -> Any:
    return admin.post(
        "/api/v1/ci/pipeline-check",
        json={"system": "gitlab", "ci_content": ci, "config_content": config, "languages": ["python"]},
        headers={"Authorization": f"Bearer {token}"},
    )


def test_an_uploaded_ci_file_is_compared_and_stored(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project_id, repo_id = repo_with_token["project"]["id"], repo_with_token["repo"]["id"]
    token = repo_with_token["token"]
    assert admin.get(f"/api/v1/repositories/{repo_id}").json()["pipeline_check"] is None

    r = _upload(admin, token, pipelines.render_gitlab(TOOLS, TEAM_CI))
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "current" and r.json()["diff"] == ""
    repo = admin.get(f"/api/v1/repositories/{repo_id}").json()
    assert repo["pipeline_check"]["state"] == "current" and repo["pipeline_check"]["ci_path"] == ".gitlab-ci.yml"
    assert repo["languages"] == {"python": 1}
    assert admin.get(f"/api/v1/projects/{project_id}").json()["pipeline_diverged_count"] == 0

    # the catalog moved on (here: the file has an older ruff image)
    doc = yaml.safe_load(pipelines.render_gitlab(TOOLS, TEAM_CI))
    doc["leuchtfeuer:ruff"]["image"]["name"] = "ghcr.io/astral-sh/ruff:0.1.0-alpine"
    out = _upload(admin, token, yaml.safe_dump(doc)).json()
    assert out["state"] == "outdated"
    assert [d["kind"] for d in out["differences"]] == ["image", "version"]  # ruff pins its version in the tag only
    assert "+    name: ghcr.io/astral-sh/ruff:0.17.5-alpine" in out["diff"]
    assert admin.get("/api/v1/projects").json()[0]["pipeline_diverged_count"] == 1
    audit = admin.get("/api/v1/admin/audit", params={"action": "repository.pipeline_checked"}).json()
    assert audit["items"][0]["object_id"] == repo_id and audit["items"][0]["token_name"].startswith("ci:")

    # no CI file at all
    assert _upload(admin, token, None).json()["state"] == "missing"
    # no valid .leuchtfeuer.yml: the scans are unknown
    unknown = _upload(admin, token, pipelines.render_gitlab(TOOLS, TEAM_CI), config="tools: [").json()
    assert unknown["state"] == "unknown" and ".leuchtfeuer.yml" in unknown["error"]


def test_only_ci_tokens_upload_a_ci_file(admin: Api) -> None:
    r = admin.post("/api/v1/ci/pipeline-check", json={"system": "gitlab", "ci_content": "", "config_content": CONFIG})
    assert r.status_code == 401
