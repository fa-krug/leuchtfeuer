"""`POST /repositories/{id}/pipeline` (what `leuchtfeuer init` writes) and finding a repository by its path."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.services import agentskill, pipelines
from tests.conftest import Api, add_repository, named_token

STACK = {
    "languages": {"python": 12, "dockerfile": 1},
    "markers": ["pyproject.toml", "Dockerfile"],
    "tools": ["ruff"],
    "stats": {"files": 13, "loc": 900},
}
TEAM_FILE = """# Our pipeline: build, then deploy.
stages: [build, deploy]

build:
  stage: build
  script: [make]  # keep this comment

deploy:
  stage: deploy
  needs: [build]
  script: [./deploy.sh]
"""


def _project(admin: Api, provider: str) -> dict[str, Any]:
    p = admin.post("/api/v1/projects", json={"name": f"shop-{provider}", "owner": "team"}).json()
    return add_repository(admin, p["id"], "team/shop", provider=provider)


CONTRACTS = Path(__file__).resolve().parents[2] / "contracts"
SKILL_PATHS = {".claude/skills/leuchtfeuer/SKILL.md", ".agents/skills/leuchtfeuer/SKILL.md"}


def test_github_gets_a_complete_workflow_the_config_and_the_hook(admin: Api) -> None:
    repo = _project(admin, "github")
    r = admin.post(f"/api/v1/repositories/{repo['id']}/pipeline", json={"ci": "github", "stack": STACK})
    assert r.status_code == 200, r.text
    out = r.json()
    files = {f["path"]: f["content"] for f in out["files"]}
    assert set(files) == {".github/workflows/leuchtfeuer.yml", ".githooks/pre-commit"} | SKILL_PATHS
    wf = pipelines.load(files[".github/workflows/leuchtfeuer.yml"])
    assert wf is not None
    assert wf["on"]["schedule"] == [{"cron": pipelines.schedule_cron(repo["id"])}]
    assert wf["permissions"] == {"contents": "read", "actions": "read"}
    assert {"lf-python", "leuchtfeuer", "lf-report-failure"} <= set(wf["jobs"])
    assert "lf-dast" not in wf["jobs"]  # a fresh config names no staging target
    assert "ruff:" in out["config"] and "version: 1" in out["config"]
    assert "leuchtfeuer-hook" in files[".githooks/pre-commit"]
    # the detected languages are stored on the repository
    assert admin.get(f"/api/v1/repositories/{repo['id']}").json()["languages"] == STACK["languages"]


def test_the_agent_skill_goes_to_both_paths_unless_the_profile_turns_it_off(admin: Api) -> None:
    repo = _project(admin, "gitlab")
    url = f"/api/v1/repositories/{repo['id']}/pipeline"
    skill = (CONTRACTS / "agent-skill.md").read_text(encoding="utf-8")
    assert set(agentskill.SKILL_PATHS) == SKILL_PATHS and agentskill.render() == skill
    files = {f["path"]: f["content"] for f in admin.post(url, json={"ci": "gitlab", "stack": STACK}).json()["files"]}
    assert {p: files.get(p) for p in SKILL_PATHS} == {p: skill for p in SKILL_PATHS}
    assert "generated-by: leuchtfeuer init" in skill

    override = {"developer_hooks": {"agent_skill": False}}
    r = admin.put(f"/api/v1/projects/{repo['project_id']}/profile", json={"override": override})
    assert r.status_code == 200, r.text
    paths = {f["path"] for f in admin.post(url, json={"ci": "gitlab", "stack": STACK}).json()["files"]}
    assert paths == {".gitlab-ci.yml", ".githooks/pre-commit"}
    # The hook and the skill are switched separately.
    override = {"developer_hooks": {"agent_skill": True, "pre_commit_hook": False}}
    assert admin.put(f"/api/v1/projects/{repo['project_id']}/profile", json={"override": override}).is_success
    paths = {f["path"] for f in admin.post(url, json={"ci": "gitlab", "stack": STACK}).json()["files"]}
    assert paths == {".gitlab-ci.yml"} | SKILL_PATHS


def test_gitlab_merges_into_the_teams_file_and_keeps_its_layout(admin: Api) -> None:
    repo = _project(admin, "gitlab")
    body = {"ci": "gitlab", "stack": STACK, "current": {"path": ".gitlab-ci.yml", "content": TEAM_FILE}}
    out = admin.post(f"/api/v1/repositories/{repo['id']}/pipeline", json=body).json()
    text = next(f["content"] for f in out["files"] if f["path"] == ".gitlab-ci.yml")
    assert text.startswith("# Our pipeline: build, then deploy.\n")
    assert "  script: [make]  # keep this comment\n" in text
    doc = yaml.safe_load(text)
    assert doc["stages"] == ["build", "leuchtfeuer", "deploy"]  # the gate stops the deploy
    assert doc["deploy"]["needs"] == ["build", {"job": "leuchtfeuer", "artifacts": False, "optional": True}]
    assert doc["leuchtfeuer:report-failure"]["stage"] == ".post"
    assert out["warnings"] == []


def test_the_repository_config_with_a_staging_target_adds_the_dast_job(admin: Api) -> None:
    repo = _project(admin, "github")
    url = f"/api/v1/repositories/{repo['id']}/pipeline"
    config = "version: 1\ndast:\n  target: https://staging.example.com\n"
    out = admin.post(url, json={"ci": "github", "stack": STACK, "config": config}).json()
    wf = pipelines.load(next(f["content"] for f in out["files"] if f["path"].endswith("leuchtfeuer.yml")))
    assert wf is not None and "lf-dast" in wf["jobs"]
    gl = admin.post(url, json={"ci": "gitlab", "stack": STACK, "config": config}).json()
    gl_text = next(f["content"] for f in gl["files"] if f["path"] == ".gitlab-ci.yml")
    assert "leuchtfeuer:dast" in yaml.safe_load(gl_text)
    # Without a target, or with a config that is not valid, there is no DAST job (the latter with a warning).
    plain = admin.post(url, json={"ci": "gitlab", "stack": STACK, "config": "version: 1\n"}).json()
    assert "leuchtfeuer:dast" not in plain["files"][0]["content"] and plain["warnings"] == []
    bad = admin.post(url, json={"ci": "gitlab", "stack": STACK, "config": "version: 1\ndast: {modes: [x]}\n"}).json()
    assert "leuchtfeuer:dast" not in bad["files"][0]["content"]
    assert any(".leuchtfeuer.yml is not valid" in w for w in bad["warnings"])


def test_a_ci_file_that_is_no_mapping_is_refused_not_replaced(admin: Api) -> None:
    repo = _project(admin, "gitlab")
    for content in ("- just\n- a list\n", "stages: [build\n"):
        body = {"ci": "gitlab", "stack": STACK, "current": {"path": ".gitlab-ci.yml", "content": content}}
        r = admin.post(f"/api/v1/repositories/{repo['id']}/pipeline", json=body)
        assert r.status_code == 409, r.text
        assert r.json()["code"] == "ci_file_unreadable" and "existing CI file" in r.json()["detail"]


def test_generating_needs_scope_write(admin: Api) -> None:
    repo = _project(admin, "github")
    reader = admin.as_token(named_token(admin, "reader", ["read"]))
    r = reader.post(f"/api/v1/repositories/{repo['id']}/pipeline", json={"ci": "github", "stack": STACK})
    assert r.status_code == 403
    writer = admin.as_token(named_token(admin, "writer", ["write"]))
    assert writer.post(f"/api/v1/repositories/{repo['id']}/pipeline", json={"ci": "github", "stack": STACK}).is_success


def test_find_a_repository_by_its_provider_path(admin: Api) -> None:
    repo = _project(admin, "gitlab")
    found = admin.get("/api/v1/repositories", params={"path": "Team/Shop/"}).json()
    assert [r["id"] for r in found] == [repo["id"]]
    assert admin.get("/api/v1/repositories", params={"path": "team/shop", "provider": "github"}).json() == []
    assert admin.get("/api/v1/repositories", params={"path": "team/other"}).json() == []


def test_existing_test_jobs_reach_the_regenerated_upload_job(admin: Api) -> None:
    """`leuchtfeuer init` sends no test detection: the Leuchtfeuer test jobs already in the workflow (here one in a
    project directory of a monorepo) still feed the regenerated upload job, which needs them and downloads their
    `lf-test-*` artifacts, and the proposed `.leuchtfeuer.yml` reads their reports."""
    repo = _project(admin, "github")
    doc = pipelines.load(pipelines.render_github(["ruff"], "main"))
    assert doc is not None
    test_job = {
        "name": "Leuchtfeuer tests: Typecheck & Test",
        "runs-on": "ubuntu-latest",
        "defaults": {"run": {"working-directory": "server"}},
        "env": {"LF_TEST_ID": "test"},
        "steps": [
            {"run": "npm ci && npm run test -- --coverage.enabled --coverage.reporter=lcov"},
            {
                "run": 'mkdir -p "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/lcov" && cp coverage/lcov.info '
                '"$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/lcov/js-1-1.info"'
            },
            {"uses": "actions/upload-artifact@v4", "with": {"name": "lf-test-test", "path": ".leuchtfeuer/tests"}},
        ],
    }
    doc["jobs"] = {"lf-test-test": test_job, **doc["jobs"]}
    doc["jobs"]["leuchtfeuer"]["needs"] = [*doc["jobs"]["leuchtfeuer"]["needs"], "lf-test-test"]
    current = {"path": ".github/workflows/leuchtfeuer.yml", "content": pipelines.dump(doc)}
    out = admin.post(
        f"/api/v1/repositories/{repo['id']}/pipeline", json={"ci": "github", "stack": STACK, "current": current}
    ).json()
    wf = pipelines.load(next(f["content"] for f in out["files"] if f["path"] == current["path"]))
    assert wf is not None
    up = wf["jobs"]["leuchtfeuer"]
    assert "lf-test-test" in up["needs"]
    download = [s for s in up["steps"] if (s.get("with") or {}).get("pattern") == "lf-test-*"]
    assert download and download[0]["with"]["path"] == ".leuchtfeuer/tests"
    assert ".leuchtfeuer/tests/*/lcov/*.info" in out["config"]
