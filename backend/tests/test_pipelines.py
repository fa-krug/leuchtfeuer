"""The generated pipelines: trigger, daily checks, DAST and failure jobs, mirrors, safe merge and ownership."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

from app.core import yamlsafe
from app.services import pipeline_standard, pipelines

TOOLS = ["ruff", "grype", "syft", "opengrep", "gitleaks"]


def test_github_workflow_runs_daily_and_reports_failures() -> None:
    wf = pipelines.load(pipelines.render_github(TOOLS, "main", schedule_key="repo-1"))
    assert wf is not None
    assert wf["on"]["schedule"] == [{"cron": pipelines.schedule_cron("repo-1")}]
    assert set(wf["on"]) == {"push", "pull_request", "schedule", "workflow_dispatch"}
    assert wf["permissions"] == {"contents": "read", "actions": "read"}
    assert wf["env"]["LEUCHTFEUER_TRIGGER"] == pipelines.GITHUB_TRIGGER
    # A manual run counts as the scheduled one (daily checks included), so it can be tried at any time.
    assert "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && 'schedule'" in (
        pipelines.GITHUB_TRIGGER
    )
    upload = wf["jobs"]["leuchtfeuer"]["steps"][2]["run"]
    assert '--trigger "$LEUCHTFEUER_TRIGGER"' in upload
    assert 'if [ "$LEUCHTFEUER_TRIGGER" = schedule ]; then .leuchtfeuer/bin/leuchtfeuer daily' in upload
    failure = wf["jobs"]["lf-report-failure"]
    assert failure["if"] == "failure()" and failure["needs"] == ["leuchtfeuer"]
    assert "leuchtfeuer report-failure" in failure["steps"][1]["run"]
    assert failure["steps"][1]["env"] == {"GITHUB_TOKEN": "${{ github.token }}"}
    # the step jobs pass the trigger into their container; Grype writes the daily matches on the schedule
    grype = next(s for s in wf["jobs"]["lf-grype"]["steps"] if "run" in s)
    assert "-e LEUCHTFEUER_TRIGGER" in grype["run"]
    assert '/grype dir:. -o json --file "$LF_REPORTS/daily/grype.json"' in grype["env"]["LF_SCRIPT"]
    assert "lf-dast" not in wf["jobs"]


def test_schedule_cron_is_stable_and_spread() -> None:
    """The CLI derives the GitLab schedule with the same formula (first 4 bytes of sha256(repo id))."""
    assert pipelines.schedule_cron("0b9c3d2e-0000-4000-8000-00000000abcd") == pipelines.schedule_cron(
        "0b9c3d2e-0000-4000-8000-00000000abcd"
    )
    crons = {pipelines.schedule_cron(str(i)) for i in range(50)}
    assert len(crons) > 30
    for cron in crons:
        minute, hour, *rest = cron.split()
        assert 0 <= int(minute) < 60 and 2 <= int(hour) <= 5 and rest == ["*", "*", "*"]


def test_dast_job_only_with_a_target() -> None:
    gh = pipelines.load(pipelines.render_github(TOOLS, "main", dast=True))
    assert gh is not None
    dast = gh["jobs"]["lf-dast"]
    assert dast["if"] == "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
    run = dast["steps"][1]["run"]
    assert "--user 1000 " in run and run.endswith(f"{pipelines.DAST_IMAGE}:{pipelines.__version__} dast run")
    assert "LF_DAST_" in run  # the test users' credentials pass through
    assert gh["jobs"]["lf-report-failure"]["needs"] == ["leuchtfeuer", "lf-dast"]
    gl = yaml.safe_load(pipelines.render_gitlab(TOOLS, None, dast=True))
    job = gl["leuchtfeuer:dast"]
    assert job["image"] == {"name": f"{pipelines.DAST_IMAGE}:{pipelines.__version__}", "entrypoint": [""]}
    assert job["script"] == ["leuchtfeuer dast run"] and job["rules"] == pipelines.GITLAB_SCHEDULE_RULES
    assert "leuchtfeuer:dast" not in yaml.safe_load(pipelines.render_gitlab(TOOLS, None))


def test_gitlab_jobs_follow_the_schedule_and_report_failures() -> None:
    doc = yaml.safe_load(pipelines.render_gitlab(TOOLS, None))
    assert {"if": "$CI_PIPELINE_SOURCE == 'schedule'", "interruptible": False} in doc["leuchtfeuer"]["rules"]
    assert pipelines.TRIGGER in doc["leuchtfeuer"]["script"]
    failure = doc["leuchtfeuer:report-failure"]
    assert failure["stage"] == ".post" and failure["dependencies"] == []
    assert all(rule["when"] == "on_failure" for rule in failure["rules"])
    assert failure["script"][-1] == ".leuchtfeuer/bin/leuchtfeuer report-failure"


@pytest.mark.parametrize(
    ("source", "preset", "expected"),
    [
        ("schedule", "", "schedule"),
        ("merge_request_event", "", "merge_request"),
        ("push", "", "push"),
        ("web", "schedule", "schedule"),  # a schedule's variable wins
    ],
)
def test_trigger_line(source: str, preset: str, expected: str) -> None:
    env = {"PATH": "/usr/bin:/bin", "CI_PIPELINE_SOURCE": source}
    if preset:
        env["LEUCHTFEUER_TRIGGER"] = preset
    done = subprocess.run(
        ["/bin/sh", "-ec", pipelines.TRIGGER + '; echo "$LEUCHTFEUER_TRIGGER"'], env=env, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == expected


def _stub(bin_dir: Path, name: str, body: str) -> None:
    (bin_dir / name).write_text("#!/bin/sh\n" + body)
    (bin_dir / name).chmod(0o755)


@pytest.mark.parametrize(("trigger", "gate_rc"), [("schedule", 1), ("push", 0)])
def test_upload_script_runs_the_daily_checks_after_a_failed_gate(tmp_path: Path, trigger: str, gate_rc: int) -> None:
    """The CLI is checked against the server's SHA256SUMS; on the schedule `daily` runs even after a failed gate,
    and the job fails when either failed."""
    import hashlib

    cli = f'#!/bin/sh\necho "$@" >> "$CALLS"\n[ "$1" = run ] && exit {gate_rc}\nexit 0\n'
    digest = hashlib.sha256(cli.encode()).hexdigest()
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    _stub(stubs, "uname", "echo x86_64\n")
    _stub(stubs, "git", "exit 0\n")
    _stub(stubs, "sha256sum", 'exec shasum -a 256 "$@"\n')  # busybox has sha256sum, macOS shasum
    _stub(
        stubs,
        "wget",
        'case "$*" in\n'
        f'  *SHA256SUMS*) printf "%s  linux-amd64/leuchtfeuer\\n" {digest} ;;\n'
        f"  *) cat > \"$3\" <<'EOF'\n{cli}EOF\n;;\nesac\n",
    )
    work = tmp_path / "work"
    work.mkdir()
    calls = tmp_path / "calls"
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "CALLS": str(calls),
        "LEUCHTFEUER_URL": "https://lf.example.test",
        "LEUCHTFEUER_TRIGGER": trigger,
    }
    script = "\n".join(pipelines.upload_script())
    done = subprocess.run(["/bin/sh", "-ec", script], cwd=work, env=env, capture_output=True, text=True)
    assert done.returncode == gate_rc, done.stderr
    lines = calls.read_text().splitlines()
    assert lines[0] == f"run --reports-dir .leuchtfeuer/reports --trigger {trigger}"
    assert lines[1:] == (["daily --reports-dir .leuchtfeuer/reports"] if trigger == "schedule" else [])

    # A download that does not match the checksums never runs.
    _stub(
        stubs, "wget", 'case "$*" in *SHA256SUMS*) echo "0000  linux-amd64/leuchtfeuer" ;; *) echo bad > "$3" ;; esac\n'
    )
    calls.unlink()
    bad = subprocess.run(["/bin/sh", "-ec", script], cwd=work, env=env, capture_output=True, text=True)
    assert bad.returncode == 1 and "SHA256SUMS" in bad.stderr and not calls.exists()


def test_mirrors() -> None:
    assert pipelines.mirror_image("node:24-alpine", "reg.internal/m") == "reg.internal/m/library/node:24-alpine"
    assert pipelines.mirror_image("anchore/grype:v1", "reg.internal/m/") == "reg.internal/m/anchore/grype:v1"
    assert pipelines.mirror_image("ghcr.io/a/b:1", "reg.internal") == "reg.internal/ghcr.io/a/b:1"
    assert pipelines.mirror_image("reg.internal/x:1", "reg.internal") == "reg.internal/x:1"
    assert pipelines.mirror_image("node:24", "") == "node:24"
    line = "curl -o x https://github.com/opengrep/opengrep/releases/download/v1/og"
    assert pipelines.mirror_download(line, "https://nexus.internal/gh") == (
        "curl -o x https://nexus.internal/gh/opengrep/opengrep/releases/download/v1/og"
    )
    options = pipelines.PipelineOptions(image_mirror="reg.internal", download_mirror="https://nexus.internal/gh")
    doc = yaml.safe_load(pipelines.render_gitlab(["ruff", "opengrep"], None, options, dast=True))
    assert all(
        job["image"]["name"].startswith("reg.internal/")
        for name, job in doc.items()
        if isinstance(job, dict) and "image" in job
    )
    assert "https://nexus.internal/gh/opengrep/" in "\n".join(doc["leuchtfeuer:opengrep"]["script"])
    assert "https://github.com/" not in "\n".join(doc["leuchtfeuer:opengrep"]["script"])
    gh = pipelines.render_github(["ruff"], "main", None, options, dast=True)
    assert "reg.internal/ghcr.io/astral-sh/ruff:" in gh and "reg.internal/ghcr.io/fa-krug/leuchtfeuer/dast:" in gh


def test_mirror_settings_are_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import Settings

    ok = Settings(LEUCHTFEUER_IMAGE_MIRROR="reg.internal:5000/m/", LEUCHTFEUER_DOWNLOAD_MIRROR="https://n.internal/gh")
    assert ok.image_mirror == "reg.internal:5000/m" and ok.download_mirror == "https://n.internal/gh"
    for bad in ({"LEUCHTFEUER_IMAGE_MIRROR": "reg; rm -rf /"}, {"LEUCHTFEUER_DOWNLOAD_MIRROR": "http://plain"}):
        with pytest.raises(ValueError, match="MIRROR"):
            Settings(**bad)  # type: ignore[arg-type]


def test_existing_ci_file_that_is_no_mapping_raises() -> None:
    for text in ("- a\n- b\n", "key: [unclosed\n", "plain text"):
        with pytest.raises(pipelines.CiFileError):
            pipelines.render_gitlab(["ruff"], text)
    with pytest.raises(pipelines.CiFileError):
        pipelines.render_github(["ruff"], "main", "- not a workflow\n")
    assert pipelines.render_gitlab(["ruff"], "# only a comment\n").startswith(pipelines.GITLAB_HEADER)


def test_merge_keeps_layout_references_and_line_ends() -> None:
    team = (
        "# Team file\r\n"
        "stages: [test]\r\n"
        "\r\n"
        ".defaults:\r\n"
        "  script: [setup]\r\n"
        "\r\n"
        "unit:  # unit tests\r\n"
        "  stage: test\r\n"
        "  script:\r\n"
        "    - !reference [.defaults, script]\r\n"
        "    - pytest\r\n"
    )
    out = pipelines.render_gitlab(["ruff"], team)
    assert "\r\n" in out and "\n" not in out.replace("\r\n", "")
    assert out.startswith("# Team file\r\n") and "unit:  # unit tests\r\n" in out
    assert "!reference [.defaults, script]" in out
    assert pipelines.GITLAB_HEADER.split("\n")[0] in out
    doc = pipelines.load(out)
    assert doc is not None and isinstance(doc["unit"]["script"][0], pipelines.Reference)
    # regenerating changes nothing, and no team job counts as changed
    assert pipelines.render_gitlab(["ruff"], out) == out
    assert pipelines.foreign_changes("gitlab", out, team) == []


def test_ownership_and_foreign_changes() -> None:
    assert pipelines.is_leuchtfeuer_job("gitlab", "leuchtfeuer:ruff")
    assert pipelines.is_leuchtfeuer_job("gitlab", "leuchtfeuer:dast")
    assert pipelines.is_leuchtfeuer_job("github", "lf-report-failure")
    assert not pipelines.is_leuchtfeuer_job("gitlab", "leuchtfeuer:test:unit")
    assert not pipelines.is_leuchtfeuer_job("gitlab", "leuchtfeuer:my-own")
    assert pipelines.is_reserved_name("gitlab", "leuchtfeuer:my-own")
    team = "stages: [test]\nleuchtfeuer:my-own:\n  script: [x]\nunit:\n  script: [pytest]\n"
    generated = pipelines.render_gitlab(["ruff"], team)
    doc = pipelines.load(generated)
    assert doc is not None and doc["leuchtfeuer:my-own"] == {"script": ["x"]}  # a team job under the prefix stays
    dropped = generated.replace("leuchtfeuer:my-own:\n  script: [x]\n", "")
    assert pipelines.foreign_changes("gitlab", dropped, team) == ["leuchtfeuer:my-own"]
    assert pipelines.foreign_changes("gitlab", "- no", team) == [pipelines.CANDIDATE_UNREADABLE]


def test_place_stage_before_the_deploy_stages() -> None:
    stages = ["build", "test", "release-prod", "cleanup"]
    pipelines.place_stage(stages, pipelines.deploy_stages(stages))
    assert stages == ["build", "test", "leuchtfeuer", "release-prod", "cleanup"]
    late = ["build", "deploy", "leuchtfeuer"]
    pipelines.place_stage(late, pipelines.deploy_stages(late))
    assert late == ["build", "leuchtfeuer", "deploy"]
    plain = ["build", "test"]
    pipelines.place_stage(plain, pipelines.deploy_stages(plain))
    assert plain == ["build", "test", "leuchtfeuer"]


def test_github_merge_adds_the_schedule_to_old_triggers() -> None:
    old = (
        "name: Leuchtfeuer\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]  # only main\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  mine:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps: [{run: make}]\n"
    )
    out = pipelines.render_github(["ruff"], "main", old, schedule_key="r")
    wf = pipelines.load(out)
    assert wf is not None
    assert wf["on"]["push"] == {"branches": ["main"]} and wf["on"]["schedule"] == [
        {"cron": pipelines.schedule_cron("r")}
    ]
    assert wf["permissions"] == {"contents": "read", "actions": "read"}
    assert wf["jobs"]["mine"] == {"runs-on": "ubuntu-latest", "steps": [{"run": "make"}]}
    assert pipelines.render_github(["ruff"], "main", out, schedule_key="r") == out


def test_yaml_bombs_are_refused() -> None:
    bomb = 'a: &a ["x","x","x","x","x","x","x","x","x"]\n'
    prev = "a"
    for i in range(1, 10):
        name = chr(ord("a") + i)
        bomb += f"{name}: &{name} [" + ",".join([f"*{prev}"] * 9) + "]\n"
        prev = name
    with pytest.raises(yamlsafe.UnsafeYaml):
        yamlsafe.load(bomb)
    with pytest.raises(pipelines.CiFileError):
        pipelines.render_gitlab(["ruff"], bomb)
    assert pipelines.load(bomb) is None
    with pytest.raises(yamlsafe.UnsafeYaml):
        yamlsafe.load("a: &x 1\nb: *x\n", aliases=False)
    assert yamlsafe.load("a: &x [1]\nb: *x\n") == {"a": [1], "b": [1]}  # anchors in CI files are fine
    with pytest.raises(yamlsafe.UnsafeYaml, match="nested"):  # composing it would overflow the C stack
        yamlsafe.load("[" * 100_000 + "]" * 100_000)
    assert yamlsafe.load("[" * 50 + "]" * 50) is not None


def test_standard_check_key_and_unreadable_files() -> None:
    plain = pipeline_standard.check_key(pipelines.PipelineOptions())
    mirrored = pipeline_standard.check_key(pipelines.PipelineOptions(image_mirror="reg.internal"))
    assert plain != mirrored and len(plain) == 16
    assert pipeline_standard.compare("gitlab", "- a list\n", ["ruff"])["state"] == "unknown"


def test_standard_includes_the_dast_job_with_a_target() -> None:
    text = pipelines.render_gitlab(["ruff"], None)
    assert pipeline_standard.compare("gitlab", text, ["ruff"])["state"] == "current"
    with_dast = pipeline_standard.compare("gitlab", text, ["ruff"], dast=True)
    assert with_dast["state"] == "outdated"
    assert {"job": "leuchtfeuer:dast", "kind": "missing"}.items() <= with_dast["differences"][0].items()
    assert (
        pipeline_standard.compare("gitlab", pipelines.render_gitlab(["ruff"], None, dast=True), ["ruff"], dast=True)[
            "state"
        ]
        == "current"
    )


def _github_expr(text: str, event: str) -> str:
    """A generated GitHub expression evaluated for one event (``a == 'x' && b || c`` reads as Python's ``and``
    / ``or``)."""
    ctx = {"event": event, "ref": f"refs/{'pull/7/merge' if event == 'pull_request' else 'heads/main'}", "run": "42"}

    def value(m: re.Match[str]) -> str:
        inner = m.group(1).replace("github.event_name", "event").replace("github.ref", "ref")
        inner = inner.replace("github.run_id", "run").replace("&&", " and ").replace("||", " or ")
        return str(eval(inner, {}, ctx))  # noqa: S307 (a fixed generated expression)

    return re.sub(r"\$\{\{(.*?)\}\}", value, text)


@pytest.mark.parametrize(
    ("event", "group", "cancel"),
    [
        ("pull_request", "leuchtfeuer-pull_request-refs/pull/7/merge", "True"),
        ("push", "leuchtfeuer-push-42", "False"),
        ("schedule", "leuchtfeuer-schedule-42", "False"),
        ("workflow_dispatch", "leuchtfeuer-workflow_dispatch-42", "False"),
    ],
)
def test_only_pull_request_runs_are_cancelled(event: str, group: str, cancel: str) -> None:
    """A newer run of a pull request cancels the running one; pushes to the default branch, the schedule and
    manual runs get a group of their own (the run id), so nothing cancels or replaces them."""
    wf = pipelines.load(pipelines.render_github(TOOLS, "main"))
    assert wf is not None
    assert wf["concurrency"] == pipelines.GITHUB_CONCURRENCY
    assert _github_expr(wf["concurrency"]["group"], event) == group
    assert _github_expr(wf["concurrency"]["cancel-in-progress"], event) == cancel


def test_older_generated_concurrency_is_replaced_and_the_teams_kept() -> None:
    base = pipelines.render_github(["ruff"], "main")
    doc = pipelines.load(base)
    assert doc is not None
    for former in (
        {"group": "leuchtfeuer-${{ github.ref }}", "cancel-in-progress": True},
        {"group": "leuchtfeuer-${{ github.event_name }}-${{ github.ref }}", "cancel-in-progress": True},
    ):
        old = pipelines.dump({**doc, "concurrency": former})
        wf = pipelines.load(pipelines.render_github(["ruff"], "main", old))
        assert wf is not None and wf["concurrency"] == pipelines.GITHUB_CONCURRENCY
        # The standard check names it, and its repair writes the current one.
        result = pipeline_standard.propose("github", old, ["ruff"])
        assert result["state"] == "outdated"
        assert [(d["job"], d["kind"]) for d in result["differences"]] == [("concurrency", "settings")]
        fixed = pipelines.load(result["text"])
        assert fixed is not None and fixed["concurrency"] == pipelines.GITHUB_CONCURRENCY
    own = pipelines.dump({**doc, "concurrency": {"group": "ci-${{ github.ref }}", "cancel-in-progress": False}})
    wf = pipelines.load(pipelines.render_github(["ruff"], "main", own))
    assert wf is not None and wf["concurrency"] == {"group": "ci-${{ github.ref }}", "cancel-in-progress": False}
    assert pipeline_standard.compare("github", own, ["ruff"])["state"] == "current"
    assert pipeline_standard.compare("github", base, ["ruff"])["state"] == "current"


@pytest.mark.parametrize(
    ("source", "interruptible"),
    [("merge_request_event", True), ("schedule", False), ("push", False)],
)
def test_gitlab_interrupts_only_merge_request_pipelines(source: str, interruptible: bool) -> None:
    """GitLab's auto-cancel stops a pipeline only while all its running jobs are interruptible: only merge request
    pipelines are; scheduled ones (the daily checks) and default-branch ones always finish."""
    doc = yaml.safe_load(pipelines.render_gitlab(TOOLS, None, dast=True))
    rule_for = {
        "merge_request_event": "$CI_PIPELINE_SOURCE == 'merge_request_event'",
        "schedule": "$CI_PIPELINE_SOURCE == 'schedule'",
        "push": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH",
    }[source]
    for name in ("leuchtfeuer", "leuchtfeuer:ruff", "leuchtfeuer:grype"):
        job = doc[name]
        assert "interruptible" not in job, name
        first = next(r for r in job["rules"] if r["if"] == rule_for)
        assert first["interruptible"] is interruptible, name
    assert all(r["interruptible"] is False for r in doc["leuchtfeuer:dast"]["rules"])
    assert all("interruptible" not in r for r in doc["leuchtfeuer:report-failure"]["rules"])


def test_gitlab_drops_the_older_generated_interruptible_and_keeps_the_teams() -> None:
    old = yaml.safe_load(pipelines.render_gitlab(["ruff"], None))
    for name in ("leuchtfeuer", "leuchtfeuer:ruff"):
        old[name]["interruptible"] = True
        old[name]["rules"] = [{"if": r["if"]} for r in pipelines.GITLAB_RULES]
    old_text = pipelines.dump(old)
    new = yaml.safe_load(pipelines.render_gitlab(["ruff"], old_text))
    for name in ("leuchtfeuer", "leuchtfeuer:ruff"):
        assert "interruptible" not in new[name] and new[name]["rules"] == pipelines.GITLAB_RULES
    assert pipeline_standard.compare("gitlab", old_text, ["ruff"])["state"] == "outdated"
    # A team's own choice stays.
    old["leuchtfeuer:ruff"]["interruptible"] = False
    old["leuchtfeuer:ruff"]["rules"] = [{"if": "$CI_COMMIT_TAG"}]
    new = yaml.safe_load(pipelines.render_gitlab(["ruff"], pipelines.dump(old)))
    assert new["leuchtfeuer:ruff"]["interruptible"] is False
    assert new["leuchtfeuer:ruff"]["rules"] == [{"if": "$CI_COMMIT_TAG"}]


# Stand-ins for the Node job's tools. `npm ci`/`npm install` record the directory and install the project's ESLint
# and TypeScript where its package.json lists them; ESLint writes a SARIF report naming the directory it ran in.
_NPM = """case "$*" in *--prefix*) exit 0 ;; esac
echo "$1 $PWD" >> "$CALLS"
mkdir -p node_modules/.bin
for t in eslint tsc; do
  if grep -q "\\"$t\\"" package.json 2>/dev/null || { [ $t = tsc ] && grep -q '"typescript"' package.json; }; then
    cp "$STUBS/fake-$t" node_modules/.bin/$t
  fi
done
"""
_ESLINT = """if [ "$1" = --version ]; then echo v10.14.0; exit 0; fi
echo "eslint $PWD $*" >> "$CALLS"
while [ $# -gt 0 ]; do [ "$1" = -o ] && out="$2"; shift; done
run='{"tool":{"driver":{"name":"ESLint"}},"results":[{"ruleId":"no-var","message":{"text":"%s"}}]}'
printf "{\\"version\\":\\"2.1.0\\",\\"runs\\":[$run]}" "$PWD" > "$out"
exit 1
"""
_TSC = """if [ "$1" = --version ]; then echo "Version 7.0.2"; exit 0; fi
while [ "$1" != -p ]; do shift; done
p="$(dirname "$2")/"; p="${p#./}"
echo "${p}src/index.ts(1,7): error TS2322: Type 'string' is not assignable to type 'number'."
exit 2
"""


def _node_job(tmp_path: Path, files: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
    """Run the generated Node job (ESLint and tsc) in a checkout with these files."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    _stub(stubs, "npm", _NPM)
    _stub(stubs, "npx", 'echo "npx $PWD $*" >> "$CALLS"; exit 1\n')
    _stub(stubs, "fake-eslint", _ESLINT)
    _stub(stubs, "fake-tsc", _TSC)
    work = tmp_path / "work"
    for rel, text in files.items():
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        (work / rel).write_text(text)
        if "/.bin/" in rel:
            (work / rel).chmod(0o755)
    work.mkdir(exist_ok=True)
    calls = tmp_path / "calls"
    calls.touch()
    doc = yaml.safe_load(pipelines.render_github(["eslint", "tsc"], "main"))
    script = next(s for s in doc["jobs"]["lf-node"]["steps"] if "run" in s)["env"]["LF_SCRIPT"]
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "CALLS": str(calls),
        "STUBS": str(stubs),
        "LF_REPORTS": ".leuchtfeuer/reports",
        "HOME": str(tmp_path),
    }
    done = subprocess.run(["/bin/sh", "-ec", script], cwd=work, env=env, capture_output=True, text=True)
    return done, work / ".leuchtfeuer" / "reports", calls.read_text().splitlines()


ESLINT_PKG = '{"devDependencies": {"eslint": "10.14.0", "typescript": "7.0.2"}}'


def test_node_steps_run_in_each_project_of_a_monorepo(tmp_path: Path) -> None:
    """Node projects below the root (no package.json at the root, like a server and a relay side by side): each
    gets its dependencies installed, ESLint runs in each directory with its own config and leaves one report per
    project, tsc checks every tsconfig.json with the project's TypeScript, paths relative to the root."""
    done, reports, calls = _node_job(
        tmp_path,
        {
            "server/package.json": ESLINT_PKG,
            "server/package-lock.json": "{}",
            "server/eslint.config.mjs": "export default [];\n",
            "server/tsconfig.json": "{}",
            "relay/package.json": ESLINT_PKG,
            "relay/package-lock.json": "{}",
            "relay/eslint.config.js": "export default [];\n",
            "relay/tsconfig.json": "{}",
            "docs/package.json": "{}",
            "apple/ShareExtension/Preprocess.js": "var a = 1;\n",
            "server/node_modules/pkg/eslint.config.js": "",
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr
    work = tmp_path / "work"
    installs = [c for c in calls if c.startswith(("ci ", "install "))]
    assert installs == [f"install {work}/docs", f"ci {work}/relay", f"ci {work}/server"]
    assert not [c for c in calls if c.startswith("npx")], calls  # the projects' own ESLint and TypeScript ran
    assert sorted(p.name for p in reports.iterdir()) == [
        "eslint.1.sarif", "eslint.2.sarif", "eslint.version", "tsc.txt", "tsc.version"
    ]  # fmt: skip
    assert '"text":"' + str(work / "relay") + '"' in (reports / "eslint.1.sarif").read_text()
    assert '"text":"' + str(work / "server") + '"' in (reports / "eslint.2.sarif").read_text()
    assert (reports / "eslint.version").read_text().strip() == "v10.14.0"
    assert [line.split("(")[0] for line in (reports / "tsc.txt").read_text().splitlines()] == [
        "relay/src/index.ts", "server/src/index.ts"
    ]  # fmt: skip
    assert (reports / "tsc.version").read_text().strip() == "Version 7.0.2"


def test_node_steps_without_an_eslint_config_leave_no_eslint_report(tmp_path: Path) -> None:
    """A repository without any ESLint config (ESLint would crash in every project): no report, and the log says
    why; the CLI skips ESLint for the same reason."""
    done, reports, calls = _node_job(
        tmp_path,
        {
            "server/package.json": ESLINT_PKG,
            "server/package-lock.json": "{}",
            "server/tsconfig.json": "{}",
            "apple/ShareExtension/Preprocess.js": "var a = 1;\n",
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "No ESLint config (eslint.config.* or .eslintrc*): ESLint skipped" in done.stdout
    assert not any(p.name.endswith(".sarif") for p in reports.iterdir())
    assert not [c for c in calls if c.startswith(("eslint", "npx"))], calls


def test_node_steps_in_a_single_project_at_the_root(tmp_path: Path) -> None:
    """The common layout: one project at the root, its config there (projects below it with their own config are
    linted by the root's run, as before)."""
    done, reports, calls = _node_job(
        tmp_path,
        {
            "package.json": ESLINT_PKG,
            "package-lock.json": "{}",
            "eslint.config.js": "export default [];\n",
            "tsconfig.json": "{}",
            "packages/a/package.json": "{}",
            "packages/a/eslint.config.js": "export default [];\n",
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr
    work = tmp_path / "work"
    assert [c for c in calls if c.startswith(("ci ", "install "))] == [f"ci {work}"]
    assert [c.split(" -f ")[0] for c in calls if c.startswith("eslint")] == [f"eslint {work} ."]
    assert (reports / "eslint.sarif").is_file() and not list(reports.glob("eslint.1.*"))
    assert (reports / "tsc.txt").read_text().startswith("src/index.ts(1,7)")


def test_node_steps_drop_the_eslint_reports_when_eslint_crashed_in_a_project(tmp_path: Path) -> None:
    """A partial report would make the findings of the crashed project look fixed: ESLint leaves none."""
    crash = 'if [ "$1" = --version ]; then echo v10.14.0; exit 0; fi\necho "Oops! Something went wrong!" >&2; exit 2\n'
    files = {
        "server/package.json": ESLINT_PKG,
        "server/package-lock.json": "{}",
        "server/eslint.config.mjs": "export default [];\n",
        "relay/package.json": '{"devDependencies": {"typescript": "7.0.2"}}',
        "relay/package-lock.json": "{}",
        "relay/eslint.config.mjs": "export default [];\n",
        "relay/node_modules/.bin/eslint": "#!/bin/sh\n" + crash,
    }
    done, reports, _ = _node_job(tmp_path, files)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "ESLint failed in ./relay: no ESLint report" in done.stdout
    assert not any(p.name.endswith(".sarif") for p in reports.iterdir())
