"""Test jobs for coverage in the generated pipeline: use, copy and disable, or create them."""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml

from app.services import pipelines, testjobs

ANGULAR = json.dumps({"projects": {"app": {"architect": {"test": {"builder": "@angular/build:unit-test"}}}}})
KARMA = json.dumps({"projects": {"app": {"architect": {"test": {"builder": "@angular/build:karma"}}}}})


def stack(files: list[str], kind: str = "gitlab", manifests: dict[str, str] | None = None, **workflows: str) -> dict:
    found = testjobs.scan(files, kind)
    return {
        "tests": {
            "projects": found["projects"],
            "files": found["files"],
            "manifests": manifests or {},
            "workflows": {f".github/workflows/{k}.yml": v for k, v in workflows.items()},
        }
    }


def gitlab(existing: str, st: dict[str, Any]) -> tuple[testjobs.Plan, dict[str, Any]]:
    p = testjobs.plan("gitlab", pipelines.render_gitlab(["ruff"], existing), st)
    doc = yaml.safe_load(p.ci)
    return p, doc


def needs_of(doc: dict[str, Any]) -> list[str]:
    return [n["job"] if isinstance(n, dict) else n for n in doc["leuchtfeuer"]["needs"]]


def test_scan_finds_test_projects_and_what_to_read() -> None:
    files = [
        "backend/pyproject.toml",
        "backend/tests/test_api.py",
        "frontend/package.json",
        "frontend/angular.json",
        "frontend/src/app/x.spec.ts",
        "frontend/e2e/login.spec.ts",
        "frontend/node_modules/lib/a.test.js",
        "cli/go.mod",
        "cli/cmd/run_test.go",
        "docs/conf.py",
        ".github/workflows/ci.yml",
        ".github/workflows/leuchtfeuer.yml",
    ]
    found = testjobs.scan(files, "github")
    assert found["projects"] == [
        {"language": "go", "dir": "cli"},
        {"language": "javascript", "dir": "frontend"},
        {"language": "python", "dir": "backend"},
    ]
    assert found["read"] == ["backend/pyproject.toml", "frontend/angular.json", "frontend/package.json"]
    assert found["workflows"] == [".github/workflows/ci.yml"]  # never our own workflow
    assert testjobs.scan(files, "gitlab")["workflows"] == []
    assert testjobs.scan(['we"ird $(x)/test_a.py', 'we"ird $(x)/pyproject.toml'], "gitlab")["projects"] == []


def test_gitlab_test_job_without_coverage_is_copied_and_the_original_disabled() -> None:
    existing = """stages: [test, deploy]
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
    st = stack(["backend/pyproject.toml", "backend/tests/test_api.py"])
    p, doc = gitlab(existing, st)
    assert ".unit" in doc and "unit" not in doc  # hidden = disabled, definition kept
    copy = doc["leuchtfeuer:test:unit"]
    assert copy["stage"] == "test" and copy["image"] == "python:3.12" and copy["before_script"] == ["cd backend"]
    assert "allow_failure" not in copy  # failing tests still fail the pipeline, like the original
    line = copy["script"][1]
    assert line.startswith('mkdir -p "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/cobertura"')
    assert "uv run --with pytest-cov pytest --cov --cov-report=xml:" in line and "--junitxml=" in line
    assert line.endswith(" -q tests")
    assert copy["variables"]["LF_TEST_ID"] == "unit"
    assert copy["artifacts"] == {"paths": [".leuchtfeuer/tests/"], "when": "always", "expire_in": "1 week"}
    # a deploy job that skips the stage order waits for the gate (optional: pipelines without it still start)
    assert doc["deploy"]["needs"] == [
        "leuchtfeuer:test:unit",
        {"job": "leuchtfeuer", "artifacts": False, "optional": True},
    ]
    assert "leuchtfeuer:test:unit" in needs_of(doc)
    assert p.coverage == [{"format": "cobertura", "path": ".leuchtfeuer/tests/*/cobertura/*.xml"}]
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]
    assert [(o["job"], o["action"]) for o in p.outcomes] == [("unit", "copied")]
    # Regenerating (an update of the scans) keeps the copy as the team now owns it.
    again = testjobs.plan("gitlab", pipelines.render_gitlab(["ruff"], p.ci), st)
    assert again.ci == p.ci
    assert [(o["job"], o["action"]) for o in again.outcomes] == [("leuchtfeuer:test:unit", "used")]


def test_gitlab_test_job_that_keeps_its_coverage_report_is_used() -> None:
    existing = """test:
  script:
    - cd backend
    - pytest --cov=app --cov-report=xml:reports/coverage.xml --junitxml=reports/junit.xml
  artifacts:
    paths: [backend/reports/]
"""
    p, doc = gitlab(existing, stack(["backend/pyproject.toml", "backend/tests/test_api.py"]))
    assert doc["test"] == yaml.safe_load(existing)["test"]  # untouched
    assert p.coverage == [{"format": "cobertura", "path": "backend/reports/coverage.xml"}]
    assert p.junit == ["backend/reports/junit.xml"]
    assert {"job": "test", "artifacts": True, "optional": True} in doc["leuchtfeuer"]["needs"]
    assert [o["action"] for o in p.outcomes] == ["used"]


def test_gitlab_report_that_is_not_kept_is_collected_by_the_copy() -> None:
    existing = "go:\n  script: [go test -coverprofile=cover.out ./...]\n"
    p, doc = gitlab(existing, stack(["go.mod", "a_test.go"]))
    copy = doc["leuchtfeuer:test:go"]
    # their profile stays where it was; gotestsum adds the JUnit report
    (line,) = copy["script"]
    assert line.startswith('mkdir -p "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/junit" && { ')
    assert line.endswith(
        '} && lf_go_test "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/junit/go-1.xml" standard-quiet '
        "-coverprofile=cover.out ./..."
    )
    assert '"$CI_PROJECT_DIR/cover.out"' in copy["after_script"][0]  # ... and is copied for the upload
    assert p.coverage == [{"format": "go", "path": ".leuchtfeuer/tests/*/go/*.out"}]


def test_gitlab_project_without_test_job_gets_a_new_one() -> None:
    existing = "lint:\n  script: [ruff check .]\n"
    p, doc = gitlab(existing, stack(["cli/go.mod", "cli/run_test.go", "pyproject.toml", "tests/test_a.py"]))
    go = doc["leuchtfeuer:test:go-cli"]
    assert go["image"]["name"] == testjobs.runner_image("go") and go["allow_failure"] is True and go["needs"] == []
    assert go["script"][0] == 'cd "cli"'
    assert go["script"][1].endswith(
        'lf_go_test "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/junit/go-1.xml" standard-quiet'
        ' -coverprofile="$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/go/coverage-1.out" ./...'
    )
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]
    py = doc["leuchtfeuer:test:python"]
    assert "uv run --with pytest --with pytest-cov pytest --cov --cov-report=xml:" in py["script"][0]
    assert list(doc).index("leuchtfeuer:test:go-cli") < list(doc).index("leuchtfeuer:ruff")
    assert {"leuchtfeuer:test:go-cli", "leuchtfeuer:test:python"} <= set(needs_of(doc))
    assert doc["lint"] == {"script": ["ruff check ."]}
    assert {o["action"] for o in p.outcomes} == {"created"}
    assert (
        testjobs.plan("gitlab", pipelines.render_gitlab(["ruff"], p.ci), stack(["cli/go.mod", "cli/run_test.go"])).ci
        == p.ci
    )


def test_gitlab_angular_and_vitest_get_coverage_options_and_the_provider() -> None:
    pkg = json.dumps({"scripts": {"test": "ng test"}, "devDependencies": {"vitest": "5.0.1"}})
    existing = "web:\n  script: ['cd web && npm ci && npm test -- --watch=false']\n"
    st = stack(
        ["web/package.json", "web/package-lock.json", "web/angular.json", "web/src/a.spec.ts"],
        manifests={"web/package.json": pkg, "web/angular.json": ANGULAR},
    )
    p, doc = gitlab(existing, st)
    line = doc["leuchtfeuer:test:web"]["script"][0]
    assert line == (
        "cd web && npm ci && npm install --no-save --no-audit --no-fund @vitest/coverage-v8@5.0.1 && "
        "npm test -- --coverage --coverage-reporters=lcov --watch=false"
    )
    assert "-name lcov.info" in doc["leuchtfeuer:test:web"]["after_script"][0]
    assert p.coverage == [{"format": "lcov", "path": ".leuchtfeuer/tests/*/lcov/*.info"}]


def test_gitlab_jobs_that_cannot_be_adjusted_are_kept_and_explained() -> None:
    pkg = json.dumps({"scripts": {"test": "ng test"}})
    existing = """karma:
  script: [cd web, npm ci, npm test]
unit-tests:
  script: [make test]
install:
  script: [pip install pytest, npm install jest]
"""
    st = stack(
        ["web/package.json", "web/angular.json", "web/a.spec.ts"],
        manifests={"web/package.json": pkg, "web/angular.json": KARMA},
    )
    p, doc = gitlab(existing, st)
    assert "karma" in doc and "unit-tests" in doc and not any(k.startswith(".") for k in doc)
    outcomes = {o["job"]: o for o in p.outcomes}
    assert outcomes["karma"]["action"] == "kept" and "Karma" in outcomes["karma"]["detail"]
    assert outcomes["unit-tests"]["action"] == "kept"
    assert "install" not in outcomes  # installing a test runner does not run tests
    assert "leuchtfeuer:test:javascript-web" not in doc  # the Karma job covers it: no second test run


def test_github_test_job_in_another_workflow_is_copied_and_disabled() -> None:
    ci = """name: CI
on: [push, pull_request]
env:
  FOO: bar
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
    st = stack(
        ["pyproject.toml", "tests/test_a.py"], "github", {"pyproject.toml": "[project]\ntest=['pytest-cov']\n"}, ci=ci
    )
    p = testjobs.plan("github", pipelines.render_github(["ruff"], "main"), st)
    edited = p.files[".github/workflows/ci.yml"]
    assert (
        "  # unit tests\n  test:\n    if: ${{ false }}  # Leuchtfeuer: runs as lf-test-test in leuchtfeuer.yml\n"
        in edited
    )
    before, after = pipelines.load(ci), pipelines.load(edited)
    assert after["jobs"]["lint"] == before["jobs"]["lint"] and after["env"] == before["env"]
    doc = pipelines.load(p.ci)
    copy = doc["jobs"]["lf-test-test"]
    assert copy["strategy"] == before["jobs"]["test"]["strategy"] and copy["env"]["FOO"] == "bar"
    assert copy["env"]["LF_TEST_ID"] == "test-${{ strategy.job-index }}"
    run = copy["steps"][2]["run"]
    assert 'pytest --cov --cov-report=xml:"$GITHUB_WORKSPACE/' in run and "pip install --quiet pytest-cov" not in run
    upload = copy["steps"][-1]
    assert upload["with"]["name"] == "lf-test-test-${{ strategy.job-index }}" and upload["with"]["include-hidden-files"]
    up = doc["jobs"]["leuchtfeuer"]
    assert "lf-test-test" in up["needs"]
    assert any((s.get("with") or {}).get("pattern") == "lf-test-*" for s in up["steps"])
    assert next(iter(doc["jobs"])) == "lf-test-test"
    # Again, with the merged files: the copy is used, the disabled original is left alone.
    again = testjobs.plan(
        "github",
        pipelines.render_github(["ruff"], "main", p.ci),
        stack(["pyproject.toml", "tests/test_a.py"], "github", ci=edited),
    )
    assert again.ci == p.ci and again.files == {}
    assert [(o["job"], o["action"]) for o in again.outcomes] == [("lf-test-test", "used")]


def test_github_original_stays_enabled_when_other_jobs_need_it() -> None:
    ci = """on: push
jobs:
  test:
    runs-on: ubuntu-latest
    if: github.event_name == 'push'
    steps:
      - run: go test ./...
  release:
    needs: test
    runs-on: ubuntu-latest
    steps:
      - run: echo release
"""
    p = testjobs.plan("github", pipelines.render_github([], "main"), stack(["go.mod", "a_test.go"], "github", ci=ci))
    assert p.files == {}
    (o,) = p.outcomes
    assert o["action"] == "copied" and "release need it" in o["detail"]
    copy = pipelines.load(p.ci)["jobs"]["lf-test-test"]
    assert copy["if"] == "github.event_name == 'push'"
    # A job's own condition is replaced, and the old one stays readable in the comment.
    ci2 = ci.replace("  release:\n    needs: test\n", "  release:\n")
    p2 = testjobs.plan("github", pipelines.render_github([], "main"), stack(["go.mod", "a_test.go"], "github", ci=ci2))
    edited = p2.files[".github/workflows/ci.yml"]
    assert (
        "    if: ${{ false }}  # Leuchtfeuer: runs as lf-test-test in leuchtfeuer.yml (was: github.event_name" in edited
    )


def test_github_jobs_that_need_others_are_kept() -> None:
    ci = """on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps: [{run: make}]
  test:
    needs: build
    runs-on: ubuntu-latest
    steps: [{run: pytest}]
"""
    p = testjobs.plan("github", pipelines.render_github([], "main"), stack(["setup.py", "test_x.py"], "github", ci=ci))
    assert p.files == {} and [o["action"] for o in p.outcomes] == ["kept"]
    assert "lf-test-test" not in (pipelines.load(p.ci) or {}).get("jobs", {})


def test_merge_reports_keeps_the_rest_of_the_file() -> None:
    text = (
        "version: 1\n# our scans\ntools:\n  ruff: {enabled: true}\n"
        "reports:\n  junit: [build/junit.xml]\nsecrets:\n  full_history: false\n"
    )
    out = testjobs.merge_reports(text, [{"format": "lcov", "path": "x/*.info"}], ["build/junit.xml", "y.xml"])
    doc = yaml.safe_load(out)
    assert doc["reports"] == {
        "junit": ["build/junit.xml", "y.xml"],
        "coverage": [{"format": "lcov", "path": "x/*.info"}],
    }
    assert doc["secrets"] == {"full_history": False} and "# our scans" in out
    assert testjobs.merge_reports(out, [{"format": "lcov", "path": "x/*.info"}], ["y.xml"]) == out


# --- rewire --------------------------------------------------------------------------------------------------
def test_rewire_adjusts_a_gitlab_test_job_in_place() -> None:
    existing = "unit:\n  stage: test\n  script: [uv run pytest -q]\ndeploy:\n  needs: [unit]\n  script: [echo]\n"
    st = stack(["pyproject.toml", "tests/test_a.py"])
    p = testjobs.plan("gitlab", pipelines.render_gitlab(["ruff"], existing), st, rewire=True)
    doc = yaml.safe_load(p.ci)
    assert "leuchtfeuer:test:unit" not in doc and ".unit" not in doc
    assert "--cov-report=xml:" in doc["unit"]["script"][0] and doc["unit"]["variables"]["LF_TEST_ID"] == "unit"
    assert doc["deploy"]["needs"] == ["unit"]
    assert {"job": "unit", "artifacts": True, "optional": True} in doc["leuchtfeuer"]["needs"]
    assert [(o["job"], o["action"]) for o in p.outcomes] == [("unit", "modified")]
    again = testjobs.plan("gitlab", pipelines.render_gitlab(["ruff"], p.ci), st, rewire=True)
    assert again.ci == p.ci and [o["action"] for o in again.outcomes] == ["used"]
    assert again.coverage == p.coverage == [{"format": "cobertura", "path": ".leuchtfeuer/tests/*/cobertura/*.xml"}]


def test_rewire_removes_gitlab_jobs_that_only_repeat_a_scan() -> None:
    from app.services import duplicates

    pkg = json.dumps({"scripts": {"lint": "eslint . && tsc --noEmit", "check": "eslint . && prettier --check ."}})
    existing = """lint:
  script: [pip install ruff mypy, ruff check ., uv run mypy app]
format:
  script: [ruff check ., ruff format --check .]
web:
  script: [cd web, npm ci, npm run lint]
web-check:
  script: [cd web, npm ci, npm run check]
secrets:
  script: [gitleaks detect --no-git]
sast:
  script: [bandit -r .]
  artifacts: {reports: {sast: gl-sast.json}}
trivy:
  script: [trivy fs .]
needed:
  script: [shellcheck run.sh]
deploy:
  needs: [needed]
  script: [echo]
"""
    tools = ["ruff", "mypy", "eslint", "tsc", "bandit", "shellcheck"]
    st = stack(["web/package.json"], manifests={"web/package.json": pkg})
    p = duplicates.plan("gitlab", pipelines.render_gitlab(tools, existing), st, tools)
    doc = yaml.safe_load(p.ci)
    outcomes = {o["job"]: o for o in p.outcomes}
    for gone in ("lint", "web", "secrets"):
        assert gone not in doc and outcomes[gone]["action"] == "removed", gone
    assert "leuchtfeuer:python, leuchtfeuer:ruff now run" in outcomes["lint"]["detail"]
    assert outcomes["secrets"]["detail"] == "only runs gitleaks, which leuchtfeuer now runs"
    assert outcomes["format"]["action"] == "kept" and "ruff format --check" in outcomes["format"]["detail"]
    assert outcomes["web-check"]["action"] == "kept" and "prettier" in outcomes["web-check"]["detail"]
    assert outcomes["sast"]["action"] == "kept" and "sast report" in outcomes["sast"]["detail"]
    assert outcomes["needed"]["action"] == "kept" and "deploy need it" in outcomes["needed"]["detail"]
    assert "trivy" not in outcomes and "trivy" in doc  # not a Leuchtfeuer scanner: none of our business
    assert "leuchtfeuer:ruff" in doc and "deploy" in doc


def test_rewire_disables_github_jobs_that_only_repeat_a_scan() -> None:
    from app.services import duplicates

    ci = """on: [push]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v6
      - run: uv run ruff check .
      - uses: golangci/golangci-lint-action@v8
  report:
    runs-on: ubuntu-latest
    steps:
      - run: ruff check --output-format sarif -o r.sarif .
      - uses: github/codeql-action/upload-sarif@v3
"""
    st = stack([], "github", ci=ci)
    p = duplicates.plan(
        "github", pipelines.render_github(["ruff", "golangci-lint"], "main"), st, ["ruff", "golangci-lint"]
    )
    edited = p.files[".github/workflows/ci.yml"]
    assert (
        "  lint:\n    if: ${{ false }}  # Leuchtfeuer: runs as lf-golangci-lint, lf-ruff in leuchtfeuer.yml\n" in edited
    )
    outcomes = {o["job"]: o["action"] for o in p.outcomes}
    assert outcomes == {"ci.yml: lint": "disabled", "ci.yml: report": "kept"}


def test_changed_jobs_tells_dropped_from_changed() -> None:
    from app.services import duplicates

    ref = "build:\n  script: [make]\ntest:\n  script: [pytest]\nleuchtfeuer:\n  script: [x]\n"
    cand = "build:\n  script: [make, make docs]\nleuchtfeuer:\n  script: [y]\n"
    assert duplicates.changed_jobs("gitlab", cand, ref) == (["test"], ["build"])


def test_leuchtfeuer_test_jobs_record_their_result_for_the_gate() -> None:
    existing = """stages: [test]
unit:
  stage: test
  image: python:3.12
  script: [uv run pytest -q tests]
  after_script: [echo done]
"""
    st = stack(["pyproject.toml", "tests/test_api.py", "web/package.json", "web/src/a.spec.ts"])
    p, doc = gitlab(existing, st)
    copy = doc["leuchtfeuer:test:unit"]
    assert copy["after_script"][0] == "echo done"  # the original's after_script runs first
    assert copy["after_script"][-1] == (
        'mkdir -p "$(dirname "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/status")"'
        ' && echo "$CI_JOB_STATUS" > "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/status"'
    )
    # an existing Leuchtfeuer test job without it gets it once; the next plan changes nothing
    old = yaml.safe_load(p.ci)
    del old["leuchtfeuer:test:unit"]["after_script"][-1]
    again = testjobs.plan("gitlab", pipelines.dump(old), st)
    assert yaml.safe_load(again.ci)["leuchtfeuer:test:unit"]["after_script"] == copy["after_script"]
    assert testjobs.plan("gitlab", again.ci, st).ci == again.ci

    ci = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n"
    gh = testjobs.plan(
        "github",
        pipelines.render_github(["ruff"], "main"),
        stack(["pyproject.toml", "tests/test_a.py"], "github", {"pyproject.toml": "[project]\n"}, ci=ci),
    )
    steps = pipelines.load(gh.ci)["jobs"]["lf-test-test"]["steps"]
    record, keep = steps[-2], steps[-1]
    assert record["name"] == testjobs.RESULT_STEP and record["if"] == "always()"
    assert 'echo "${{ job.status }}" > "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/status"' in record["run"]
    assert keep["uses"].startswith("actions/upload-artifact")  # recorded before the reports are kept


def test_jobs_allowed_to_fail_record_it() -> None:
    job = {"allow_failure": True, "script": ["pytest"]}
    assert testjobs.record_result("gitlab", job) is True
    assert job["after_script"][-1].endswith(
        'echo "$CI_JOB_STATUS allowed" > "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/status"'
    )
    assert testjobs.record_result("gitlab", job) is False
    gh = {"continue-on-error": True, "steps": [{"run": "pytest"}]}
    testjobs.record_result("github", gh)
    assert gh["steps"][-1]["run"].endswith(
        'echo "${{ job.status }} allowed" > "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/status"'
    )


APPLE_WORKFLOW = """name: Apple
on: [push]
jobs:
  test:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - name: Test
        run: |
          set -o pipefail
          xcodebuild test \\
            -scheme "My App" \\
            -destination 'platform=iOS Simulator,name=iPhone 16' | xcbeautify
  spm:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - run: swift test -c release --parallel
        working-directory: Packages/Core
  build:
    runs-on: macos-15
    steps:
      - run: xcodebuild build -scheme App
"""


def _run_of(job: dict[str, Any], name: str | None) -> str:
    return next(s["run"] for s in job["steps"] if "run" in s and s.get("name") == name)


def test_github_swift_and_xcode_test_jobs_are_copied_with_coverage() -> None:
    p = testjobs.plan(
        "github", pipelines.render_github([], "main"), stack(["Package.swift"], "github", apple=APPLE_WORKFLOW)
    )
    assert [(o["job"], o["action"]) for o in p.outcomes] == [
        ("apple.yml: test", "copied"),
        ("apple.yml: spm", "copied"),
    ]
    assert all("xcodebuild test" in o["detail"] or "swift test" in o["detail"] for o in p.outcomes)
    assert p.coverage == [{"format": "lcov", "path": ".leuchtfeuer/tests/*/lcov/*.info"}]
    doc = pipelines.load(p.ci)
    xcode = doc["jobs"]["lf-test-test"]
    run = _run_of(xcode, "Test")
    # coverage on right after the command, so the continued lines stay as they are; the marker tells this run
    assert (
        '/lcov/.xcode-1" && xcodebuild -enableCodeCoverage YES test \\\n' in run
        and 'touch "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID' in run
    )
    assert run.endswith("-destination 'platform=iOS Simulator,name=iPhone 16' | xcbeautify\n")
    collect = _run_of(xcode, "Collect the test reports for Leuchtfeuer")
    assert 'find "$HOME/Library/Developer/Xcode/DerivedData" -name Coverage.profdata -newer' in collect
    assert "xcrun llvm-cov export -format=lcov" in collect and collect.endswith("|| true")
    spm = doc["jobs"]["lf-test-spm"]
    assert _run_of(spm, None) == (
        'mkdir -p "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/junit" && swift test --enable-code-coverage'
        ' --xunit-output "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/junit/swift-1.xml" -c release --parallel'
    )
    collect = _run_of(spm, "Collect the test reports for Leuchtfeuer")
    assert collect.startswith('(cd "$GITHUB_WORKSPACE/Packages/Core" && bin=$(swift build --show-bin-path -c release)')
    assert '-ignore-filename-regex="(\\.build|Tests)/"' in collect
    edited = pipelines.load(p.files[".github/workflows/apple.yml"])["jobs"]
    assert edited["test"]["if"] == edited["spm"]["if"] == "${{ false }}" and "if" not in edited["build"]


def test_gitlab_swift_test_job_is_copied_and_xcode_options_are_respected() -> None:
    existing = """unit:
  image: swift:6.2
  script:
    - swift test --enable-code-coverage --xunit-output reports/xunit.xml
ios:
  tags: [macos]
  script:
    - xcodebuild -enableCodeCoverage YES -derivedDataPath build/dd -scheme App test
ui-tests:
  tags: [macos]
  script:
    - xcodebuild test -scheme App -enableCodeCoverage NO
spm-tests:
  script:
    - swift test --disable-code-coverage
"""
    p, doc = gitlab(existing, stack(["Package.swift"]))
    unit = doc["leuchtfeuer:test:unit"]
    assert unit["script"] == ["swift test --enable-code-coverage --xunit-output reports/xunit.xml"]  # nothing added
    assert any("llvm-cov" in line for line in unit["after_script"])
    assert any('cp "$CI_PROJECT_DIR/reports/xunit.xml"' in line for line in unit["after_script"])
    ios = doc["leuchtfeuer:test:ios"]
    assert ios["tags"] == ["macos"]
    assert ios["script"][0].endswith("&& xcodebuild -enableCodeCoverage YES -derivedDataPath build/dd -scheme App test")
    assert any('find "$CI_PROJECT_DIR/build/dd" -name Coverage.profdata' in line for line in ios["after_script"])
    outcomes = {o["job"]: o for o in p.outcomes}
    assert outcomes["ui-tests"]["action"] == "kept" and "-enableCodeCoverage NO" in outcomes["ui-tests"]["detail"]
    assert outcomes["spm-tests"]["action"] == "kept" and "--disable-code-coverage" in outcomes["spm-tests"]["detail"]
    assert {"format": "lcov", "path": ".leuchtfeuer/tests/*/lcov/*.info"} in p.coverage
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]


def test_swift_and_xcode_collect_scripts_export_lcov(tmp_path: Any) -> None:
    """Run the generated collect lines with stub toolchains: Linux SwiftPM, and an Xcode build with spaces."""
    import os
    import subprocess
    import time

    bin_dir, ws, home = tmp_path / "bin", tmp_path / "ws", tmp_path / "home"
    bin_dir.mkdir()
    stubs = {
        # one record per object it is given, with an absolute path like llvm-cov
        "llvm-cov": 'for a in "$@"; do case "$a" in */*Tests.xctest*|*.app/*|*.framework/*)'
        ' echo "SF:$GITHUB_WORKSPACE/Sources/$(basename "$a").swift"; echo "DA:1,1"; echo end_of_record;; esac; done',
        "xcrun": 'shift; exec llvm-cov "$@"',
        "swift": 'echo "$PWD/.build/release"',
    }
    for name, body in stubs.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:/usr/bin:/bin", "GITHUB_WORKSPACE": str(ws), "HOME": str(home)}
    env["LF_TEST_ID"] = "t"
    p = testjobs.plan(
        "github", pipelines.render_github([], "main"), stack(["Package.swift"], "github", apple=APPLE_WORKFLOW)
    )
    jobs = pipelines.load(p.ci)["jobs"]

    def sh(script: str) -> None:
        subprocess.run(["/bin/sh", "-c", script], env=env, check=True)

    build = ws / "Packages/Core/.build/release"
    (build / "codecov").mkdir(parents=True)
    (build / "codecov/default.profdata").touch()
    (build / "CorePackageTests.xctest").touch()  # Linux: the test binary itself
    sh(_run_of(jobs["lf-test-spm"], "Collect the test reports for Leuchtfeuer"))

    sh(_run_of(jobs["lf-test-test"], "Test").split("xcodebuild")[0].replace("set -o pipefail\n", "") + "true")
    time.sleep(1.1)  # the profile data must be newer than the marker
    dd = home / "Library/Developer/Xcode/DerivedData/App-x/Build"
    (dd / "ProfileData/U").mkdir(parents=True)
    (dd / "ProfileData/U/Coverage.profdata").touch()
    for bundle, exe in [("My App.app", "My App"), ("My AppTests.xctest", "My AppTests"), ("Core.framework", "Core")]:
        (dd / "Products/Debug" / bundle).mkdir(parents=True)
        (dd / "Products/Debug" / bundle / exe).touch()
    sh(_run_of(jobs["lf-test-test"], "Collect the test reports for Leuchtfeuer"))

    lcov = ws / ".leuchtfeuer/tests/t/lcov"
    assert sorted(f.name for f in lcov.glob("*.info")) == ["swift-1-CorePackageTests.info", "xcode-1.info"]
    xcode = (lcov / "xcode-1.info").read_text()
    assert sorted(line for line in xcode.splitlines() if line.startswith("SF:")) == [
        "SF:Sources/Core.swift",
        "SF:Sources/My App.swift",
        "SF:Sources/My AppTests.swift",
    ]  # relative to the repository
    assert not list(lcov.glob("*.raw"))
    # Nothing to collect (tests did not run): no file, no failure.
    (lcov / "xcode-1.info").unlink()
    (dd / "ProfileData/U/Coverage.profdata").unlink()
    sh(_run_of(jobs["lf-test-test"], "Collect the test reports for Leuchtfeuer"))
    assert not (lcov / "xcode-1.info").exists()


def test_repository_paths_in_shell_lines_are_quoted() -> None:
    assert testjobs._sh_path(None, "cli") == '"cli"'
    assert testjobs._sh_path("$CI_PROJECT_DIR", "web/app") == '"$CI_PROJECT_DIR/web/app"'
    assert testjobs._sh_path("$CI_PROJECT_DIR", ".") == '"$CI_PROJECT_DIR"'
    assert testjobs._sh_path("$CI_PROJECT_DIR", 'we"ird $(id)') == '"$CI_PROJECT_DIR"/\'we"ird $(id)\''
    assert testjobs._sh_path(None, "/abs/x`id`") == "'/abs/x`id`'"
    # a report path from a team's script ends up quoted in the copy's collect line
    _, doc = gitlab("go:\n  script: ['go test -coverprofile=c`x`.out ./...']\n", stack(["go.mod", "a_test.go"]))
    assert "if [ -f \"$CI_PROJECT_DIR\"/'c`x`.out' ]; then" in doc["leuchtfeuer:test:go"]["after_script"][0]
    # a new job for a project directory with a blank
    st = {"tests": {"projects": [{"language": "go", "dir": "my app"}], "files": ["my app/go.mod"], "manifests": {}}}
    _, doc = gitlab("lint:\n  script: [ruff check .]\n", st)
    assert doc["leuchtfeuer:test:go-my-app"]["script"][0] == "cd 'my app'"


SWIFT_ODD_DIR = """name: Swift
on: [push]
jobs:
  spm:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - run: swift test
        working-directory: Packages/My "Core" $HOME
"""


def test_github_working_directory_with_blanks_quotes_and_dollar_is_quoted(tmp_path: Any) -> None:
    """The collect line cds into the step's working directory as written, not into what the shell makes of it."""
    import os
    import subprocess

    p = testjobs.plan(
        "github", pipelines.render_github([], "main"), stack(["Package.swift"], "github", swift=SWIFT_ODD_DIR)
    )
    collect = _run_of(pipelines.load(p.ci)["jobs"]["lf-test-spm"], "Collect the test reports for Leuchtfeuer")
    assert collect.startswith('(cd "$GITHUB_WORKSPACE"/\'Packages/My "Core" $HOME\' && bin=')
    bin_dir, ws = tmp_path / "bin", tmp_path / "ws"
    bin_dir.mkdir()
    stubs = {
        "swift": 'echo "$PWD/.build/debug"',
        "llvm-cov": 'echo "SF:$GITHUB_WORKSPACE/Sources/A.swift"',
        "xcrun": 'shift; exec llvm-cov "$@"',
    }
    for name, body in stubs.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    build = ws / 'Packages/My "Core" $HOME/.build/debug'
    (build / "codecov").mkdir(parents=True)
    (build / "codecov/default.profdata").touch()
    (build / "CorePackageTests.xctest").touch()
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "GITHUB_WORKSPACE": str(ws), "HOME": "/nonexistent", "LF_TEST_ID": "t"}
    subprocess.run(["/bin/sh", "-c", collect], env={**os.environ, **env}, check=True)
    info = ws / ".leuchtfeuer/tests/t/lcov/swift-1-CorePackageTests.info"
    assert info.read_text() == "SF:Sources/A.swift\n"


@pytest.mark.parametrize(
    ("option", "find"),
    [
        ("", 'find "$HOME/Library/Developer/Xcode/DerivedData" -name Coverage.profdata'),
        ("-derivedDataPath ~/Builds/DD", 'find "$HOME/Builds/DD" -name'),
        ("-derivedDataPath $DERIVED/app", 'find "$DERIVED/app" -name'),
        ("-derivedDataPath ${DERIVED}", 'find "${DERIVED}" -name'),
        ("-derivedDataPath /opt/dd", 'find "/opt/dd" -name'),
        ("-derivedDataPath '/opt/x`id`'", "find '/opt/x`id`' -name"),
        ("-derivedDataPath build/dd", 'find "$CI_PROJECT_DIR/ios/build/dd" -name'),
    ],
)
def test_xcode_derived_data_is_quoted_for_the_shell(option: str, find: str) -> None:
    existing = f"ios-tests:\n  tags: [macos]\n  script:\n    - cd ios && xcodebuild test -scheme App {option}\n"
    _, doc = gitlab(existing, stack([]))
    after = doc["leuchtfeuer:test:ios-tests"]["after_script"]
    assert any(line.startswith(f"(prof=$({find} ") for line in after), after


def test_xcode_derived_data_behind_a_command_substitution_is_kept() -> None:
    existing = "ios-tests:\n  script:\n    - xcodebuild test -scheme App -derivedDataPath $(pwd)/dd\n"
    p, doc = gitlab(existing, stack([]))
    assert "leuchtfeuer:test:ios-tests" not in doc and doc["ios-tests"] == yaml.safe_load(existing)["ios-tests"]
    (outcome,) = p.outcomes
    assert outcome["action"] == "kept" and "derived data" in outcome["detail"]


def test_gitlab_jobs_with_reference_are_left_alone() -> None:
    existing = (
        ".setup:\n  script: [pip install -e .]\n"
        "unit-tests:\n  script:\n    - !reference [.setup, script]\n    - pytest -q\n"
    )
    p = testjobs.plan(
        "gitlab", pipelines.render_gitlab(["ruff"], existing), stack(["pyproject.toml", "tests/test_a.py"])
    )
    doc = pipelines.load(p.ci)
    assert "    - !reference [.setup, script]\n" in p.ci
    assert doc["unit-tests"] == pipelines.load(existing)["unit-tests"]
    assert ".unit-tests" not in doc and "leuchtfeuer:test:unit-tests" not in doc
    outcomes = {o["job"]: o for o in p.outcomes}
    assert outcomes["unit-tests"]["action"] == "kept" and "!reference" in outcomes["unit-tests"]["detail"]
    # `!reference` items are no commands: the analysis skips them
    assert testjobs._flatten(["a", pipelines.Reference([".setup", "script"]), ["b"]]) == ["a", "b"]


def test_gitlab_file_keeps_its_comments_when_test_jobs_are_added() -> None:
    existing = """# Team pipeline: build, then deploy.
stages: [test, deploy]

unit:
  stage: test
  script:
    - pytest -q
deploy:
  stage: deploy
  script: [echo deploy]  # production only
"""
    st = stack(["cli/go.mod", "cli/run_test.go", "pyproject.toml", "tests/test_a.py"])
    p, doc = gitlab(existing, st)
    assert "leuchtfeuer:test:unit" in doc and "leuchtfeuer:test:go-cli" in doc
    assert p.ci.startswith("# Team pipeline: build, then deploy.\n")
    assert "  script: [echo deploy]  # production only\n" in p.ci
    assert p.ci.count(pipelines.GITLAB_HEADER.split("\n")[0]) == 1


def test_github_workflow_keeps_its_layout_when_test_jobs_are_added() -> None:
    lines = pipelines.render_github([], "main").split("\n")
    at = next(i for i, line in enumerate(lines) if line.split(":")[0].strip("\"'") == "on")
    rendered = "\n".join([*lines[: at + 1], "  # the team's note on the triggers", *lines[at + 1 :]])
    p = testjobs.plan("github", rendered, stack(["cli/go.mod", "cli/run_test.go"], "github"))
    assert "lf-test-go-cli" in pipelines.load(p.ci)["jobs"]
    assert "\n  # the team's note on the triggers\n" in p.ci
    assert p.ci.count(pipelines.GITHUB_HEADER.split("\n")[0]) == 1


def test_new_test_jobs_pull_through_the_image_mirror(monkeypatch: pytest.MonkeyPatch) -> None:
    options = pipelines.PipelineOptions(image_mirror="registry.internal/mirror")
    mirrored = pipelines.mirror_image(str(testjobs.runner_image("go")), options.image_mirror)
    assert mirrored.startswith("registry.internal/mirror/")
    existing = pipelines.render_gitlab(["ruff"], "lint:\n  script: [ruff check .]\n")
    p = testjobs.plan("gitlab", existing, stack(["cli/go.mod", "cli/run_test.go"]), options=options)
    assert pipelines.load(p.ci)["leuchtfeuer:test:go-cli"]["image"]["name"] == mirrored
    gh = testjobs.plan(
        "github",
        pipelines.render_github([], "main"),
        stack(["cli/go.mod", "cli/run_test.go"], "github"),
        options=options,
    )
    steps = pipelines.load(gh.ci)["jobs"]["lf-test-go-cli"]["steps"]
    assert f"--entrypoint sh {mirrored} " in steps[1]["run"]
    # without options: the installation's settings
    monkeypatch.setattr(pipelines.PipelineOptions, "from_settings", classmethod(lambda cls: options))
    p = testjobs.plan("gitlab", existing, stack(["cli/go.mod", "cli/run_test.go"]))
    assert pipelines.load(p.ci)["leuchtfeuer:test:go-cli"]["image"]["name"] == mirrored


def test_merge_reports_leaves_a_config_over_the_yaml_limits_alone() -> None:
    names = "abcdefg"
    bomb = "a: &a [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"{names[i + 1]}: &{names[i + 1]} [{', '.join([f'*{names[i]}'] * 10)}]\n" for i in range(6)
    )
    assert testjobs.merge_reports(bomb, [{"format": "lcov", "path": "x.info"}], []) == bomb


OHANA_CI = """name: CI/CD
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
jobs:
  test:
    name: Typecheck & Test
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: server
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
          cache: 'npm'
          cache-dependency-path: server/package-lock.json
      - name: Install dependencies
        run: npm ci
      - name: Run tests
        run: npm run test
  build:
    runs-on: ubuntu-latest
    needs: [test]
    steps:
      - run: docker build server
"""
VITEST = json.dumps({"scripts": {"test": "vitest run"}, "devDependencies": {"vitest": "4.1.0"}})


def test_github_test_jobs_in_subdirectories_reach_the_upload_job() -> None:
    """A monorepo whose test jobs run in a project directory (`defaults.run.working-directory`): the copies write
    their reports below the workspace's `.leuchtfeuer/tests`, the upload job needs them and downloads their
    `lf-test-*` artifacts there, and `.leuchtfeuer.yml` reads them; regenerating the Leuchtfeuer jobs (an update of
    the scans, the standard check) keeps all of it."""
    from app.services import pipeline_standard, repoconfig

    files = ["server/package.json", "server/package-lock.json", "server/tests/a.test.ts", "relay/package.json"]
    st = stack(files, "github", {"server/package.json": VITEST}, ci=OHANA_CI)
    p = testjobs.plan("github", pipelines.render_github(["eslint", "tsc"], "main"), st)
    ci = testjobs.wire("github", p.ci, p.jobs)
    doc = pipelines.load(ci)
    copy = doc["jobs"]["lf-test-test"]
    assert copy["defaults"]["run"]["working-directory"] == "server"
    collect = _run_of(copy, "Collect the test reports for Leuchtfeuer")
    assert (
        '"$GITHUB_WORKSPACE/server"' in collect and '"$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/lcov"' in collect
    )
    keep = copy["steps"][-1]
    assert keep["with"]["path"] == ".leuchtfeuer/tests" and keep["with"]["name"] == "lf-test-test"
    up = doc["jobs"]["leuchtfeuer"]
    assert "lf-test-test" in up["needs"]
    download = [s for s in up["steps"] if (s.get("with") or {}).get("pattern") == "lf-test-*"]
    assert download and download[0]["with"]["path"] == ".leuchtfeuer/tests"
    # the reports' directory per job matches the glob .leuchtfeuer.yml lists
    config = testjobs.merge_reports(repoconfig.render_config(["eslint", "tsc"], {}), p.coverage, p.junit)
    assert testjobs.report_globs()["lcov"] in config
    assert {"format": "lcov", "path": ".leuchtfeuer/tests/*/lcov/*.info"} in p.coverage
    # regenerated: the download step and the needs come back
    again = pipeline_standard._expected_text("github", ci, ["eslint", "tsc"], "main")
    up = pipelines.load(again)["jobs"]["leuchtfeuer"]
    assert (
        any((s.get("with") or {}).get("pattern") == "lf-test-*" for s in up["steps"]) and "lf-test-test" in up["needs"]
    )
    assert pipeline_standard.compare("github", ci, ["eslint", "tsc"])["state"] == "current"


# --- JUnit reports ------------------------------------------------------------------------------------------
JUNIT_DIR = "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/junit"


def _web_job(command: str, pkg: dict[str, Any]) -> tuple[testjobs.Plan, dict[str, Any]]:
    """A GitLab test job in web/ running ``command``, copied with the given package.json."""
    st = stack(
        ["web/package.json", "web/package-lock.json", "web/src/a.test.ts"],
        manifests={"web/package.json": json.dumps(pkg)},
    )
    return gitlab(f"web:\n  script: ['cd web && npm ci && {command}']\n", st)


def test_vitest_through_the_npm_script_writes_a_junit_report() -> None:
    pkg = {"scripts": {"test": "vitest run"}, "devDependencies": {"vitest": "4.1.0", "@vitest/coverage-v8": "4.1.0"}}
    p, doc = _web_job("npm test", pkg)
    copy = doc["leuchtfeuer:test:web"]
    assert copy["script"] == [
        f'cd web && npm ci && mkdir -p "{JUNIT_DIR}" && npm test -- --coverage.enabled --coverage.reporter=lcov '
        f'--coverage.reportOnFailure --reporter=default --reporter=junit --outputFile.junit="{JUNIT_DIR}/vitest-1.xml"'
    ]
    assert copy["artifacts"]["paths"] == [".leuchtfeuer/tests/"]  # the upload job downloads the directory
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]
    assert "no JUnit report" not in p.outcomes[0]["detail"]


def test_vitest_called_directly_keeps_the_teams_reporter() -> None:
    _, doc = _web_job("npx vitest run --reporter=verbose", {"devDependencies": {"@vitest/coverage-v8": "5.0.1"}})
    (line,) = doc["leuchtfeuer:test:web"]["script"]
    assert line.endswith(
        "npx vitest run --coverage.enabled --coverage.reporter=lcov --coverage.reportOnFailure "
        f'--reporter=junit --outputFile.junit="{JUNIT_DIR}/vitest-1.xml" --reporter=verbose'
    )
    assert "--reporter=default" not in line  # the team's console reporter stays
    # a test command with a JUnit reporter of its own is left alone
    _, doc = _web_job(
        "npx vitest run --reporter=junit --outputFile=out.xml", {"devDependencies": {"@vitest/coverage-v8": "5.0.1"}}
    )
    assert doc["leuchtfeuer:test:web"]["script"][0].count("--reporter=junit") == 1


def test_jest_writes_a_junit_report_only_with_jest_junit() -> None:
    with_reporter = {"scripts": {"test": "jest --ci"}, "devDependencies": {"jest": "30.2.0", "jest-junit": "16.0.0"}}
    p, doc = _web_job("npm test", with_reporter)
    assert doc["leuchtfeuer:test:web"]["script"] == [
        f'cd web && npm ci && mkdir -p "{JUNIT_DIR}" && JEST_JUNIT_OUTPUT_FILE="{JUNIT_DIR}/jest-1.xml" npm test -- '
        "--coverage --coverageReporters=lcov --reporters=default --reporters=jest-junit"
    ]
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]
    p, doc = _web_job("npm test", {"scripts": {"test": "jest --ci"}, "devDependencies": {"jest": "30.2.0"}})
    assert doc["leuchtfeuer:test:web"]["script"] == [
        "cd web && npm ci && npm test -- --coverage --coverageReporters=lcov"
    ]
    assert p.junit == []
    assert (
        "no JUnit report: Jest writes a JUnit report only with jest-junit; add it to the devDependencies of "
        "web/package.json" in p.outcomes[0]["detail"]
    )


def test_pytest_and_go_details() -> None:
    _, doc = gitlab("unit:\n  script: [pytest -q]\n", stack(["pyproject.toml", "tests/test_a.py"]))
    assert f'--junitxml="{JUNIT_DIR}/junit-1.xml"' in doc["leuchtfeuer:test:unit"]["script"][0]
    # go test -v keeps its verbose output; -json is the team's machine output and stays as it is
    p, doc = gitlab("go:\n  script: [go test -v -race ./...]\n", stack(["go.mod", "a_test.go"]))
    assert (
        f'lf_go_test "{JUNIT_DIR}/go-1.xml" standard-verbose -coverprofile=' in doc["leuchtfeuer:test:go"]["script"][0]
    )
    p, doc = gitlab("go:\n  script: [go test -json ./... > out.json]\n", stack(["go.mod", "a_test.go"]))
    assert "lf_go_test" not in doc["leuchtfeuer:test:go"]["script"][0]
    assert "no JUnit report: `go test -json` keeps its output" in p.outcomes[0]["detail"]


def test_gotestsum_comes_from_the_catalog_through_the_download_mirror() -> None:
    g = testjobs.settings()["gotestsum"]
    setup = testjobs.gotestsum_setup()
    assert setup is not None and setup.startswith("{ ") and setup.endswith("; }")
    for asset in g["assets"].values():
        assert f"lf_gn={asset['name']} lf_gs={asset['sha256']};;" in setup
    assert f'"{g["url"]}/$lf_gn"' in setup
    mirrored = testjobs.gotestsum_setup("https://mirror.example/gh")
    assert mirrored is not None and "https://github.com/" not in mirrored
    assert '"https://mirror.example/gh/gotestyourself/gotestsum/releases/download/' in mirrored
    options = pipelines.PipelineOptions(download_mirror="https://mirror.example/gh")
    p = testjobs.plan(
        "gitlab",
        pipelines.render_gitlab([], "go:\n  script: [go test ./...]\n"),
        stack(["go.mod", "a_test.go"]),
        options=options,
    )
    assert "https://mirror.example/gh/gotestyourself/" in pipelines.load(p.ci)["leuchtfeuer:test:go"]["script"][0]


def _fake_bin(path: Any, name: str, body: str) -> None:
    f = path / name
    f.write_text("#!/bin/sh\n" + body + "\n")
    f.chmod(0o755)


@pytest.mark.parametrize("gotestsum", [True, False])
def test_the_go_test_wrapper_keeps_the_exit_code(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, gotestsum: bool
) -> None:
    """The generated line runs offline against fakes: with a gotestsum whose checksum matches it writes the JUnit
    file and exits with the tests' code; without one (download failed) go test runs as written."""
    import hashlib
    import subprocess
    import tarfile

    bin_dir, release = tmp_path / "bin", tmp_path / "release"
    bin_dir.mkdir()
    release.mkdir()
    tool = release / "gotestsum"
    tool.write_text(
        '#!/bin/sh\necho "gotestsum $*"; while [ "$1" != -- ]; do [ "$1" = --junitfile ] && echo '
        '"<testsuites/>" > "$2"; shift; done; exit 3\n'
    )
    tool.chmod(0o755)
    archive = release / "gotestsum_9.9.9_linux_amd64.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(tool, arcname="gotestsum")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest() if gotestsum else "0" * 64
    catalog = {
        "version": "9.9.9",
        "url": "https://github.com/example/gotestsum/releases/download/v9.9.9",
        "assets": {"linux-amd64": {"name": archive.name, "sha256": digest}},
    }
    monkeypatch.setattr(testjobs, "settings", lambda: {"gotestsum": catalog})
    _fake_bin(bin_dir, "uname", 'case "$1" in -s) echo Linux;; -m) echo x86_64;; esac')
    _fake_bin(bin_dir, "curl", f'while [ "$1" != -o ]; do shift; done; cp "{archive}" "$2"')
    _fake_bin(bin_dir, "go", 'echo "go $*"; exit 4')
    a = testjobs._Analyzer(testjobs.Context("gitlab", [], set(), {}, {}), "$CI_PROJECT_DIR")
    (line,) = a.run(["go test -run TestX ./..."], ".").lines
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "CI_PROJECT_DIR": str(tmp_path / "ws"),
        "LF_TEST_ID": "go",
        "TMPDIR": str(tmp_path / "tmp"),
    }
    out = subprocess.run(["/bin/sh", "-ec", line], env=env, capture_output=True, text=True, timeout=60)
    junit = tmp_path / "ws/.leuchtfeuer/tests/go/junit/go-1.xml"
    if gotestsum:
        assert out.returncode == 3 and junit.read_text().strip() == "<testsuites/>"
        assert out.stdout.startswith(f"gotestsum --junitfile {junit} --format standard-quiet -- -coverprofile=")
        assert out.stdout.endswith(" -run TestX ./...\n")
    else:
        assert out.returncode == 4 and not junit.exists() and "without a JUnit report" in out.stderr
        assert out.stdout.startswith("go test -coverprofile=") and out.stdout.endswith(" -run TestX ./...\n")


def test_xcodebuild_and_ng_test_explain_the_missing_junit_report() -> None:
    pkg = json.dumps(
        {"scripts": {"test": "ng test"}, "devDependencies": {"vitest": "5.0.1", "@vitest/coverage-v8": "5.0.1"}}
    )
    st = stack(
        ["web/package.json", "web/angular.json", "web/src/a.spec.ts"],
        manifests={"web/package.json": pkg, "web/angular.json": ANGULAR},
    )
    p, _ = gitlab("web:\n  script: ['cd web && npm test']\n", st)
    assert "no JUnit report: `ng test` gets no JUnit report from Leuchtfeuer" in p.outcomes[0]["detail"]
    assert p.junit == []
    p, doc = gitlab("ios:\n  script: [xcodebuild test -scheme App]\n", stack(["Package.swift"]))
    assert "no JUnit report: `xcodebuild test` writes its results to an .xcresult bundle" in p.outcomes[0]["detail"]
    assert "/junit/" not in json.dumps(doc["leuchtfeuer:test:ios"])


# Leuchtfeuer test jobs an older generator wrote (coverage only), as committed in repositories.
OLD_GITHUB = """name: Leuchtfeuer
on: [push]
jobs:
  lf-test-test:
    name: 'Leuchtfeuer tests: Typecheck & Test'
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: server
    steps:
    - uses: actions/checkout@v4
    - run: npm ci
    - name: Run tests
      run: VITEST_RUN
    - name: Dev server
      run: npm run dev
    env:
      LF_TEST_ID: test
  lf-test-go-cli:
    runs-on: ubuntu-latest
    env:
      LF_TEST_ID: go-cli
    steps:
    - name: Go tests
      run: docker run --rm golang -ec "$LF_SCRIPT"
      env:
        LF_SCRIPT: |-
          cd "cli"
          GO_RUN
  unit:
    runs-on: ubuntu-latest
    steps:
    - run: npm test -- --coverage.enabled --coverage.reporter=lcov
""".replace(
    "VITEST_RUN",
    "npm install --no-save --no-audit --no-fund @vitest/coverage-v8@4.1.12 && npm test -- --coverage.enabled "
    "--coverage.reporter=lcov",
).replace(
    "GO_RUN",
    'mkdir -p "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/go" && go test '
    '-coverprofile="$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/go/coverage-1.out" ./...',
)


def test_older_leuchtfeuer_test_jobs_get_junit_reports_and_team_jobs_stay() -> None:
    root = "$GITHUB_WORKSPACE/.leuchtfeuer/tests/$LF_TEST_ID/junit"
    text, changed = testjobs.upgrade_test_jobs("github", OLD_GITHUB, testjobs.Context("github", [], set(), {}, {}))
    assert changed == ["lf-test-test", "lf-test-go-cli"]
    new, old = pipelines.load(text)["jobs"], pipelines.load(OLD_GITHUB)["jobs"]
    assert new["unit"] == old["unit"]  # not the generator's: untouched
    steps = new["lf-test-test"]["steps"]
    assert steps[2]["run"] == (
        f'npm install --no-save --no-audit --no-fund @vitest/coverage-v8@4.1.12 && mkdir -p "{root}" && npm test -- '
        f'--coverage.reportOnFailure --reporter=default --reporter=junit --outputFile.junit="{root}/vitest-1.xml" '
        "--coverage.enabled --coverage.reporter=lcov"
    )
    assert steps[3] == old["lf-test-test"]["steps"][3]  # npm run dev is no test command
    script = new["lf-test-go-cli"]["steps"][0]["env"]["LF_SCRIPT"].split("\n")
    assert script[0] == 'cd "cli"'
    assert f'lf_go_test "{root}/go-1.xml" standard-quiet -coverprofile=' in script[1]
    assert testjobs.upgrade_test_jobs("github", text) == (text, [])  # idempotent
    # a job with its JUnit report but without reportOnFailure (Vitest writes no coverage when a test fails)
    older = text.replace("--coverage.reportOnFailure ", "")
    again, changed = testjobs.upgrade_test_jobs("github", older)
    assert changed == ["lf-test-test"] and again == text
    # leuchtfeuer init without test detection: the same, and .leuchtfeuer.yml reads the JUnit reports
    p = testjobs.existing("github", OLD_GITHUB)
    assert pipelines.load(p.ci)["jobs"]["lf-test-test"]["steps"][2]["run"] == steps[2]["run"]
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]


def test_older_gitlab_test_jobs_get_junit_reports_when_regenerated() -> None:
    old = (
        "leuchtfeuer:test:unit:\n  stage: test\n  variables: {LF_TEST_ID: unit}\n  before_script: [cd backend]\n"
        "  script:\n"
        '    - mkdir -p "$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/cobertura" && pytest --cov '
        '--cov-report=xml:"$CI_PROJECT_DIR/.leuchtfeuer/tests/$LF_TEST_ID/cobertura/coverage-1.xml"\n'
        "unit-tests:\n  script: [pytest -q]\n"
    )
    st = stack(["backend/pyproject.toml", "backend/tests/test_a.py"])
    p, doc = gitlab(old, st)
    line = doc["leuchtfeuer:test:unit"]["script"][0]
    assert f'/cobertura" && mkdir -p "{JUNIT_DIR}" && pytest --junitxml="{JUNIT_DIR}/junit-1.xml" --cov ' in line
    outcome = next(o for o in p.outcomes if o["job"] == "leuchtfeuer:test:unit")
    assert outcome["action"] == "used" and "JUnit options added" in outcome["detail"]
    assert p.junit == [".leuchtfeuer/tests/*/junit/*.xml"]
    again = testjobs.plan("gitlab", pipelines.render_gitlab(["ruff"], p.ci), st)
    assert again.ci == p.ci
