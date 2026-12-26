from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
import yaml

from app.core.canonical import canonical_hash
from app.services import profiles, repoconfig, sbom
from app.services.coverage import parse_go, parse_lcov
from app.services.gates import GATE_TYPES, evaluate_release_gates, evaluate_scan_gates
from app.services.kpis import grade_by_max, grade_by_min, grade_by_severity
from app.services.releases import parse_grype
from app.services.severity import map_kpi, map_severity
from app.services.vex import split_ref


def test_canonical_hash_independent_of_key_order() -> None:
    assert canonical_hash({"b": 1, "a": [1, {"y": 2, "x": 1}]}) == canonical_hash({"a": [1, {"x": 1, "y": 2}], "b": 1})


def test_profile_merge_and_overridden_paths() -> None:
    base = profiles.default_profile()
    over = {"gates": [{"id": "no_new_critical_high", "max_count": 2}], "thresholds": {"coverage": {"A": 90}}}
    eff = profiles.deep_merge(base, over)
    gate = next(g for g in eff["gates"] if g["id"] == "no_new_critical_high")
    assert gate["max_count"] == 2 and gate["min_severity"] == "high"
    assert eff["thresholds"]["coverage"] == {"A": 90, "B": 70, "C": 50, "D": 30}
    assert sorted(profiles.overridden_paths(over)) == ["gates.no_new_critical_high.max_count", "thresholds.coverage.A"]


def test_severity_and_kpi_mapping() -> None:
    p = profiles.default_profile()
    assert map_severity(p, "ruff", "lint", "F821", "warning", {}, {}) == "high"
    assert map_severity(p, "ruff", "lint", "S105", "warning", {}, {}) == "medium"
    assert map_severity(p, "ruff", "lint", "E501", "error", {}, {}) == "low"
    assert map_severity(p, "ruff", "lint", "F401", "error", {}, {}) == "medium"
    assert map_severity(p, "eslint", "lint", "no-unused-vars", "error", {}, {}) == "medium"
    assert map_severity(p, "eslint", "lint", "semi", "warning", {}, {}) == "low"
    assert map_severity(p, "mypy", "typecheck", "arg-type", "error", {}, {}) == "high"
    assert map_severity(p, "grype", "sca", "CVE-1", "error", {}, {"security-severity": "9.8"}) == "critical"
    assert map_severity(p, "gitleaks", "secrets", "aws", "note", {}, {}) == "high"
    assert map_severity(p, "bandit", "sast", "B602", "warning", {"issue_severity": "LOW"}, {}) == "low"
    assert map_kpi(p, "ruff", "lint", "F401", []) == "reliability"
    assert map_kpi(p, "ruff", "lint", "E501", []) == "maintainability"
    assert map_kpi(p, "eslint", "lint", "no-eval", ["security"]) == "security"
    assert map_kpi(p, "mypy", "typecheck", "arg-type", []) == "reliability"


def test_grades() -> None:
    th = profiles.default_profile()["thresholds"]
    assert grade_by_severity(th["security"], None) == "A"
    assert grade_by_severity(th["security"], "low") == "B"
    assert grade_by_severity(th["security"], "critical") == "E"
    assert grade_by_max(th["maintainability"], 4) == "A"
    assert grade_by_max(th["maintainability"], 60) == "E"
    assert grade_by_min(th["coverage"], 85) == "A"
    assert grade_by_min(th["coverage"], 10) == "E"


def test_sbom_parse_diff_and_licenses() -> None:
    old = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "type": "library",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {"type": "library", "name": "left-pad", "version": "1.0.0", "purl": "pkg:npm/left-pad@1.0.0"},
        ],
    }
    new = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "name": "requests",
                "versionInfo": "2.32.3",
                "licenseConcluded": "Apache-2.0",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.32.3"}],
            },
            {
                "name": "evil",
                "versionInfo": "1.0",
                "licenseConcluded": "AGPL-3.0-only",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/evil@1.0"}],
            },
        ],
    }
    a, b = sbom.parse_any(old), sbom.parse_any(new)
    d = sbom.diff(a, b)
    assert d["added"] == [{"type": "npm", "name": "evil", "version": "1.0"}]
    assert d["removed"] == [{"type": "npm", "name": "left-pad", "version": "1.0.0"}]
    assert d["upgraded"] == [{"type": "pypi", "name": "requests", "from": "2.31.0", "to": "2.32.3"}]
    viol = sbom.license_violations(b, [], profiles.default_profile()["licenses"]["deny"])
    assert [v["name"] for v in viol] == ["evil"]
    assert sbom.license_violations(b, ["MIT"], [])[0]["reason"] == "not_allowed"


def test_grype_parse_and_release_gate() -> None:
    doc = {
        "matches": [
            {
                "vulnerability": {
                    "id": "GHSA-xxxx",
                    "severity": "Critical",
                    "fix": {"versions": ["1.2.3"], "state": "fixed"},
                    "epss": [{"epss": 0.97}],
                    "knownExploited": [{"cve": "CVE-2026-1"}],
                },
                "relatedVulnerabilities": [{"id": "CVE-2026-1"}],
                "artifact": {"name": "openssl", "version": "1.0", "type": "deb", "purl": "pkg:deb/openssl@1.0"},
            },
            {
                "vulnerability": {"id": "CVE-2026-2", "severity": "Negligible", "fix": {"versions": []}},
                "artifact": {"name": "zlib", "version": "1", "type": "deb"},
            },
        ]
    }
    m = parse_grype(doc)
    assert m[0]["severity"] == "critical" and m[0]["kev"] and m[0]["epss"] == 0.97
    assert m[0]["aliases"] == ["CVE-2026-1"] and m[0]["fixed_version"] == "1.2.3"
    assert m[1]["severity"] == "info" and m[1]["fixed_version"] is None
    gates = evaluate_release_gates(profiles.default_profile(), m)
    assert gates[0]["passed"] is False
    m[0]["vex_status"] = "not_affected"
    assert evaluate_release_gates(profiles.default_profile(), m)[0]["passed"] is True


def test_coverage_parsers() -> None:
    lcov = "SF:src/a.ts\nDA:1,1\nDA:2,0\nend_of_record\n"
    data = parse_lcov(lcov)
    assert data.overall() == 50.0
    assert data.changed({"src/a.ts": [[2, 2]]}) == 0.0
    go = "mode: set\ngithub.com/x/y/pkg/a.go:3.10,5.2 2 1\n"
    assert parse_go(go).lines["github.com/x/y/pkg/a.go"] == {3: 1, 4: 1, 5: 1}


def test_xml_with_entities_is_rejected() -> None:
    from app.services.coverage import parse_junit

    with pytest.raises(ValueError):
        parse_junit('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><testsuite>&e;</testsuite>')


def test_proposed_scans_and_config_generation() -> None:
    langs = ["typescript", "javascript", "python", "dockerfile", "kubernetes", "helm", "shell"]
    stack = repoconfig.stack_of(langs)
    assert set(stack["languages"]) == set(langs)
    tools = repoconfig.propose_tools(profiles.default_profile(), stack)
    assert {"ruff", "eslint", "tsc", "gitleaks", "opengrep", "hadolint", "checkov", "shellcheck"} <= set(tools)
    assert "gosec" not in tools and "golangci-lint" not in tools
    cfg = repoconfig.render_config(tools, stack)
    assert repoconfig.validate_config(cfg) == []
    assert yaml.safe_load(cfg)["tools"]["ruff"]["enabled"] is True
    assert repoconfig.validate_config("version: 2\nfoo: 1\n")
    assert "  ruff:  # Python · Lint\n" in cfg
    assert "  gitleaks:  # Every repository · Secrets\n" in cfg


def test_swift_and_objective_c_stack() -> None:
    from app.services import pipelines

    stack = repoconfig.stack_of({"swift": 2, "objective-c": 2})
    tools = repoconfig.propose_tools(profiles.default_profile(), stack)
    assert {"mobsfscan", "swiftlint", "lizard", "gitleaks", "opengrep"} <= set(tools)
    assert "ruff" not in tools and "gosec" not in tools
    cfg = repoconfig.render_config(tools, stack)
    assert repoconfig.validate_config(cfg) == []
    assert "  swiftlint:  # Swift, SwiftUI & Objective-C · Lint\n" in cfg
    assert "  mobsfscan:  # Swift, SwiftUI & Objective-C · SAST (code security)\n" in cfg

    # Objective-C alone: the iOS security rules run, SwiftLint does not apply.
    objc = repoconfig.propose_tools(profiles.default_profile(), repoconfig.stack_of(["objective-c"]))
    assert "mobsfscan" in objc and "swiftlint" not in objc

    jobs = pipelines.gitlab_jobs(tools)
    assert jobs["leuchtfeuer:swiftlint"]["image"]["name"] == "ghcr.io/realm/swiftlint:0.65.1"
    # mobsfscan and lizard share the Python image, so they share a job
    script = "\n".join(jobs["leuchtfeuer:python"]["script"])
    assert "mobsfscan==1.1.0" in script and "--type ios" in script and "$LF_REPORTS/mobsfscan.sarif" in script
    assert "$LF_REPORTS/lizard.csv" in script
    assert "$LF_REPORTS/swiftlint.sarif" in "\n".join(jobs["leuchtfeuer:swiftlint"]["script"])
    wf = pipelines.load(pipelines.render_github(tools, "main"))
    assert wf is not None and {"lf-swiftlint", "lf-python"} <= set(wf["jobs"])
    assert "lf-mobsfscan" not in wf["jobs"] and "lf-lizard" not in wf["jobs"]


def test_every_catalog_tool_belongs_to_a_pack() -> None:
    from app.core.catalog import CATEGORIES, SCAN_TYPE_LABELS, load_catalog, packs, tools_by_id

    tools = tools_by_id()
    pack_ids = [p["id"] for p in packs()]
    assert len(pack_ids) == len(set(pack_ids))
    in_packs = {t for p in packs() for t in p["tools"]}
    assert in_packs <= set(tools), "packs may only reference catalog tools"
    assert set(tools) <= in_packs, "every catalog tool must be reachable through a pack"
    assert set(SCAN_TYPE_LABELS) == set(CATEGORIES)
    assert all(t["category"] in CATEGORIES for t in load_catalog()["tools"])


def test_precommit_bundle_only_holds_fast_offline_single_file_tools() -> None:
    from app.core.catalog import load_catalog, tools_by_id

    tools = tools_by_id()
    bundle = load_catalog()["precommit"]["tools"]
    assert len(bundle) == len(set(bundle)) and set(bundle) <= set(tools)
    assert "gitleaks" in bundle, "a secret must be stopped before it is committed"
    # Dependency, SBOM, type check, complexity and server-side scans need the whole project, a
    # database or the network; they stay in the pipeline.
    assert all(tools[t]["category"] in {"secrets", "sast", "lint", "iac"} for t in bundle)
    assert not {"opengrep", "mobsfscan", "gosec", "golangci-lint", "checkov"} & set(bundle)


def test_scan_summary_groups_tools_by_pack_and_scan_type() -> None:
    summary = repoconfig.scan_summary(["gitleaks", "opengrep", "bandit", "ruff", "mypy", "lizard"])
    assert summary == [
        ("Every repository", ["Secrets", "SAST (code security)"]),
        ("Python", ["SAST (code security)", "Lint", "Type check", "Complexity and duplication"]),
    ]
    assert repoconfig.scan_summary([]) == []


def test_gitlab_pipeline_keeps_existing_jobs_and_uses_public_images() -> None:
    from app.services import pipelines

    existing = "stages: [build, verify]\nbuild:\n  stage: build\n  script: [make]\n"
    out = pipelines.render_gitlab(["ruff", "gitleaks", "grype", "mypy"], existing)
    doc = yaml.safe_load(out)
    assert doc["build"]["script"] == ["make"]
    assert doc["stages"] == ["build", "verify", "leuchtfeuer"]
    ruff = doc["leuchtfeuer:ruff"]
    assert ruff["image"]["name"] == "ghcr.io/astral-sh/ruff:0.17.5-alpine"
    assert any("ruff.sarif" in line for line in ruff["script"])
    assert ruff["artifacts"]["paths"] == [".leuchtfeuer/reports"]
    assert "leuchtfeuer:gitleaks" not in doc  # gitleaks runs inside the upload job
    assert doc["leuchtfeuer:grype"]["image"]["name"].startswith("anchore/grype:")
    assert any("mypy==" in line for line in doc["leuchtfeuer:python"]["script"])
    upload = doc["leuchtfeuer"]
    assert upload["image"]["name"].startswith("ghcr.io/gitleaks/gitleaks:")
    assert {n["job"] for n in upload["needs"]} == {"leuchtfeuer:ruff", "leuchtfeuer:grype", "leuchtfeuer:python"}
    assert any("api/v1/downloads/cli/linux/" in line for line in upload["script"])
    assert any(
        line.endswith('leuchtfeuer run --reports-dir .leuchtfeuer/reports --trigger "$LEUCHTFEUER_TRIGGER" || lf_rc=$?')
        for line in upload["script"]
    )
    assert upload["script"][-1] == 'exit "$lf_rc"'
    assert upload["artifacts"]["reports"]["codequality"] == ".leuchtfeuer/gl-code-quality-report.json"
    # regenerating replaces the Leuchtfeuer jobs instead of duplicating them
    again = yaml.safe_load(pipelines.render_gitlab(["ruff"], out))
    assert "leuchtfeuer:python" not in again and "leuchtfeuer:grype" not in again
    assert again["stages"].count("leuchtfeuer") == 1
    fresh = yaml.safe_load(pipelines.render_gitlab(["ruff"], None))
    assert fresh["stages"] == ["leuchtfeuer"]


def test_scan_jobs_cache_their_tools_and_merge_request_runs_are_interruptible() -> None:
    from app.services import pipelines

    tools = ["ruff", "gosec", "golangci-lint", "grype", "opengrep", "mypy", "eslint", "gitleaks"]
    jobs = pipelines.gitlab_jobs(tools)
    assert all(
        job["rules"] == pipelines.GITLAB_RULES for name, job in jobs.items() if name != "leuchtfeuer:report-failure"
    )
    assert "cache" not in jobs["leuchtfeuer:ruff"] and "cache" not in jobs["leuchtfeuer"]  # nothing to keep
    for name, env in {
        "leuchtfeuer:gosec": 'GOMODCACHE="$PWD/.leuchtfeuer/cache/go/mod" GOCACHE="$PWD/.leuchtfeuer/cache/go/build"',
        "leuchtfeuer:golangci-lint": 'GOLANGCI_LINT_CACHE="$PWD/.leuchtfeuer/cache/golangci-lint"',
        "leuchtfeuer:grype": 'GRYPE_DB_CACHE_DIR="$PWD/.leuchtfeuer/cache/grype"',
        "leuchtfeuer:opengrep": 'LF_OPENGREP_CACHE="$PWD/.leuchtfeuer/cache/opengrep"',
        "leuchtfeuer:python": 'PIP_CACHE_DIR="$PWD/.leuchtfeuer/cache/pip"',
        "leuchtfeuer:node": 'npm_config_cache="$PWD/.leuchtfeuer/cache/npm"',
    }.items():
        job = jobs[name]
        assert job["cache"]["paths"] == [".leuchtfeuer/cache/"] and job["cache"]["when"] == "always", name
        assert job["cache"]["key"].startswith(name.replace(":", "-") + "@"), name
        exports = next(line for line in job["script"] if line.startswith("mkdir -p .leuchtfeuer/cache && export "))
        assert env in exports, name
        # the caches are set before the first install or scan line
        assert job["script"].index(exports) < 2, name
    assert "-modcacherw" in "\n".join(jobs["leuchtfeuer:gosec"]["script"])
    # grype does not scan its own DB; opengrep reuses the verified binary
    assert "--exclude './.leuchtfeuer/**'" in "\n".join(jobs["leuchtfeuer:grype"]["script"])
    opengrep = "\n".join(jobs["leuchtfeuer:opengrep"]["script"])
    assert 'lf_og="${LF_OPENGREP_CACHE:-/tmp}/opengrep-1.33.1"' in opengrep
    assert opengrep.count("sha256sum -c -") == 2 and 'install -m 0755 "$lf_og" /usr/local/bin/opengrep' in opengrep
    # a new tool version starts a new cache
    key = jobs["leuchtfeuer:grype"]["cache"]["key"]
    grype = [t for t in pipelines.step_tools(["grype"])]
    assert pipelines.cache_key("grype", grype) == key
    assert pipelines.cache_key("grype", [{**grype[0], "version": "9.9.9"}]) != key


# Gitleaks 8.30 rule generic-api-key (keyword, operator, value of 10+ characters, entropy above 3.5).
_GENERIC_API_KEY = re.compile(
    r"(?i)[\w.-]{0,50}?(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)"
    r"(?:[ \t\w.-]{0,20})[\s'\"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'\"\s=]{0,5}"
    r"([\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\x60'\"\s;]|\\[nr]|$)"
)


def _entropy(text: str) -> float:
    return -sum(c / len(text) * math.log2(c / len(text)) for c in Counter(text).values())


def test_generated_pipelines_pin_actions_and_hold_nothing_that_looks_like_a_secret() -> None:
    """The pipeline merge request's own quality gate scans the generated files: a cache key that reads as an
    API key (Gitleaks) or an action on a floating tag such as `@v4` (Grype: version 4.0.0, vulnerable) would
    fail it, and no fix round could help because every round regenerates the same jobs."""
    from app.services import pipelines

    tools = [t["id"] for t in pipelines.load_catalog()["tools"] if t.get("ci")]
    files = {"github": pipelines.render_github(tools, "main"), "gitlab": pipelines.render_gitlab(tools, None)}
    for kind, text in files.items():
        for line in text.splitlines():
            m = _GENERIC_API_KEY.search(line)
            assert not (m and _entropy(m.group(1)) > 3.5), (kind, line)
    uses = re.findall(r"uses: (\S+)(.*)", files["github"])
    assert uses
    for ref, comment in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref), ref
        assert re.fullmatch(r" # v\d+\.\d+\.\d+", comment), (ref, comment)
    # the old key format was flagged, so the check above does catch it
    # leuchtfeuer:ignore gitleaks:generic-api-key the old cache key format, no secret
    assert _GENERIC_API_KEY.search("        restore-keys: leuchtfeuer-gosec-52560496f8e7-")


def test_upload_script_retries_the_cli_download(tmp_path: Path) -> None:
    """The download survives a server redeploy (404 for a while) and picks the runner's architecture."""
    import subprocess

    from app.services import pipelines

    bin_dir = tmp_path / "stubs"
    bin_dir.mkdir()
    # Fake wget: fails twice (like a reverse proxy without a healthy backend), then writes the file.
    (bin_dir / "wget").write_text(
        '#!/bin/sh\necho "$@" >> "$STUB_LOG"\nn=$(wc -l < "$STUB_LOG")\n[ "$n" -ge 3 ] || exit 1\nprintf cli > "$3"\n'
    )
    (bin_dir / "sleep").write_text("#!/bin/sh\n")
    (bin_dir / "uname").write_text("#!/bin/sh\necho aarch64\n")
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)
    script = pipelines.upload_script()
    download = "\n".join(script[1:4])  # mkdir, URL, download loop
    log = tmp_path / "wget.log"
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "STUB_LOG": str(log),
        "LEUCHTFEUER_URL": "https://lf.example.test/",
    }
    done = subprocess.run(["/bin/sh", "-ec", download], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    assert len(calls) == 3 and done.stderr.count("retrying") == 2
    assert calls[0].endswith(" https://lf.example.test/api/v1/downloads/cli/linux/arm64")
    assert (tmp_path / ".leuchtfeuer/bin/leuchtfeuer").read_text() == "cli"

    log.unlink()
    (bin_dir / "wget").write_text('#!/bin/sh\necho "$@" >> "$STUB_LOG"\nexit 1\n')
    failed = subprocess.run(["/bin/sh", "-ec", download], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert failed.returncode == 1 and len(log.read_text().splitlines()) == 5
    assert "Cannot download the Leuchtfeuer CLI from https://lf.example.test/api/v1/downloads/cli/linux/arm64" in (
        failed.stderr
    )


def test_shared_job_installs_in_turn_and_scans_in_parallel(tmp_path: Path) -> None:
    """Tools that share an image share a job: installs one after another (a shared one once), scans in
    parallel; a failing tool does not stop the others, its version is still recorded, and the job fails."""
    import shutil
    import subprocess

    from app.services import pipelines

    def tool(tid: str, script: list[str]) -> dict[str, object]:
        return {
            "id": tid,
            "name": tid.upper(),
            "version": "1.0.0",
            "ci": {"script": script, "version": f"echo {tid} 1.0.0"},
        }

    shared = "pip install shared >> log"
    # a and b only finish when the other one runs at the same time
    meet = "i=0; until [ -f {0}.started ] || [ $i -ge 50 ]; do sleep 0.1; i=$((i+1)); done; [ -f {0}.started ]"
    group = [
        tool(
            "a",
            [
                shared,
                ": > a.started; " + meet.format("b"),
                'echo a > "$LF_REPORTS/a.json"',
            ],
        ),
        tool(
            "b",
            [
                shared,
                "pip install b >> log",
                ": > b.started; " + meet.format("a") + ' && echo b > "$LF_REPORTS/b.json"',
            ],
        ),
        tool("c", ["echo failing; false", 'echo c > "$LF_REPORTS/c.json"']),
        tool("d", ["pip install broken >> log && false", 'echo d > "$LF_REPORTS/d.json"']),
    ]
    script = pipelines.step_script(group)
    assert sum(shared in line for line in script) == 1  # a shared install runs once
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "pip").write_text('#!/bin/sh\necho "pip $*"\n')
    (stubs / "pip").chmod(0o755)
    work = tmp_path / "work"
    for shell_flags in (["-ec"], ["-c"]):  # GitHub runs `sh -ec`; GitLab sets -e itself
        work.mkdir()
        done = subprocess.run(
            ["/bin/sh", *shell_flags, "set -e\n" + "\n".join(script)],
            cwd=work,
            env={"PATH": f"{stubs}:/usr/bin:/bin", "LF_REPORTS": "reports", "LF_PARALLEL": "4"},
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode == 1 and "Failed steps: c d " in done.stderr, done.stderr
        assert (work / "log").read_text().splitlines() == ["pip install shared", "pip install b", "pip install broken"]
        assert {f.name for f in (work / "reports").iterdir()} == {
            "a.json",
            "b.json",
            "a.version",
            "b.version",
            "c.version",  # d's install failed: never scanned
        }
        assert (work / "reports/c.version").read_text() == "c 1.0.0\n"
        assert "== c\nfailing\n" in done.stdout  # each scan's output, printed when all are done
        shutil.rmtree(work)

    # One at a time (LF_PARALLEL=1): a waits for b in vain (b only starts after it) and fails.
    work.mkdir()
    one = subprocess.run(
        ["/bin/sh", "-ec", "\n".join(script)],
        cwd=work,
        env={"PATH": f"{stubs}:/usr/bin:/bin", "LF_REPORTS": "reports", "LF_PARALLEL": "1"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "Failed steps: a c d " in one.stderr, one.stderr
    # a single tool keeps its plain script
    single = pipelines.step_script([group[2]])
    assert single == [
        'mkdir -p "$LF_REPORTS"',
        "echo failing; false",
        'echo c > "$LF_REPORTS/c.json"',
        '{ echo c 1.0.0; } > "$LF_REPORTS/c.version" 2>&1 || true',
    ]
    assert pipelines.split_setup(tool("x", ["npm ci", "npx x"])) == (["npm ci"], ["npx x"])
    assert pipelines.split_setup(tool("y", ["pip install y"])) == ([], ["pip install y"])


def test_a_version_line_records_all_of_its_command(tmp_path: Path) -> None:
    """The version command may be several commands (Grype: its version, then its DB status): the version file
    gets the output of all of them, so the CLI reads the tool's version, not the DB schema's."""
    import subprocess

    from app.services import pipelines

    tool = {"id": "g", "ci": {"version": "echo 'Version: 0.121.3' && echo '{\"schemaVersion\": \"v6.1.10\"}'"}}
    subprocess.run(
        ["/bin/sh", "-ec", 'mkdir -p "$LF_REPORTS"\n' + pipelines.version_line(tool)],
        cwd=tmp_path,
        env={"PATH": "/usr/bin:/bin", "LF_REPORTS": "reports"},
        check=True,
    )
    assert (tmp_path / "reports/g.version").read_text() == 'Version: 0.121.3\n{"schemaVersion": "v6.1.10"}\n'


def test_catalog_steps_run_in_their_images() -> None:
    """Regressions from generated pipelines: flags the pinned version rejects, binaries off PATH, npm ci."""
    from app.core.catalog import tools_by_id
    from app.services import pipelines

    tools = tools_by_id()
    assert not any("--metrics" in line for line in tools["opengrep"]["ci"]["script"])  # removed from Opengrep
    # anchore's -debug images are distroless + busybox: the binary sits at /<tool>, not on PATH.
    for tool in ("grype", "syft"):
        ci = tools[tool]["ci"]
        assert ci["image"].endswith("-debug")
        assert ci["script"][-1].startswith(f"/{tool} "), ci["script"]
        assert ci["version"].startswith(f"/{tool} version"), ci["version"]
    # npm ci needs a lock file; repositories without one still get their dependencies.
    # In every Node project (monorepos: the outermost package.json directories and those with a lock file).
    for tool in ("eslint", "tsc"):
        install = tools[tool]["ci"]["script"][0]
        assert "[ -f package-lock.json ]" in install and "npm install" in install, install
        assert "for lf_d in $(find . " in install and pipelines.SETUP.match(install), install
        # The project's own installation runs; without one, the catalog's version (Renovate updates it there).
        scan = tools[tool]["ci"]["script"][-1]
        assert f"node_modules/.bin/{tool}" in scan and f"@{tools[tool]['version']} " in scan, scan


def test_every_catalog_step_pins_its_image() -> None:
    from app.core.catalog import load_catalog

    images: dict[str, str] = {}
    for t in load_catalog()["tools"]:
        ci = t.get("ci") or {}
        if ci.get("image"):
            image = ci["image"]
            assert ":" in image.rsplit("/", 1)[-1] and not image.endswith((":latest", ":main")), image
            assert any("$LF_REPORTS" in line for line in ci["script"]), t["id"]
            assert any(f"{t['id']}." in line or f"{t['id']}/" in line for line in ci["script"]), t["id"]
            # Every step records the version it ran, and pins the catalog's version (Renovate updates
            # only the `version` field, so a stale script fails here, and in pipelines the CLI reports
            # the drift). ESLint and tsc use the project's own installation.
            assert ci.get("version"), t["id"]
            if t.get("version_policy") != "project":
                pinned = " ".join([image, *ci["script"], ci["version"]])
                assert t["version"] in pinned, f"{t['id']}: step does not pin {t['version']}"
            # Tools in one job share its image.
            if ci.get("job"):
                assert images.setdefault(ci["job"], image) == image, t["id"]


def test_github_pipeline() -> None:
    from app.services import pipelines

    wf = pipelines.render_github(["ruff", "opengrep", "gitleaks", "syft", "eslint", "tsc"], "main")
    ok, errors = repoconfig.lint_github_workflow(wf)
    assert ok, errors
    doc = yaml.safe_load(wf)
    assert set(doc["jobs"]) == {"lf-ruff", "lf-opengrep", "lf-syft", "lf-node", "leuchtfeuer", "lf-report-failure"}
    run = next(s for s in doc["jobs"]["lf-ruff"]["steps"] if "run" in s)
    assert "ghcr.io/astral-sh/ruff:0.17.5-alpine" in run["run"]
    assert "ruff check" in run["env"]["LF_SCRIPT"]
    assert '{ ruff --version; } > "$LF_REPORTS/ruff.version"' in run["env"]["LF_SCRIPT"]
    node = doc["jobs"]["lf-node"]
    assert node["name"] == "Leuchtfeuer: ESLint, TypeScript (tsc --noEmit)" and node["timeout-minutes"] == 30
    steps = {s.get("uses", "run").split("@")[0]: s for s in node["steps"]}
    assert "node:24-alpine" in steps["run"]["run"]
    assert steps["run"]["env"]["LF_SCRIPT"].count("npm ci") == 1  # the shared install runs once
    assert steps["actions/upload-artifact"]["with"]["name"] == "lf-report-node"
    # The npm cache is restored before the scans and saved by default-branch runs only.
    order = [s.get("uses", "run").split("@")[0] for s in node["steps"]]
    assert order == [
        "actions/checkout", "actions/cache/restore", "run", "actions/cache/save", "actions/upload-artifact"
    ]  # fmt: skip
    assert 'export npm_config_cache="$PWD/.leuchtfeuer/cache/npm"' in steps["run"]["env"]["LF_SCRIPT"]
    restore, save = steps["actions/cache/restore"]["with"], steps["actions/cache/save"]
    assert restore["path"] == save["with"]["path"] == ".leuchtfeuer/cache"
    assert restore["key"] == save["with"]["key"] == restore["restore-keys"] + "${{ github.run_id }}"
    assert "github.event.repository.default_branch" in save["if"]
    assert not any("cache" in s.get("uses", "") for s in doc["jobs"]["lf-ruff"]["steps"])  # nothing to cache
    up = doc["jobs"]["leuchtfeuer"]
    assert set(up["needs"]) == {"lf-ruff", "lf-opengrep", "lf-syft", "lf-node"}
    assert up["container"]["image"].startswith("ghcr.io/gitleaks/gitleaks:")
    assert "leuchtfeuer run --reports-dir .leuchtfeuer/reports" in up["steps"][2]["run"]
    assert doc["jobs"]["lf-report-failure"]["needs"] == ["leuchtfeuer"]
    assert doc["env"]["LEUCHTFEUER_TOKEN"] == "${{ secrets.LEUCHTFEUER_TOKEN }}"
    assert repoconfig.lint_github_workflow("jobs: {}")[0] is False


def test_split_image_ref() -> None:
    assert split_ref("nginx") == ("docker.io", "library/nginx")
    assert split_ref("ghcr.io/fa-krug/app:1.2@sha256:abc") == ("ghcr.io", "fa-krug/app")
    assert split_ref("localhost:5000/x/y") == ("localhost:5000", "x/y")


def _scan_profile(*gates: dict[str, object]) -> dict[str, object]:
    return {"gates": [{"id": f"g{i}", "enabled": True, **g} for i, g in enumerate(gates)]}


def _scan_gates(profile: dict[str, object], **kw: object) -> tuple[str, list[dict[str, object]]]:
    args: dict[str, object] = {
        "coverage_changed": None,
        "coverage_overall": None,
        "failed_tests": 0,
        "has_tests": False,
    }
    args.update(kw)
    findings = args.pop("findings", [])
    return evaluate_scan_gates(profile, findings, **args)  # type: ignore[arg-type]


def test_default_profile_gates_are_valid() -> None:
    gates = profiles.default_profile()["gates"]
    assert len(gates) == 16
    assert len({g["id"] for g in gates}) == len(gates)
    assert all(g["type"] in GATE_TYPES for g in gates)
    assert {g["id"] for g in gates if not g["enabled"]} == {
        "no_new_medium_security",
        "no_new_reliability_issues",
        "no_new_vulnerable_dependencies",
        "no_new_iac_misconfigurations",
        "no_fixable_high_cve",
        "test_reports_required",
    }


def test_new_findings_gate_filters_by_kpi_and_category() -> None:
    findings = [
        {"severity": "medium", "category": "sast", "kpi": "security"},
        {"severity": "high", "category": "lint", "kpi": "reliability"},
        {"severity": "critical", "category": "secrets", "kpi": "security"},
    ]
    prof = _scan_profile(
        {"type": "new_findings", "kpi": "security", "min_severity": "medium", "max_count": 0},
        {"type": "new_findings", "category": "lint", "min_severity": "high", "max_count": 1},
        {"type": "new_findings", "min_severity": "low", "max_count": None},
    )
    status, res = _scan_gates(prof, findings=findings)
    assert [r["value"] for r in res] == [2, 1, 3]
    assert [r["passed"] for r in res] == [False, True, False]
    assert status == "failed"


def test_new_findings_gate_changed_lines_only() -> None:
    findings = [
        {"severity": "low", "category": "complexity", "kpi": "maintainability", "on_changed_lines": False},
        {"severity": "low", "category": "complexity", "kpi": "maintainability", "on_changed_lines": True},
        {"severity": "high", "category": "lint", "kpi": "reliability", "on_changed_lines": False},
    ]
    prof = _scan_profile(
        {"type": "new_findings", "min_severity": "low", "max_count": 1, "changed_lines_only": True},
        {"type": "new_findings", "min_severity": "low", "max_count": 1},
    )
    status, res = _scan_gates(prof, findings=findings, changed_lines_known=True)
    assert [r["value"] for r in res] == [1, 3]
    assert res[0]["passed"] is True and "on changed lines" in res[0]["message"]
    assert status == "failed"
    # Without changed lines (default branch, unknown merge base) every new finding counts.
    _, res = _scan_gates(prof, findings=findings)
    assert [r["value"] for r in res] == [3, 3]


def test_place_on_changed_lines_moves_to_the_changed_copy() -> None:
    from app.services.ingest import Item, place_on_changed_lines

    def item(**kw: object) -> Item:
        base: dict[str, object] = dict(
            fingerprint="f",
            tool="jscpd",
            category="complexity",
            rule_id="jscpd:duplicate",
            severity="low",
            kpi="maintainability",
            message="m",
            file="test/a.test.ts",
            start_line=3,
            end_line=12,
            start_column=1,
            snippet="x",
            secret_hash=None,
            cwe=[],
            suppressed=False,
            suppression_kind=None,
            suppression_reason=None,
            related=[("test/b.test.ts", 3, 12), ("test/helpers/ctx.ts", 1, 10)],
        )
        base.update(kw)
        return Item(**base)  # type: ignore[arg-type]

    it = item()
    assert place_on_changed_lines(it, {"test/helpers/ctx.ts": [[1, 40]]})
    assert (it.file, it.start_line, it.end_line, it.snippet) == ("test/helpers/ctx.ts", 1, 10, None)
    assert ("test/a.test.ts", 3, 12) in it.related
    it = item()
    assert place_on_changed_lines(it, {"test/a.test.ts": [[10, 10]]}) and it.file == "test/a.test.ts"
    assert not place_on_changed_lines(item(), {"test/a.test.ts": [[13, 20]], "other.ts": [[1, 1]]})
    # A finding without lines counts when its file changed.
    assert place_on_changed_lines(item(start_line=None, end_line=None, related=[]), {"test/a.test.ts": [[50, 51]]})


def test_coverage_delta_gate() -> None:
    prof = _scan_profile({"type": "coverage_delta", "max_drop": 1})
    assert _scan_gates(prof, coverage_overall=80.0)[1][0]["value"] is None  # no baseline: skipped
    status, res = _scan_gates(prof, coverage_overall=79.5, coverage_baseline=80.0)
    assert status == "passed" and res[0]["value"] == -0.5
    status, res = _scan_gates(prof, coverage_overall=78.0, coverage_baseline=80.0)
    assert status == "failed" and res[0]["value"] == -2.0


def test_test_report_gates_and_advisory() -> None:
    prof = _scan_profile(
        {"type": "tests_present"},
        {"type": "skipped_tests", "max_count": 2},
        {"type": "failing_tests", "advisory": True},
    )
    status, res = _scan_gates(prof)
    assert status == "failed" and [r["passed"] for r in res] == [False, True, True]
    status, res = _scan_gates(prof, has_tests=True, skipped_tests=3, failed_tests=4)
    assert [r["passed"] for r in res] == [True, False, False]
    assert res[2]["advisory"] is True
    status, _ = _scan_gates(prof, has_tests=True, skipped_tests=2, failed_tests=4)
    assert status == "passed"  # the only failing gate is advisory


def test_gates_without_data_are_not_evaluated_but_never_fail() -> None:
    prof = _scan_profile(
        {"type": "coverage_changed_lines", "min": 80},
        {"type": "coverage_overall", "min": 60},
        {"type": "coverage_delta", "max_drop": 1},
        {"type": "failing_tests"},
        {"type": "skipped_tests"},
        {"type": "new_findings", "category": "secrets", "min_severity": "info"},
        {"type": "new_findings", "min_severity": "high"},
        {"type": "tests_present", "advisory": True},
    )
    status, res = _scan_gates(prof, run_categories={"lint"})
    assert status == "passed"
    assert all(r["passed"] for r in res[:7])  # tests_present (advisory) judges the missing report
    assert [r["evaluated"] for r in res] == [False, False, False, False, False, False, True, True]
    assert res[5]["message"] == "No secrets scan in this upload"
    # no runs at all: even an unscoped new-findings gate has nothing to judge
    _, res = _scan_gates(prof, run_categories=set())
    assert res[6]["evaluated"] is False and res[6]["passed"] is True
    # with data, every gate is evaluated
    _, res = _scan_gates(
        prof,
        run_categories={"secrets"},
        coverage_changed=90.0,
        coverage_overall=70.0,
        coverage_baseline=70.0,
        has_tests=True,
    )
    assert all(r["evaluated"] and r["passed"] for r in res)
    # without run_categories (unknown), new-findings gates are judged as before
    _, res = _scan_gates(prof)
    assert res[5]["evaluated"] is True


def test_failed_test_jobs_fail_the_tests_gate_and_leave_coverage_unjudged() -> None:
    prof = _scan_profile(
        {"type": "coverage_changed_lines", "min": 80},
        {"type": "coverage_overall", "min": 60},
        {"type": "coverage_delta", "max_drop": 1},
        {"type": "failing_tests"},
        {"type": "new_findings", "min_severity": "high"},
    )
    # the job failed before its tests ran: no reports, yet the gate fails and says why
    status, res = _scan_gates(prof, failed_test_jobs=["test-0"], changed_lines_known=True, run_categories={"lint"})
    assert status == "failed"
    assert [(r["passed"], r["evaluated"]) for r in res] == [
        (True, False),
        (True, False),
        (True, False),
        (False, True),
        (True, True),
    ]
    assert res[3]["message"] == "Test job test-0 failed"
    assert res[1]["message"] == "Coverage incomplete: test job test-0 failed"
    # partial coverage is not judged; failing tests from the reports are named too
    _, res = _scan_gates(
        prof, failed_test_jobs=["a", "b"], coverage_overall=20.0, coverage_baseline=90.0, has_tests=True, failed_tests=2
    )
    assert res[1]["evaluated"] is False and res[2]["evaluated"] is False
    assert res[3]["message"] == "Test job a, b failed; 2 failing tests in the reports"
    # a job that may fail does not fail the gate, but its coverage is still incomplete
    status, res = _scan_gates(prof, allowed_test_jobs=["python"], coverage_overall=70.0, has_tests=True)
    assert status == "passed" and res[3]["passed"] is True and res[1]["evaluated"] is False
    # no failed job (or a job its rules skipped, which records nothing): judged as before
    _, res = _scan_gates(prof, coverage_overall=70.0, has_tests=True)
    assert res[1]["evaluated"] is True and res[1]["passed"] is True


def test_release_gate_of_unscanned_image_is_not_evaluated() -> None:
    crit = [{"severity": "critical", "fixed_version": "1.2", "vex_status": "affected"}]
    assert evaluate_release_gates(profiles.default_profile(), crit)[0]["evaluated"] is True
    for status, msg in (("pending", "Image not scanned yet"), ("failed", "Image scan failed")):
        g = evaluate_release_gates(profiles.default_profile(), [], image_status=status)[0]
        assert (g["passed"], g["evaluated"], g["message"]) == (True, False, msg)


def test_vulnerability_id_from_rule_id() -> None:
    from app.services.advisories import vulnerability_id

    assert vulnerability_id("CVE-2024-12345") == "CVE-2024-12345"
    assert vulnerability_id("cve-2024-1234-openssl") == "CVE-2024-1234"  # Grype appends the package
    assert vulnerability_id("GHSA-ABCD-2345-wxyz") == "GHSA-abcd-2345-wxyz"
    assert vulnerability_id("PYSEC-2023-12") == "PYSEC-2023-12"
    assert vulnerability_id("GO-2024-2687") == "GO-2024-2687"
    assert vulnerability_id("F401") is None
    assert vulnerability_id("python.lang.security.CVE-2024-1") is None


def test_release_gate_advisory_and_limit() -> None:
    vulns = [{"severity": "high", "fixed_version": "2", "vex_status": None}]
    prof = {"gates": [{"id": "r", "type": "release_cve", "min_severity": "high", "advisory": True, "max_count": 1}]}
    res = evaluate_release_gates(prof, vulns)
    assert res[0]["passed"] is True and res[0]["advisory"] is True


def test_merge_config_replaces_only_the_tools_section() -> None:
    merge_config = repoconfig.merge_config
    stack = {"languages": {"python": 3}}
    # no tools section yet: inserted after `version`
    merged = merge_config("version: 1\n# keep me\nignore: []\n", ["ruff"], stack)
    assert merged is not None
    assert merged.startswith("version: 1\ntools:\n  ruff:") and "# keep me\nignore: []\n" in merged
    # flow style and a trailing section
    merged = merge_config(
        "version: 1\ntools: {ruff: {enabled: false, args: [--x]}}\n\nreports: {junit: []}\n", ["ruff"], stack
    )
    assert merged is not None
    assert "  ruff:  # Python · Lint\n    enabled: true\n    args:\n    - --x\n" in merged
    assert merged.endswith("\n\nreports: {junit: []}\n")
    # not valid: the caller generates a new file
    assert merge_config("version: 1\ntools: [ruff]\n", ["ruff"], stack) is None
    assert merge_config("version: [", ["ruff"], stack) is None


GITHUB_EDITED = """name: Leuchtfeuer
on:
  push:
    branches: [develop]
  pull_request: {}
permissions:
  contents: read
  checks: write
env:
  LEUCHTFEUER_URL: https://lf.internal
  LF_REPORTS: elsewhere
jobs:
  test:
    runs-on: ubuntu-latest
    steps: [{run: make test}]
  lf-ruff:
    runs-on: [self-hosted, linux]
    timeout-minutes: 5
    steps: [{run: old}]
  lf-mypy:
    runs-on: ubuntu-latest
    steps: [{run: old}]
  leuchtfeuer:
    runs-on: [self-hosted, linux]
    needs: [lf-ruff, lf-mypy, test]
    if: github.event_name != 'schedule'
    steps: [{run: old}]
"""


def test_github_workflow_update_keeps_the_teams_edits() -> None:
    from app.services import pipelines

    doc = pipelines.load(pipelines.render_github(["bandit", "ruff"], "main", GITHUB_EDITED))
    assert doc is not None
    # triggers, permissions and the team's own job stay; the URL they set stays, the reports dir is ours
    assert doc["on"]["push"]["branches"] == ["develop"] and doc["permissions"]["checks"] == "write"
    assert doc["env"]["LEUCHTFEUER_URL"] == "https://lf.internal"
    assert doc["env"]["LF_REPORTS"] == ".leuchtfeuer/reports"
    assert doc["jobs"]["test"] == {"runs-on": "ubuntu-latest", "steps": [{"run": "make test"}]}
    # removed tool gone, added tool present, runners/timeouts/conditions of Leuchtfeuer jobs kept
    assert "lf-mypy" not in doc["jobs"] and "lf-python" in doc["jobs"]
    assert doc["jobs"]["lf-ruff"]["runs-on"] == ["self-hosted", "linux"]
    assert doc["jobs"]["lf-ruff"]["timeout-minutes"] == 5
    assert doc["jobs"]["lf-ruff"]["steps"][0]["uses"].startswith("actions/checkout")  # steps regenerated
    up = doc["jobs"]["leuchtfeuer"]
    assert up["if"] == "github.event_name != 'schedule'" and up["runs-on"] == ["self-hosted", "linux"]
    assert up["needs"] == ["lf-python", "lf-ruff", "test"]  # the team's test job is still awaited
    assert repoconfig.lint_github_workflow(pipelines.render_github(["ruff"], "main", GITHUB_EDITED))[0]


GITLAB_EDITED = """stages: [build, test, leuchtfeuer]
build:
  stage: build
  script: [make]
unit:
  stage: test
  script: [make test]
leuchtfeuer:ruff:
  stage: test
  tags: [docker-large]
  image: old
  script: [old]
  variables: {EXTRA: "1", LF_REPORTS: elsewhere}
leuchtfeuer:mypy:
  stage: leuchtfeuer
  script: [old]
leuchtfeuer:
  stage: leuchtfeuer
  script: [old]
  needs: [{job: "leuchtfeuer:ruff", artifacts: true}, {job: unit, artifacts: true}]
  rules: [{if: "$CI_COMMIT_BRANCH"}]
"""


def test_gitlab_update_keeps_the_teams_job_settings() -> None:
    from app.services import pipelines

    doc = pipelines.load(pipelines.render_gitlab(["ruff"], GITLAB_EDITED))
    assert doc is not None
    assert doc["build"] == {"stage": "build", "script": ["make"]} and "unit" in doc
    assert "leuchtfeuer:mypy" not in doc
    ruff = doc["leuchtfeuer:ruff"]
    assert ruff["stage"] == "test" and ruff["tags"] == ["docker-large"]
    assert ruff["variables"] == {"EXTRA": "1", "LF_REPORTS": ".leuchtfeuer/reports"}
    assert ruff["image"]["name"] != "old" and ruff["script"] != ["old"]  # pinned image and script are ours
    up = doc["leuchtfeuer"]
    assert up["rules"] == [{"if": "$CI_COMMIT_BRANCH"}]
    assert [n["job"] for n in up["needs"]] == ["leuchtfeuer:ruff", "unit"]


def test_grouped_job_takes_over_the_settings_of_former_per_tool_jobs() -> None:
    """Pipelines generated before grouping had leuchtfeuer:mypy; its runner settings move to leuchtfeuer:python."""
    from app.services import pipelines

    existing = GITLAB_EDITED.replace("leuchtfeuer:mypy:\n  stage: leuchtfeuer\n", "leuchtfeuer:mypy:\n  tags: [big]\n")
    doc = pipelines.load(pipelines.render_gitlab(["ruff", "mypy", "bandit"], existing))
    assert doc is not None
    assert "leuchtfeuer:mypy" not in doc and doc["leuchtfeuer:python"]["tags"] == ["big"]
    gh = pipelines.load(pipelines.render_github(["mypy"], "main", GITHUB_EDITED))
    assert gh is not None and "lf-mypy" not in gh["jobs"] and "lf-python" in gh["jobs"]
    assert pipelines.is_leuchtfeuer_job("github", "lf-node") and pipelines.is_leuchtfeuer_job("github", "lf-eslint")
    assert not pipelines.is_leuchtfeuer_job("github", "lf-whatever")


def test_edited_candidates_must_keep_the_teams_jobs() -> None:
    from app.services import pipelines

    template = pipelines.render_gitlab(["ruff"], GITLAB_EDITED)
    doc = pipelines.load(template)
    assert doc is not None
    assert pipelines.foreign_changes("gitlab", template, GITLAB_EDITED) == []
    dropped = {k: v for k, v in doc.items() if k != "unit"}
    assert pipelines.foreign_changes("gitlab", pipelines.dump(dropped), GITLAB_EDITED) == ["unit"]
    # settings an edit lost on Leuchtfeuer jobs are put back
    doc["leuchtfeuer:ruff"].pop("tags")
    fixed = pipelines.load(pipelines.keep_user_settings("gitlab", pipelines.dump(doc), GITLAB_EDITED))
    assert fixed is not None and fixed["leuchtfeuer:ruff"]["tags"] == ["docker-large"]


def test_githooks_render() -> None:
    from app.core.config import DATA_DIR
    from app.services import githooks

    hook = githooks.render_hook("https://lf.example.com/")
    assert hook.startswith("#!/bin/sh\n") and "default_server='https://lf.example.com'\n" in hook
    assert githooks.is_ours(hook) and githooks.URL_PLACEHOLDER not in hook
    assert githooks.template() == (DATA_DIR / "githooks-pre-commit.sh").read_text()
    for bad in ("https://x/'$(id)'", "https://x/$HOME", "https://x/`id`", "ftp://x", "https://a b", "x.example.com"):
        with pytest.raises(ValueError):
            githooks.render_hook(bad)
    assert "default_server=''\n" in githooks.render_hook("")


def test_vex_status_from_finding_triage() -> None:
    """The finding that needs most work decides a repository's VEX status."""
    import uuid
    from datetime import datetime

    from app.models import Finding, TriageDecision
    from app.services.vex import _assess

    def f(status: str, suppressed: bool = False, **kw: Any) -> Finding:
        return Finding(id=uuid.uuid4(), status=status, suppressed=suppressed, **kw)

    t = datetime(2026, 11, 1)
    fp, op, ok = f("false_positive"), f("open"), f("fixed", fixed_at=t)
    decisions = {fp.id: TriageDecision(finding_id=fp.id, justification="not loaded", created_at=t)}
    assert _assess([fp, ok], decisions) == ("not_affected", "not loaded", t)
    assert _assess([fp, op], decisions)[0] == "under_investigation"
    assert _assess([ok], {}) == ("fixed", None, t)
    sup = f("open", suppressed=True, suppression_reason="test fixture only")
    assert _assess([sup], {}) == ("not_affected", "test fixture only", None)
    acc = f("accepted_risk", accepted_until=datetime(2027, 1, 31))
    decisions[acc.id] = TriageDecision(finding_id=acc.id, justification="no exposure", created_at=t)
    assert _assess([acc, fp, op], decisions) == ("affected", "Risk accepted until 2027-01-31: no exposure", t)
