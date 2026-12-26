"""Prompt builders: every event type yields a summary, a full prompt (what, where, evidence, done, verify) and a
short handoff, and no secret value gets through."""

from __future__ import annotations

from typing import Any

import pytest

from app.models.problems import EVENT_TYPES
from app.services import prompts

EVENT_ID = "0b9c3d2e-0000-4000-8000-00000000abcd"
SHORT = "0b9c3d2e"
TARGET = prompts.Target(
    event_id=EVENT_ID,
    project="shop",
    repository="team/shop",
    provider="gitlab",
    web_url="https://gitlab.example.com/team/shop",
    branch="feature/cart",
    commit="0123456789abcdef0123456789abcdef01234567",
)
FAKE_TOKEN = "glpat-" + "Z" * 22  # built at runtime, obviously fake


def _finding(**kw: Any) -> dict[str, Any]:
    base = {
        "id": "b102b7f0-1111-4222-8333-444455556666",
        "tool": "opengrep",
        "rule_id": "python.sql-injection",
        "rule_name": "SQL injection",
        "severity": "high",
        "category": "sast",
        "file": "app/db.py",
        "start_line": 4,
        "end_line": 6,
        "message": f"string concatenation in query (token={FAKE_TOKEN})",
        "help": "Use bound parameters.",
        "help_uri": "https://example.com/rules/sqli",
        "cwe": ["CWE-89"],
        "snippet": "cur.execute('SELECT ' + q)",
    }
    return {**base, **kw}


DETAILS: dict[str, dict[str, Any]] = {
    "gate_failed": {
        "gates": [{"id": "no_new_critical_high", "name": "No new critical/high", "message": "1 new findings ≥ high"}],
        "findings": [_finding()],
        "findings_total": 1,
        "pipeline_url": "https://gitlab.example.com/team/shop/-/pipelines/7",
    },
    "findings_new": {"findings": [_finding()], "findings_total": 1},
    "cve_new": {
        "target": {"kind": "image", "ref": "registry.example.com/shop:1.2", "digest": "sha256:abc", "label": "image x"},
        "package": {"name": "openssl", "type": "deb", "versions": ["3.0.2"], "purl": "pkg:deb/debian/openssl@3.0.2"},
        "vulnerabilities": [
            {"id": "CVE-2024-0001", "severity": "critical", "fixed_version": "3.0.13", "kev": True, "epss": 0.9},
            {"id": "CVE-2024-0002", "severity": "low", "fixed_version": None, "description": "minor"},
        ],
    },
    "dependencies_outdated": {
        "packages": [
            {
                "ecosystem": "pypi",
                "name": "httpx",
                "current": "0.27.0",
                "latest": "0.28.1",
                "manifest": "pyproject.toml",
            }
        ],
        "total": 1,
    },
    "pipeline_failed": {
        "pipeline_url": "https://gitlab.example.com/team/shop/-/pipelines/8",
        "ci_path": ".gitlab-ci.yml",
        "jobs": [
            {
                "name": "leuchtfeuer:ruff",
                "cause": "leuchtfeuer",
                "fix": "disable_scan",
                "tool": "ruff",
                "detail": "the Ruff scan fails",
                "log_tail": f"export TOKEN={FAKE_TOKEN}\nError: ``` boom",
            }
        ],
    },
    "pipeline_standard": {
        "state": "outdated",
        "ci_path": ".gitlab-ci.yml",
        "differences": [
            {"job": "leuchtfeuer:ruff", "kind": "image", "expected": "ruff:0.17.5", "actual": "ruff:0.1.0"}
        ],
        "diff": "-    name: ruff:0.1.0\n+    name: ruff:0.17.5\n",
    },
    "dast_findings": {
        "target_url": "https://staging.example.com",
        "findings": [
            _finding(tool="zap", rule_id="40012", file=None, start_line=None, route="GET /search", parameter="q")
        ],
        "findings_total": 1,
    },
    "bug": {
        "service": "shop/api",
        "version": "1.2.0",
        "exception_type": "KeyError",
        "message": "'cart-7'",
        "stacktrace": f'File "/app/shop/cart.py", line 3, in add\nAuthorization: Bearer {FAKE_TOKEN}',
        "frames": ["shop/cart.py:add"],
        "first_seen": "2026-12-12T10:00:00+00:00",
        "last_seen": "2026-12-13T10:00:00+00:00",
        "count": 5,
    },
    "accepted_risk_expired": {
        "findings": [
            _finding(accepted_by="admin (dana)", accepted_until="2026-12-01T00:00:00+00:00", justification="later")
        ]
    },
}


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_every_type_builds_complete_texts(event_type: str) -> None:
    texts = prompts.build(event_type, TARGET, DETAILS[event_type])
    assert texts.summary and "\n" not in texts.summary and len(texts.summary) <= 300
    p = texts.prompt
    assert p.startswith("# ")
    for heading in ("## What is wrong", "## Done when", "## Verify"):
        assert heading in p, (event_type, heading)
    assert "leuchtfeuer" in p.split("## Verify", 1)[1]
    assert "Project **shop**, repository `team/shop` (gitlab, https://gitlab.example.com/team/shop)" in p
    # one footer line names the short id once; the full id appears nowhere
    assert p.endswith(f"\n\n_Event {SHORT} · `leuchtfeuer prompt {SHORT}` prints this again._\n")
    assert p.count(f"leuchtfeuer prompt {SHORT}") == 1 and EVENT_ID not in p + texts.handoff
    lines = texts.handoff.splitlines()
    assert 2 <= len(lines) <= 5 and lines[0] == texts.summary
    assert lines[-1] == f"Run `leuchtfeuer prompt {SHORT}` in the repository for the details."
    assert FAKE_TOKEN not in p + texts.handoff + texts.summary


def test_where_and_evidence_are_named() -> None:
    gate = prompts.gate_failed(TARGET, DETAILS["gate_failed"])
    assert "`app/db.py:4-6`" in gate.prompt and "CWE-89" in gate.prompt and "Use bound parameters." in gate.prompt
    assert (
        "Finding id: `b102b7f0`" in gate.prompt and "b102b7f0-1111" not in gate.prompt and "app/db.py" in gate.handoff
    )
    cve = prompts.cve_new(TARGET, DETAILS["cve_new"])
    assert "Upgrade `openssl` to 3.0.13" in cve.prompt and "known to be exploited" in cve.prompt
    assert cve.summary.startswith("CVE-2024-0001, CVE-2024-0002 in openssl 3.0.2")
    dast = prompts.dast_findings(TARGET, DETAILS["dast_findings"])
    assert "route `GET /search`" in dast.prompt and "Parameter: `q`" in dast.prompt
    bug = prompts.bug(TARGET, DETAILS["bug"])
    assert "5 times" in bug.prompt and "`shop/cart.py:add`" in bug.prompt and "version `1.2.0`" in bug.prompt
    standard = prompts.pipeline_standard(TARGET, DETAILS["pipeline_standard"])
    assert "```diff" in standard.prompt and "+    name: ruff:0.17.5" in standard.prompt


def test_fences_cannot_be_closed_by_their_content() -> None:
    failed = prompts.pipeline_failed(TARGET, DETAILS["pipeline_failed"])
    assert "````\n" in failed.prompt  # the log contains ``` so the fence is longer
    assert "turn off the scan (ruff)" in failed.prompt


def test_long_lists_are_counted_not_listed() -> None:
    many = [_finding(id=f"f-{i}", start_line=i) for i in range(prompts.MAX_ITEMS + 7)]
    texts = prompts.findings_new(TARGET, {"findings": many, "findings_total": 80})
    assert "…and 30 more findings" in texts.prompt
    assert texts.summary.startswith("80 new findings")


def test_prompts_name_the_exact_cli_commands() -> None:
    """Prompts tell how to triage, list, verify and close with the CLI's own commands and flags."""
    gate = prompts.build("gate_failed", TARGET, DETAILS["gate_failed"]).prompt
    assert '`leuchtfeuer triage <finding-id> --false-positive --reason "…"`' in gate and "`--wont-fix`" in gate
    assert "--accept-risk --until YYYY-MM-DD" in gate
    assert 'leuchtfeuer findings --project "shop" --repo "team/shop" --branch "feature/cart" --new' in gate
    assert "`leuchtfeuer run --no-upload`" in gate and "push and let the pipeline run" in gate
    bug = prompts.build("bug", TARGET, DETAILS["bug"]).prompt
    assert bug.count(f"`leuchtfeuer event fixed {SHORT}`") == 1 and "event fixed" not in gate
    for event_type in ("cve_new", "dependencies_outdated"):
        assert "`leuchtfeuer daily`" in prompts.build(event_type, TARGET, DETAILS[event_type]).prompt
    deps = prompts.build("dependencies_outdated", TARGET, DETAILS["dependencies_outdated"]).prompt
    assert "`leuchtfeuer deps update --ecosystem uv --dir .`" in deps


def test_deps_update_commands_cover_each_ecosystem_and_directory() -> None:
    packages = [
        {"ecosystem": "npm", "name": "a", "latest": "2", "manifest": "web/package.json"},
        {"ecosystem": "npm", "name": "b", "latest": "2", "manifest": "package.json"},
        {"ecosystem": "go", "name": "c", "latest": "2", "manifest": "go.mod"},
        {"ecosystem": "maven", "name": "d", "latest": "2", "manifest": "pom.xml"},
    ]
    assert prompts._deps_update_commands(packages) == [
        "leuchtfeuer deps update --ecosystem go --dir .",
        "leuchtfeuer deps update --ecosystem npm --dir . --dir web",
    ]
    texts = prompts.build("dependencies_outdated", TARGET, {"packages": packages[3:], "total": 1})
    assert "deps update" not in texts.prompt and "own package manager" in texts.prompt
