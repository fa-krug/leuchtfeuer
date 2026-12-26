"""Build normalized SARIF runs the way the CLI uploads them."""

from __future__ import annotations

import hashlib
from typing import Any


def fp(tool: str, rule: str, uri: str, region: str) -> str:
    inner = hashlib.sha256(" ".join(region.split()).encode()).hexdigest()
    return hashlib.sha256("\x00".join([tool, rule, uri, inner]).encode()).hexdigest()


def result(
    tool: str,
    rule: str,
    uri: str,
    line: int,
    message: str = "issue",
    level: str = "warning",
    region: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    r = {
        "ruleId": rule,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line, "endLine": line},
                }
            }
        ],
        "partialFingerprints": {"leuchtfeuer/v1": fp(tool, rule, uri, region or f"{rule}-{uri}-{message}")},
    }
    r.update(extra)
    return r


def run(
    tool: str, category: str, results: list[dict[str, Any]], rules: list[dict[str, Any]] | None = None, ok: bool = True
) -> dict[str, Any]:
    return {
        "tool": tool,
        "category": category,
        "sarif": {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": tool, "rules": rules or []}},
                    "invocations": [{"executionSuccessful": ok}],
                    "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///src/"}},
                    "results": results,
                }
            ],
        },
    }


def upload(commit: str, branch: str = "main", runs: list[dict[str, Any]] | None = None, **kw: Any) -> dict[str, Any]:
    body = {
        "commit_sha": commit,
        "branch": branch,
        "runs": runs or [],
        "tool_versions": {"ruff": "0.17.5"},
        "cli_version": "0.1.0",
        "pipeline_id": "1",
    }
    body.update(kw)
    return body
