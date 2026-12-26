"""Grype JSON as vulnerability matches: malformed reports, CVSS of related vulnerabilities, EPSS, limits."""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from app.services.releases import MAX_ALIASES, MAX_DESCRIPTION, MAX_VULN_ID, parse_grype
from tests.conftest import Api


def _cvss(*scores: Any) -> list[dict[str, Any]]:
    return [{"version": "3.1", "metrics": {"baseScore": s}} for s in scores]


def _match(vuln: dict[str, Any], artifact: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "vulnerability": vuln,
        "artifact": artifact if artifact is not None else {"name": "openssl", "version": "3.0.0", "type": "deb"},
        **extra,
    }


def test_rows_without_vulnerability_id_or_package_are_dropped() -> None:
    matches: list[Any] = [
        "not a match",
        None,
        {"artifact": {"name": "x"}},
        {"vulnerability": "CVE-1", "artifact": {"name": "x"}},
        _match({"severity": "High"}),
        _match({"id": ""}),
        _match({"id": 7}),
        _match({"id": "CVE-2026-1"}, {"version": "1"}),
        _match({"id": "CVE-2026-1"}, {"name": ["x"]}),
        _match({"id": "CVE-2026-2"}, "not an artifact"),  # type: ignore[arg-type]
        _match({"id": "CVE-2026-3", "severity": "Low"}),
    ]
    rows = parse_grype({"matches": matches})
    assert [(r["vuln_id"], r["package_name"], r["severity"]) for r in rows] == [("CVE-2026-3", "openssl", "low")]


def test_unknown_severity_follows_the_highest_cvss_including_related_vulnerabilities() -> None:
    related = [
        {"id": "CVE-2026-9", "cvss": _cvss(5.0, 9.8)},
        {"id": "CVE-2026-8", "cvss": [{"metrics": {"baseScore": "10"}}, "x", {"metrics": None}]},
        "not related",
    ]
    rows = parse_grype(
        {
            "matches": [
                _match({"id": "GHSA-1", "severity": "Unknown", "cvss": _cvss(4.3)}, relatedVulnerabilities=related),
                _match({"id": "GHSA-2", "severity": "Unknown", "cvss": _cvss(7.5, 11.0, True)}),
                _match({"id": "GHSA-3", "severity": "Unknown"}),
                _match({"id": "GHSA-4", "severity": None, "cvss": "high"}, relatedVulnerabilities={"id": "x"}),
                _match({"id": "GHSA-5", "severity": "Negligible", "cvss": _cvss(9.9)}),
                _match({"id": "GHSA-6", "severity": " LOW ", "cvss": _cvss(9.9)}),
            ]
        }
    )
    sev = {r["vuln_id"]: r["severity"] for r in rows}
    assert sev == {
        "GHSA-1": "critical",  # 9.8 of a related vulnerability beats the match's own 4.3
        "GHSA-2": "high",  # out-of-range and boolean scores are ignored
        "GHSA-3": "medium",
        "GHSA-4": "medium",
        "GHSA-5": "info",  # Grype's own rating wins over the score
        "GHSA-6": "low",
    }
    assert rows[0]["aliases"] == ["CVE-2026-8", "CVE-2026-9"]


def test_epss_and_kev_are_kept() -> None:
    rows = parse_grype(
        {
            "matches": [
                _match(
                    {"id": "CVE-1", "epss": [{"cve": "CVE-1", "epss": 0.42, "percentile": 0.9}], "knownExploited": [{}]}
                ),
                _match({"id": "CVE-2", "epss": ["x", {"epss": "0.5"}, {"epss": 1.5}, {"epss": 0}]}),
                _match({"id": "CVE-3", "epss": {"epss": 0.3}}),
                _match({"id": "CVE-4", "epss": []}),
            ]
        }
    )
    got = {r["vuln_id"]: (r["epss"], r["kev"]) for r in rows}
    assert got == {"CVE-1": (0.42, True), "CVE-2": (0.0, False), "CVE-3": (None, False), "CVE-4": (None, False)}


def test_long_strings_are_cut() -> None:
    [row] = parse_grype(
        {
            "matches": [
                _match(
                    {
                        "id": "CVE-" + "1" * 500,
                        "description": "d" * 10_000,
                        "fix": {"versions": ["9" * 300, 5, None, " 2.0 "]},
                    },
                    {"name": "n" * 2000, "version": "v" * 2000, "type": "t" * 200, "purl": "pkg:npm/" + "x" * 2000},
                    relatedVulnerabilities=[{"id": f"CVE-2026-{i:04d}" + "x" * 200} for i in range(100)],
                )
            ]
        }
    )
    assert len(row["vuln_id"]) == MAX_VULN_ID
    assert len(row["description"]) == MAX_DESCRIPTION
    assert len(row["package_name"]) == 500 and len(row["package_version"]) == 200 and len(row["package_type"]) == 50
    assert row["purl"] is None
    assert len(row["fixed_version"]) == 200 and row["fixed_version"].startswith("9")
    assert len(row["aliases"]) == MAX_ALIASES and all(len(a) == MAX_VULN_ID for a in row["aliases"])


def test_fields_of_the_wrong_type_become_empty() -> None:
    [row] = parse_grype(
        {
            "matches": [
                _match(
                    {"id": "CVE-1", "severity": 5, "fix": "1.0", "description": ["x"]},
                    {"name": "zlib", "version": 1, "type": None, "purl": {"x": 1}},
                )
            ]
        }
    )
    assert row == {
        "vuln_id": "CVE-1",
        "aliases": [],
        "package_name": "zlib",
        "package_version": "",
        "package_type": "",
        "purl": None,
        "fixed_version": None,
        "severity": "medium",
        "description": None,
        "epss": None,
        "kev": False,
    }


@pytest.mark.parametrize("doc", [[], "grype", {"matches": "x"}, {"matches": {"vulnerability": {}}}])
def test_reports_of_the_wrong_shape_raise_type_error(doc: Any) -> None:
    with pytest.raises(TypeError):
        parse_grype(doc)


def test_empty_reports_have_no_rows() -> None:
    assert parse_grype({}) == [] and parse_grype({"matches": None}) == [] and parse_grype({"matches": []}) == []


def test_ci_rejects_a_report_that_is_not_grype(admin: Api, repo_with_token: dict[str, Any]) -> None:
    r = admin.c.post(
        "/api/v1/ci/vulnerabilities",
        json={"scan_id": str(uuid.uuid4()), "grype": {"matches": "not a list"}},
        headers={"Authorization": f"Bearer {repo_with_token['token']}"},
    )
    assert r.status_code == 422 and "invalid_report" in r.text
