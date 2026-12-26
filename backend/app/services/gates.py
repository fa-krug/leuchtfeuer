"""Gate evaluation. Gates apply only to new findings against the baseline ("new code focus")."""

from __future__ import annotations

from typing import Any

from app.core.catalog import severity_at_least

#: Gate types evaluated on scans (``evaluate_scan_gates``) and on release images.
SCAN_GATE_TYPES = frozenset(
    {
        "new_findings",
        "coverage_changed_lines",
        "coverage_overall",
        "coverage_delta",
        "failing_tests",
        "skipped_tests",
        "tests_present",
    }
)
RELEASE_GATE_TYPES = frozenset({"release_cve"})
#: A new_findings gate result keeps at most this many fingerprints of the findings it counted.
MAX_GATE_FINGERPRINTS = 500
GATE_TYPES = SCAN_GATE_TYPES | RELEASE_GATE_TYPES


def _num(gate: dict[str, Any], key: str, default: float) -> float:
    """A numeric gate parameter; missing or cleared (null) values fall back to the default."""
    v = gate.get(key)
    return default if v is None or isinstance(v, bool) else float(v)


def _skipped(message: str) -> dict[str, Any]:
    """A gate with nothing to judge: shown as not evaluated, but it never fails the scan."""
    return {"passed": True, "evaluated": False, "message": message, "value": None}


def _result(passed: bool, message: str, value: float | None) -> dict[str, Any]:
    """A judged gate."""
    return {"passed": passed, "message": message, "value": value}


def _names(jobs: list[str]) -> str:
    shown = ", ".join(jobs[:3])
    return shown + (f" and {len(jobs) - 3} more" if len(jobs) > 3 else "")


def _finish(gate: dict[str, Any], gtype: str, res: dict[str, Any]) -> dict[str, Any]:
    res.setdefault("evaluated", True)
    res.update(
        {
            "id": gate["id"],
            "name": gate.get("name", gate["id"]),
            "type": gtype,
            "advisory": bool(gate.get("advisory", False)),
        }
    )
    return res


def evaluate_scan_gates(
    profile: dict[str, Any],
    new_findings: list[dict[str, Any]],
    *,
    coverage_changed: float | None,
    coverage_overall: float | None,
    failed_tests: int,
    has_tests: bool,
    coverage_baseline: float | None = None,
    skipped_tests: int = 0,
    run_categories: set[str] | None = None,
    changed_lines_known: bool = False,
    failed_test_jobs: list[str] | None = None,
    allowed_test_jobs: list[str] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Evaluates the scan gates of a profile.

    A ``new_findings`` gate with ``changed_lines_only`` counts only findings with a place on the
    changed lines (``on_changed_lines``; any copy of a duplicated block) when the scan knows its
    changed lines (merge requests); otherwise it counts every new finding.

    ``run_categories`` are the scan types (SARIF run categories) the upload contained; when given,
    a ``new_findings`` gate whose category had no run (or any such gate when there was no run at
    all) is marked ``evaluated=false``. Gates without data always keep ``passed=true``.

    ``failed_test_jobs`` are Leuchtfeuer test jobs of the pipeline that recorded a failure:
    they fail ``failing_tests``, whatever the uploaded reports say, and leave the coverage gates not
    evaluated, since their coverage is incomplete. ``allowed_test_jobs`` failed but may fail: they only
    leave the coverage gates not evaluated. A job that did not run (skipped by its rules) is in neither.
    """
    failed_jobs = list(failed_test_jobs or [])
    incomplete = failed_jobs + list(allowed_test_jobs or [])
    incomplete_msg = f"Coverage incomplete: test job {_names(incomplete)} failed"
    results: list[dict[str, Any]] = []
    for gate in profile.get("gates", []):
        if not gate.get("enabled", True):
            continue
        gtype = gate.get("type")
        res: dict[str, Any] | None = None
        if gtype == "new_findings":
            category = gate.get("category")
            if run_categories is not None and category and category not in run_categories:
                results.append(_finish(gate, gtype, _skipped(f"No {category} scan in this upload")))
                continue
            if run_categories is not None and not run_categories:
                results.append(_finish(gate, gtype, _skipped("No scanner results in this upload")))
                continue
            min_sev = gate.get("min_severity") or "info"
            only_changed = bool(gate.get("changed_lines_only")) and changed_lines_known
            relevant = [
                f
                for f in new_findings
                if severity_at_least(f["severity"], min_sev)
                and (not gate.get("category") or f["category"] == gate["category"])
                and (not gate.get("kpi") or f["kpi"] == gate["kpi"])
                and (not only_changed or f.get("on_changed_lines", True))
            ]
            limit = int(_num(gate, "max_count", 0))
            passed = len(relevant) <= limit
            scope = gate.get("category") or gate.get("kpi") or "findings"
            english = (
                f"{len(relevant)} new {scope} ≥ {min_sev}"
                + (" on changed lines" if only_changed else "")
                + f" (allowed: {limit})"
            )
            res = _result(passed, english, len(relevant))
            res["fingerprints"] = [f["fingerprint"] for f in relevant if f.get("fingerprint")][:MAX_GATE_FINGERPRINTS]
        elif gtype == "coverage_changed_lines":
            minimum = _num(gate, "min", 80)
            if incomplete and changed_lines_known:
                res = _skipped(incomplete_msg)
            elif coverage_changed is None:
                res = _skipped("No coverage data for changed lines")
            else:
                english = f"Coverage on changed lines {coverage_changed:.1f}% (min {minimum:.0f}%)"
                msg = english
                res = _result(coverage_changed >= minimum, msg, coverage_changed)
        elif gtype == "coverage_overall":
            minimum = _num(gate, "min", 0)
            if incomplete:
                res = _skipped(incomplete_msg)
            elif coverage_overall is None:
                res = _skipped("No coverage data")
            else:
                english = f"Overall coverage {coverage_overall:.1f}% (min {minimum:.0f}%)"
                msg = english
                res = _result(coverage_overall >= minimum, msg, coverage_overall)
        elif gtype == "coverage_delta":
            max_drop = _num(gate, "max_drop", 0)
            if incomplete:
                res = _skipped(incomplete_msg)
            elif coverage_overall is None or coverage_baseline is None:
                res = _skipped("No coverage data for this scan, or no earlier scan with complete coverage")
            else:
                delta = coverage_overall - coverage_baseline
                english = (
                    f"Overall coverage {coverage_overall:.1f}% ({delta:+.1f} points vs. baseline "
                    f"{coverage_baseline:.1f}%, allowed drop {max_drop:g})"
                )
                msg = english
                res = _result(delta >= -max_drop, msg, round(delta, 2))
        elif gtype == "failing_tests" and failed_jobs:
            failing = failed_tests if has_tests else 0
            tests = f"; {failing} failing tests in the reports" if failing else ""
            english = f"Test job {_names(failed_jobs)} failed{tests}"
            msg = english
            res = _result(False, msg, failed_tests if has_tests else None)
        elif gtype == "failing_tests":
            if not has_tests:
                res = _skipped("No test reports uploaded")
            else:
                res = _result(failed_tests == 0, f"{failed_tests} failing tests", failed_tests)
        elif gtype == "skipped_tests":
            limit = int(_num(gate, "max_count", 0))
            if not has_tests:
                res = _skipped("No test reports uploaded")
            else:
                msg = f"{skipped_tests} skipped tests (allowed: {limit})"
                res = _result(skipped_tests <= limit, msg, skipped_tests)
        elif gtype == "tests_present":
            res = _result(has_tests, "Test reports uploaded" if has_tests else "No test reports uploaded", None)
        else:
            continue  # release gates are evaluated on release images
        results.append(_finish(gate, gtype, res))
    status = "passed" if all(r["passed"] for r in results if not r["advisory"]) else "failed"
    return status, results


def evaluate_release_gates(
    profile: dict[str, Any], vulns: list[dict[str, Any]], *, image_status: str = "ready"
) -> list[dict[str, Any]]:
    """Release gates of one image; an image that is not scanned (yet) has nothing to judge."""
    out = []
    for gate in profile.get("gates", []):
        if not gate.get("enabled", True) or gate.get("type") != "release_cve":
            continue
        if image_status != "ready":
            msg = "Image scan failed" if image_status == "failed" else "Image not scanned yet"
            out.append(_finish(gate, "release_cve", _skipped(msg)))
            continue
        min_sev = gate.get("min_severity") or "critical"
        relevant = [
            v
            for v in vulns
            if severity_at_least(v["severity"], min_sev)
            and (v.get("fixed_version") or not gate.get("fixable_only", True))
            and v.get("vex_status") not in {"not_affected", "fixed"}
        ]
        limit = int(_num(gate, "max_count", 0))
        fixable = bool(gate.get("fixable_only", True))
        english = f"{len(relevant)} {'fixable ' if fixable else ''}CVEs ≥ {min_sev}" + (
            f" (allowed: {limit})" if limit else ""
        )
        out.append(_finish(gate, "release_cve", _result(len(relevant) <= limit, english, len(relevant))))
    return out
