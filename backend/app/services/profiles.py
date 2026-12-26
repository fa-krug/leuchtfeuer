"""Measurement profiles: one versioned global default and optional per-project overrides.

A project override stores only what differs from the global profile (``differences``), so it follows every later
global change it does not set itself. ``validate`` checks a profile or override before it is saved: gates by
type (``GATE_FIELDS``), the effective grade thresholds (``check_thresholds``), mappings and developer hooks.
"""

from __future__ import annotations

import copy
import uuid
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.catalog import CATEGORIES, KPIS, SEVERITIES, load_catalog
from app.core.errors import ApiError
from app.models import MeasurementProfile, ProfileVersion
from app.services.gates import GATE_TYPES

#: The files ``leuchtfeuer init`` may write beside the pipeline, each switched on or off in ``developer_hooks``.
DEVELOPER_HOOKS: Final = ("pre_commit_hook", "agent_skill")


def default_profile() -> dict[str, Any]:
    tools = {t["id"]: {"enabled": bool(t["default_enabled"])} for t in load_catalog()["tools"]}
    return {
        "tools": tools,
        "severity_mapping": {
            "sarif_levels": {"error": "high", "warning": "medium", "note": "low", "none": "info"},
            "category_defaults": {"secrets": "high"},
            # SARIF level → severity per category; linters report most rules as "error", which is not
            # the same as a high-severity security issue.
            "category_levels": {
                "lint": {"error": "medium", "warning": "low", "note": "info", "none": "info"},
                "complexity": {"error": "low", "warning": "low", "note": "info", "none": "info"},
                "iac": {"error": "medium", "warning": "low", "note": "info", "none": "info"},
            },
            "rules": {
                # "<tool>:<rule glob>": "<severity>"; the most specific (longest) pattern wins.
                "ruff:*": "low",
                "ruff:F*": "medium",
                "ruff:B*": "medium",
                "ruff:S*": "medium",
                "ruff:E9*": "high",
                "ruff:F821": "high",
                "ruff:F822": "high",
                "lizard:*": "low",
                "jscpd:*": "low",
            },
        },
        "kpi_mapping": {
            # "<tool>:<rule glob>": "<kpi>" overrides the catalog default KPI of a tool.
            "ruff:F*": "reliability",
            "ruff:E9*": "reliability",
            "ruff:PLE*": "reliability",
            "ruff:B*": "reliability",
            "ruff:S*": "security",
            "eslint:no-undef": "reliability",
            "eslint:no-unreachable": "reliability",
            "eslint:no-dupe-*": "reliability",
            "eslint:no-unsafe-*": "reliability",
            "eslint:@typescript-eslint/no-floating-promises": "reliability",
            "golangci-lint:errcheck": "reliability",
            "golangci-lint:govet": "reliability",
            "golangci-lint:staticcheck": "reliability",
            "golangci-lint:gosec": "security",
            "biome:lint/correctness/*": "reliability",
            "biome:lint/security/*": "security",
        },
        "thresholds": {
            # Worst open severity → grade (Sonar-like rating).
            "security": {"B": "low", "C": "medium", "D": "high", "E": "critical"},
            "reliability": {"B": "low", "C": "medium", "D": "high", "E": "critical"},
            "supply_chain": {"B": "low", "C": "medium", "D": "high", "E": "critical"},
            # Weighted debt points per 1,000 lines of code (critical 10, high 5, medium 2, low 1).
            "maintainability": {"A": 5, "B": 10, "C": 20, "D": 50},
            # Minimum coverage in percent.
            "coverage": {"A": 80, "B": 70, "C": 50, "D": 30},
        },
        "gates": [
            {
                "id": "no_new_critical_high",
                "name": "No new Critical or High findings",
                "type": "new_findings",
                "enabled": True,
                "min_severity": "high",
                "max_count": 0,
            },
            {
                "id": "no_secrets",
                "name": "No new secrets",
                "type": "new_findings",
                "enabled": True,
                "category": "secrets",
                "min_severity": "info",
                "max_count": 0,
            },
            {
                "id": "coverage_changed_lines",
                "name": "Coverage on changed lines at least 80%",
                "type": "coverage_changed_lines",
                "enabled": True,
                "min": 80,
            },
            {"id": "no_failing_tests", "name": "No failing tests", "type": "failing_tests", "enabled": True},
            {
                "id": "no_fixable_critical_cve",
                "name": "No release image with a fixable Critical CVE",
                "type": "release_cve",
                "enabled": True,
                "min_severity": "critical",
                "fixable_only": True,
            },
            {
                "id": "no_new_medium_security",
                "name": "No new Medium or higher security findings",
                "type": "new_findings",
                "enabled": False,
                "kpi": "security",
                "min_severity": "medium",
                "max_count": 0,
            },
            {
                "id": "no_new_reliability_issues",
                "name": "No new Medium or higher reliability issues",
                "type": "new_findings",
                "enabled": False,
                "kpi": "reliability",
                "min_severity": "medium",
                "max_count": 0,
            },
            {
                "id": "no_new_vulnerable_dependencies",
                "name": "No new vulnerable dependencies (High or higher)",
                "type": "new_findings",
                "enabled": False,
                "category": "sca",
                "min_severity": "high",
                "max_count": 0,
            },
            {
                "id": "no_new_license_violations",
                "name": "No new license violations",
                "type": "new_findings",
                "enabled": True,
                "category": "license",
                "min_severity": "info",
                "max_count": 0,
            },
            {
                "id": "no_new_iac_misconfigurations",
                "name": "No new Medium or higher IaC misconfigurations",
                "type": "new_findings",
                "enabled": False,
                "category": "iac",
                "min_severity": "medium",
                "max_count": 0,
            },
            {
                "id": "limit_new_findings",
                "name": "At most 10 new findings on changed lines",
                "type": "new_findings",
                "enabled": True,
                "min_severity": "low",
                "max_count": 10,
                # Counts what the change touched, like the pre-commit check.
                "changed_lines_only": True,
            },
            {
                "id": "coverage_overall",
                "name": "Overall coverage at least 60%",
                "type": "coverage_overall",
                "enabled": True,
                "min": 60,
            },
            {
                "id": "no_coverage_drop",
                "name": "Overall coverage does not drop",
                "type": "coverage_delta",
                "enabled": True,
                "max_drop": 0.5,
            },
            {
                "id": "test_reports_required",
                "name": "Test reports are uploaded",
                "type": "tests_present",
                "enabled": False,
            },
            {
                "id": "no_skipped_tests",
                "name": "No skipped tests",
                "type": "skipped_tests",
                "enabled": True,
                "max_count": 0,
            },
            {
                "id": "no_fixable_high_cve",
                "name": "No release image with a fixable High CVE",
                "type": "release_cve",
                "enabled": False,
                "min_severity": "high",
                "fixable_only": True,
            },
        ],
        "licenses": {
            "allow": [],
            "deny": ["AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0", "BUSL-1.1"],
        },
        "developer_hooks": {
            # `leuchtfeuer init` writes .githooks/pre-commit: `leuchtfeuer precommit` before every
            # commit, once each developer activated it (see services/githooks.py).
            "pre_commit_hook": True,
            # `leuchtfeuer init` writes the agent skill to .claude/skills/leuchtfeuer/SKILL.md and
            # .agents/skills/leuchtfeuer/SKILL.md: how coding agents use Leuchtfeuer (services/agentskill.py).
            "agent_skill": True,
        },
    }


def deep_merge(base: Any, over: Any) -> Any:
    if isinstance(base, dict) and isinstance(over, dict):
        out = copy.deepcopy(base)
        for k, v in over.items():
            out[k] = deep_merge(out.get(k), v) if k in out else copy.deepcopy(v)
        return out
    if isinstance(base, list) and isinstance(over, list) and _is_gate_list(base) and _is_gate_list(over):
        by_id = {g["id"]: copy.deepcopy(g) for g in base}
        order = [g["id"] for g in base]
        for g in over:
            if g["id"] in by_id:
                by_id[g["id"]] = deep_merge(by_id[g["id"]], g)
            else:
                by_id[g["id"]] = copy.deepcopy(g)
                order.append(g["id"])
        return [by_id[i] for i in order]
    return copy.deepcopy(over)


def _is_gate_list(v: list[Any]) -> bool:
    return all(isinstance(g, dict) and "id" in g for g in v)


def overridden_paths(override: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(override, dict):
        for k, v in override.items():
            paths.extend(overridden_paths(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(override, list) and _is_gate_list(override):
        for g in override:
            for k, v in g.items():
                if k != "id":
                    paths.extend(overridden_paths(v, f"{prefix}.{g['id']}.{k}"))
    else:
        paths.append(prefix)
    return paths


class _Same:
    """Marker of :func:`differences`: the override says nothing the base does not already say."""


_SAME: Final = _Same()


def differences(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """The part of ``override`` that differs from ``base``: ``deep_merge(base, result)`` equals
    ``deep_merge(base, override)``. A project override stores only this, so it keeps following every
    later change of the global profile it does not set itself."""
    out = _differences(base, override)
    return {} if isinstance(out, _Same) else out


def _differences(base: Any, over: Any) -> Any:
    if isinstance(base, dict) and isinstance(over, dict):
        out = {}
        for k, v in over.items():
            d = _differences(base[k], v) if k in base else copy.deepcopy(v)
            if not isinstance(d, _Same):
                out[k] = d
        return out or _SAME
    if isinstance(base, list) and isinstance(over, list) and _is_gate_list(base) and _is_gate_list(over):
        by_id = {g["id"]: g for g in base}
        gates = []
        for g in over:
            known = by_id.get(g["id"])
            if known is None:
                gates.append(copy.deepcopy(g))
                continue
            changed = {k: copy.deepcopy(v) for k, v in g.items() if k != "id" and (k not in known or known[k] != v)}
            if changed:
                gates.append({"id": g["id"], **changed})
        return gates or _SAME
    return _SAME if base == over and type(base) is type(over) else copy.deepcopy(over)


def get_global(db: Session) -> MeasurementProfile:
    prof = db.scalar(select(MeasurementProfile).where(MeasurementProfile.scope == "global"))
    if prof is None:
        prof = MeasurementProfile(scope="global", version=1, content=default_profile())
        db.add(prof)
        db.flush()
        db.add(ProfileVersion(profile_id=prof.id, version=1, content=prof.content))
        db.flush()
    return prof


def get_project_override(db: Session, project_id: uuid.UUID) -> MeasurementProfile | None:
    return db.scalar(select(MeasurementProfile).where(MeasurementProfile.project_id == project_id))


def effective(db: Session, project_id: uuid.UUID | None) -> tuple[dict[str, Any], str]:
    """Return the effective profile and its version label ``g<global>.p<project>``."""
    glob = get_global(db)
    content = deep_merge(default_profile(), glob.content)  # new catalog tools appear automatically
    label = f"g{glob.version}"
    if project_id is not None:
        over = get_project_override(db, project_id)
        if over is not None and over.content:
            content = deep_merge(content, over.content)
            label += f".p{over.version}"
        else:
            label += ".p0"
    return content, label


def save(db: Session, prof: MeasurementProfile, content: dict[str, Any], by: str | None) -> MeasurementProfile:
    prof.version += 1
    prof.content = content
    prof.updated_by = by
    db.add(ProfileVersion(profile_id=prof.id, version=prof.version, content=content, created_by=by))
    db.flush()
    return prof


def save_project_override(
    db: Session, project_id: uuid.UUID, override: dict[str, Any], by: str | None
) -> MeasurementProfile:
    prof = get_project_override(db, project_id)
    if prof is None:
        prof = MeasurementProfile(scope="project", project_id=project_id, version=0, content={})
        db.add(prof)
        db.flush()
    return save(db, prof, override, by)


# --- validation -------------------------------------------------------------------------------------

GATE_FIELDS: Final[dict[str, tuple[str, ...]]] = {
    "new_findings": ("min_severity", "max_count", "category", "kpi", "changed_lines_only"),
    "coverage_changed_lines": ("min",),
    "coverage_overall": ("min",),
    "coverage_delta": ("max_drop",),
    "failing_tests": (),
    "skipped_tests": ("max_count",),
    "tests_present": (),
    "release_cve": ("min_severity", "fixable_only", "max_count"),
}
"""The parameters of a gate by its type, besides the fields every gate has (``COMMON_GATE_FIELDS``)."""

COMMON_GATE_FIELDS: Final = ("id", "name", "type", "enabled", "advisory")

_NUMBER_FIELDS: Final = ("min", "max_count", "max_drop")
_BOOL_FIELDS: Final = ("enabled", "advisory", "fixable_only", "changed_lines_only")
_SEVERITY_KPIS: Final = ("security", "reliability", "supply_chain")
_GRADE_STEPS: Final = {"severity": ("B", "C", "D", "E"), "number": ("A", "B", "C", "D")}


def _invalid(message: str) -> ApiError:
    return ApiError(422, "invalid_profile", message)


def checked_gates(current: list[dict[str, Any]], sent: Any) -> list[dict[str, Any]]:
    """The gates of a profile or override, checked against the gates it changes (``current``).

    A gate of ``current`` keeps its type (``type`` may be left out); a new gate needs one. Every field must
    belong to the gate's type (``GATE_FIELDS``) and hold a valid value. 422 ``invalid_profile`` otherwise.
    """
    if sent is None:
        return []
    if not isinstance(sent, list):
        raise _invalid("gates must be a list")
    by_id = {g["id"]: g for g in current if isinstance(g, dict) and "id" in g}
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for gate in sent:
        if not isinstance(gate, dict) or not isinstance(gate.get("id"), str) or not gate["id"]:
            raise _invalid("every gate needs an id")
        gid = gate["id"]
        if gid in seen:
            raise _invalid(f"gate {gid} is listed twice")
        seen.add(gid)
        known = by_id.get(gid)
        gtype = gate.get("type")
        if gtype is not None and gtype not in GATE_TYPES:
            raise _invalid(f"gate {gid}: unknown gate type {gtype}")
        if known is not None:
            if gtype is not None and gtype != known.get("type"):
                raise _invalid(f"gate {gid} is of type {known.get('type')}; its type cannot change")
            gtype = known.get("type")
        elif gtype is None:
            raise _invalid(f"gate {gid} is new and needs a type")
        allowed = COMMON_GATE_FIELDS + GATE_FIELDS.get(str(gtype), ())
        for key in gate:
            if key not in allowed:
                raise _invalid(
                    f"gate {gid}: {key} is not a field of a {gtype} gate (allowed: {', '.join(sorted(allowed))})"
                )
        _check_gate_values(gid, gate)
        out.append(copy.deepcopy(gate))
    return out


def _check_gate_values(gid: str, gate: dict[str, Any]) -> None:
    if "name" in gate and (not isinstance(gate["name"], str) or not gate["name"].strip()):
        raise _invalid(f"gate {gid}: name must be a non-empty text")
    if "min_severity" in gate and gate["min_severity"] not in SEVERITIES:
        raise _invalid(f"gate {gid}: invalid severity {gate['min_severity']} (one of {', '.join(SEVERITIES)})")
    if gate.get("category") is not None and gate["category"] not in CATEGORIES:
        raise _invalid(f"gate {gid}: invalid category {gate['category']}")
    if gate.get("kpi") is not None and gate["kpi"] not in KPIS:
        raise _invalid(f"gate {gid}: invalid KPI {gate['kpi']} (one of {', '.join(KPIS)})")
    for key in _NUMBER_FIELDS:
        v = gate.get(key)
        if v is not None and (isinstance(v, bool) or not isinstance(v, int | float) or v < 0):
            raise _invalid(f"gate {gid}: {key} must be a number ≥ 0")
        if key in ("min", "max_drop") and v is not None and v > 100:
            raise _invalid(f"gate {gid}: {key} is a percentage and must be at most 100")
    if isinstance(gate.get("max_count"), float) and not gate["max_count"].is_integer():
        raise _invalid(f"gate {gid}: max_count must be a whole number")
    for key in _BOOL_FIELDS:
        if key in gate and not isinstance(gate[key], bool):
            raise _invalid(f"gate {gid}: {key} must be true or false")


def check_thresholds(thresholds: Any) -> None:
    """The grade thresholds of an effective profile, complete and in order (422 ``invalid_profile`` otherwise).

    Security, reliability and supply chain map ``B`` to ``E`` to a severity that may only grow worse;
    maintainability's debt limits ``A`` to ``D`` may only rise, coverage's minimum percentages only fall.
    """
    if not isinstance(thresholds, dict):
        raise _invalid("thresholds must be an object")
    for kpi in thresholds:
        if kpi not in KPIS:
            raise _invalid(f"thresholds: unknown KPI {kpi} (one of {', '.join(KPIS)})")
    for kpi in KPIS:
        steps = _GRADE_STEPS["severity" if kpi in _SEVERITY_KPIS else "number"]
        th = thresholds.get(kpi)
        if not isinstance(th, dict):
            raise _invalid(f"thresholds.{kpi} must be an object with the grades {', '.join(steps)}")
        for grade in th:
            if grade not in steps:
                raise _invalid(f"thresholds.{kpi}: unknown grade {grade} (one of {', '.join(steps)})")
        missing = [g for g in steps if g not in th]
        if missing:
            raise _invalid(f"thresholds.{kpi}: grade {missing[0]} is missing")
        if kpi in _SEVERITY_KPIS:
            for grade in steps:
                if th[grade] not in SEVERITIES:
                    raise _invalid(f"thresholds.{kpi}.{grade}: invalid severity {th[grade]}")
            ranks = [SEVERITIES.index(th[g]) for g in steps]  # critical = 0
            if ranks != sorted(ranks, reverse=True):
                raise _invalid(f"thresholds.{kpi}: each grade from B to E needs the same or a worse severity")
            continue
        for grade in steps:
            v = th[grade]
            if isinstance(v, bool) or not isinstance(v, int | float) or v < 0:
                raise _invalid(f"thresholds.{kpi}.{grade} must be a number ≥ 0")
            if kpi == "coverage" and v > 100:
                raise _invalid(f"thresholds.{kpi}.{grade} is a percentage and must be at most 100")
        values = [float(th[g]) for g in steps]
        if kpi == "coverage" and values != sorted(values, reverse=True):
            raise _invalid("thresholds.coverage: the minimum coverage must fall from A to D")
        if kpi == "maintainability" and values != sorted(values):
            raise _invalid("thresholds.maintainability: the debt limit must rise from A to D")


def validate(content: Any, base: dict[str, Any]) -> None:
    """A profile (``base``: the code's default) or project override (``base``: default and global profile),
    checked as a whole: its gates against the base's, the effective thresholds, mappings and developer hooks.
    422 ``invalid_profile`` with the first problem otherwise."""
    if not isinstance(content, dict):
        raise _invalid("the profile must be an object")
    checked_gates(base.get("gates") or [], content.get("gates"))
    merged = deep_merge(base, content)
    check_thresholds(merged.get("thresholds"))
    rules = (merged.get("severity_mapping") or {}).get("rules") or {}
    for pattern, severity in rules.items():
        if severity not in SEVERITIES:
            raise _invalid(f"severity_mapping.rules.{pattern}: invalid severity {severity}")
    for pattern, kpi in (merged.get("kpi_mapping") or {}).items():
        if kpi not in KPIS:
            raise _invalid(f"kpi_mapping.{pattern}: invalid KPI {kpi}")
    hooks = content.get("developer_hooks")
    if hooks is not None and not isinstance(hooks, dict):
        raise _invalid("developer_hooks must be an object")
    for key, value in (hooks or {}).items():
        if key not in DEVELOPER_HOOKS or not isinstance(value, bool):
            raise _invalid(f"developer_hooks.{key}: only {' and '.join(DEVELOPER_HOOKS)}, with true or false")
