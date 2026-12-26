"""Mapping of tool results to the Leuchtfeuer severity scale and KPIs."""

from __future__ import annotations

from fnmatch import fnmatchcase
from typing import Any

from app.core.catalog import SEVERITIES, tools_by_id

CATEGORY_KPI = {
    "sast": "security",
    "secrets": "security",
    "sca": "security",
    "iac": "security",
    "lint": "maintainability",
    "typecheck": "reliability",
    "complexity": "maintainability",
    "license": "supply_chain",
    "container": "supply_chain",
    "coverage": "coverage",
    "import": "maintainability",
    "dast": "security",
}


def _match(table: dict[str, str], tool: str, rule_id: str) -> str | None:
    key = f"{tool}:{rule_id}"
    # Most specific (longest) pattern wins so "ruff:F821" beats "ruff:F*".
    for pattern in sorted(table, key=len, reverse=True):
        if fnmatchcase(key, pattern):
            return table[pattern]
    return None


def cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def map_severity(
    profile: dict[str, Any],
    tool: str,
    category: str,
    rule_id: str,
    level: str | None,
    result_props: dict[str, Any],
    rule_props: dict[str, Any],
) -> str:
    mapping = profile.get("severity_mapping", {})
    explicit = _match(mapping.get("rules", {}), tool, rule_id)
    if explicit in SEVERITIES:
        return explicit
    # Tools that state their own severity.
    for props in (result_props, rule_props):
        sev = props.get("leuchtfeuer/severity") or props.get("severity") or props.get("issue_severity")
        if isinstance(sev, str) and sev.lower() in SEVERITIES:
            return sev.lower()
        if isinstance(sev, str) and sev.lower() in {"error", "warning", "note"}:
            level = level or sev.lower()
        score = props.get("security-severity")
        if score is not None:
            try:
                return cvss_to_severity(float(score))
            except (TypeError, ValueError):
                pass
    cat_default = mapping.get("category_defaults", {}).get(category)
    if cat_default in SEVERITIES:
        return cat_default
    cat_levels = mapping.get("category_levels", {}).get(category)
    if cat_levels and (level or "warning") in cat_levels:
        return cat_levels[level or "warning"]
    levels = mapping.get("sarif_levels", {"error": "high", "warning": "medium", "note": "low", "none": "info"})
    return levels.get(level or "warning", "medium")


def map_kpi(profile: dict[str, Any], tool: str, category: str, rule_id: str, tags: list[str]) -> str:
    explicit = _match(profile.get("kpi_mapping", {}), tool, rule_id)
    if explicit:
        return explicit
    lowered = {t.lower() for t in tags}
    if category in {"sast", "secrets", "sca"} or "security" in lowered:
        return "security"
    if lowered & {"correctness", "bug", "reliability", "problem"}:
        return "reliability"
    cat_tool = tools_by_id().get(tool)
    if cat_tool:
        return cat_tool["kpi"]
    return CATEGORY_KPI.get(category, "maintainability")
