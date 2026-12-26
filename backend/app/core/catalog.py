from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from app.core.config import DATA_DIR

KPIS = ["security", "reliability", "maintainability", "coverage", "supply_chain"]
KPI_LABELS = {
    "security": "Security",
    "reliability": "Reliability",
    "maintainability": "Maintainability",
    "coverage": "Test coverage",
    "supply_chain": "Supply chain",
}
#: Column headings where the five grades sit side by side (the CLI's status table uses the same).
KPI_SHORT = {
    "security": "Sec",
    "reliability": "Rel",
    "maintainability": "Maint",
    "coverage": "Cov",
    "supply_chain": "Supply",
}
SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 … critical=4
CATEGORIES = [
    "sast", "lint", "typecheck", "secrets", "sca", "iac", "license",
    "complexity", "coverage", "container", "import", "dast",
]  # fmt: skip
#: Categories of dynamic tests of a staging target: their reference is the target, not the default branch (its
#: scans fix and count them), and they never take part in a merge request's gate.
DYNAMIC_CATEGORIES = ("dast",)
# Categories are what users see as "scan types": short name and plain label.
SCAN_TYPE_LABELS = {
    "sast": "SAST (code security)",
    "secrets": "Secrets",
    "sca": "SCA (vulnerable dependencies)",
    "license": "Licenses and SBOM",
    "container": "Container images",
    "iac": "Infrastructure as code",
    "lint": "Lint",
    "typecheck": "Type check",
    "complexity": "Complexity and duplication",
    "coverage": "Tests and coverage",
    "import": "SARIF import",
    "dast": "DAST",
}


@lru_cache
def load_catalog() -> dict[str, Any]:
    return json.loads((DATA_DIR / "tool-catalog.json").read_text())


def catalog_version() -> str:
    return load_catalog()["catalog_version"]


def tools_by_id() -> dict[str, dict[str, Any]]:
    return {t["id"]: t for t in load_catalog()["tools"]}


def packs() -> list[dict[str, Any]]:
    """Packs bundle the tools of one language or area; users choose packs, tools are the drill-down."""
    return list(load_catalog().get("packs", []))


def pack_of(tool_id: str, selected: set[str] | None = None) -> dict[str, Any] | None:
    """First pack containing the tool; with ``selected``, prefer a pack that has other selected tools."""
    candidates = [p for p in packs() if tool_id in p["tools"]]
    if selected is not None:
        for p in candidates:
            if any(t in selected for t in p["tools"] if t != tool_id):
                return p
    return candidates[0] if candidates else None


def scan_type_label(category: str) -> str:
    return SCAN_TYPE_LABELS.get(category, category.replace("_", " ").capitalize())


@lru_cache
def config_schema() -> dict[str, Any]:
    return json.loads((DATA_DIR / "leuchtfeuer-config.schema.json").read_text())


def severity_at_least(sev: str, minimum: str) -> bool:
    return SEVERITY_RANK.get(sev, 0) >= SEVERITY_RANK.get(minimum, 0)


def worst(severities: list[str]) -> str | None:
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))
