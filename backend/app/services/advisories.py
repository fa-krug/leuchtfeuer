"""Advisory data for dependency findings whose rule is a vulnerability id (CVE, GHSA, ...).

Findings carry no package data yet; until they do, the package, versions, EPSS and KEV come from
the most recent vulnerability match of the same id in the project's release images (or, failing
that, the repository's default-branch SBOM scan).

Also the link between findings and vulnerability matches: which findings name a
vulnerability (``finding_vuln_condition``), and which repository matches a finding decides
(``repository_matches``), and the list of a repository's open vulnerable dependencies
(``vulnerable_dependencies``).
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.orm import Session

from app.models import Finding, Release, ReleaseImage, VulnerabilityMatch
from app.models.findings import OPEN_STATUSES

#: Vulnerability ids at the start of a rule id. Grype's SARIF can append the package name
#: (``CVE-2024-1234-openssl``), so only the prefix is matched.
_VULN_ID = re.compile(
    r"^(?:CVE-\d{4}-\d{4,}"
    r"|GHSA(?:-[0-9a-z]{4}){3}"
    r"|(?:PYSEC|GO|RUSTSEC|GSD|OSV|MAL)-\d{4}-\d+)",
    re.IGNORECASE,
)

OSV_URL = "https://osv.dev/vulnerability/{}"

#: VEX statuses after which a match no longer needs work.
SETTLED_VEX = ("not_affected", "fixed")


def vulnerability_id(rule_id: str) -> str | None:
    """The vulnerability id a rule id names (normalized like OSV spells it), or ``None``."""
    m = _VULN_ID.match(rule_id.strip())
    if not m:
        return None
    vid = m.group(0)
    if vid.upper().startswith("GHSA-"):
        return "GHSA-" + vid[5:].lower()
    return vid.upper()


def match_ids(m: VulnerabilityMatch) -> set[str]:
    """Normalized vulnerability ids of a match: its id and its aliases."""
    return {vid for x in (m.vuln_id, *(m.aliases or [])) if (vid := vulnerability_id(x or ""))}


def known_ids(db: Session, vid: str) -> set[str]:
    """``vid`` and the ids the vulnerability matches name as its aliases (a GHSA for a CVE and back)."""
    cond = (func.upper(VulnerabilityMatch.vuln_id) == vid.upper()) | func.jsonb_exists(VulnerabilityMatch.aliases, vid)
    ids = {vid}
    for m in db.scalars(select(VulnerabilityMatch).where(cond).limit(200)):
        ids |= match_ids(m)
    return ids


def finding_vuln_condition(ids: Iterable[str]) -> ColumnElement[bool]:
    """Findings whose rule names one of the (normalized) vulnerability ids. Grype can append the package
    name to the rule id (``CVE-2024-1234-openssl``), so the id also matches as a prefix before a ``-``."""
    rule = func.upper(Finding.rule_id)
    return or_(*(cond for i in sorted(ids) for cond in (rule == i.upper(), rule.like(f"{i.upper()}-%"))))


@dataclass
class RepositoryMatch:
    """A vulnerability match of a repository's default-branch SBOM and the findings that decide it."""

    match: VulnerabilityMatch
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts(self) -> bool:
        """Open: no finding names the vulnerability yet (it appeared between commits), or one that does
        is still open and not suppressed. Triage and suppressions of the findings decide."""
        if self.match.vex_status in SETTLED_VEX:
            return False
        return not self.findings or any(f.status in OPEN_STATUSES and not f.suppressed for f in self.findings)


def repository_matches(db: Session, repository_id: uuid.UUID, *, fixable_only: bool = False) -> list[RepositoryMatch]:
    """Unresolved matches of the repository's default-branch SBOM with the repository's dependency (``sca``)
    findings on the default branch that name the same vulnerability."""
    stmt = select(VulnerabilityMatch).where(
        VulnerabilityMatch.repository_id == repository_id, VulnerabilityMatch.resolved_at.is_(None)
    )
    if fixable_only:
        stmt = stmt.where(VulnerabilityMatch.fixed_version.is_not(None))
    matches = list(db.scalars(stmt))
    if not matches:
        return []
    by_id: dict[str, list[Finding]] = {}
    for f in db.scalars(
        select(Finding).where(
            Finding.repository_id == repository_id, Finding.category == "sca", Finding.on_default_branch.is_(True)
        )
    ):
        if vid := vulnerability_id(f.rule_id):
            by_id.setdefault(vid.upper(), []).append(f)
    out = []
    for m in matches:
        found = {f.id: f for i in match_ids(m) for f in by_id.get(i.upper(), [])}
        out.append(RepositoryMatch(m, list(found.values())))
    return out


def _fixed(value: str | None) -> list[str]:
    return [v.strip() for v in re.split(r"[,|]", value or "") if v.strip()]


def advisory_for(db: Session, rule_id: str, project_id: uuid.UUID, repository_id: uuid.UUID) -> dict[str, Any] | None:
    """Advisory data for a finding's rule id; ``None`` when the rule is not a vulnerability id."""
    vid = vulnerability_id(rule_id)
    if vid is None:
        return None
    cond = (func.upper(VulnerabilityMatch.vuln_id) == vid.upper()) | func.jsonb_exists(VulnerabilityMatch.aliases, vid)
    order = (VulnerabilityMatch.resolved_at.is_(None).desc(), VulnerabilityMatch.last_seen_at.desc())
    source: str | None = "release_images"
    match = db.scalar(
        select(VulnerabilityMatch)
        .join(ReleaseImage, ReleaseImage.id == VulnerabilityMatch.release_image_id)
        .join(Release, Release.id == ReleaseImage.release_id)
        .where(cond, Release.project_id == project_id)
        .order_by(*order)
        .limit(1)
    )
    if match is None:
        source = "repository_sbom"
        match = db.scalar(
            select(VulnerabilityMatch)
            .where(cond, VulnerabilityMatch.repository_id == repository_id)
            .order_by(*order)
            .limit(1)
        )
    if match is None:
        return {"id": vid, "url": OSV_URL.format(vid), "fixed_versions": [], "kev": False, "source": None}
    return {
        "id": vid,
        "url": OSV_URL.format(vid),
        "package": match.package_name,
        "version": match.package_version or None,
        "fixed_versions": _fixed(match.fixed_version),
        "epss": match.epss,
        "kev": bool(match.kev),
        "source": source,
    }


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
#: Vulnerable dependencies listed at most.
MAX_VULNERABLE = 200


def vulnerable_dependencies(db: Session, repository_id: uuid.UUID) -> str:
    """The open vulnerable dependencies of a repository as Markdown lines, most severe first: the matches of
    its default branch's SBOM (package, version, fixed version) and the open findings of its dependency
    scanners (SCA)."""
    matches = db.scalars(
        select(VulnerabilityMatch).where(
            VulnerabilityMatch.repository_id == repository_id,
            VulnerabilityMatch.resolved_at.is_(None),
            VulnerabilityMatch.vex_status.not_in(SETTLED_VEX),
        )
    ).all()
    findings = db.scalars(
        select(Finding).where(
            Finding.repository_id == repository_id,
            Finding.category == "sca",
            Finding.status.in_(OPEN_STATUSES),
            Finding.suppressed.is_(False),
        )
    ).all()
    rows: list[tuple[int, str]] = []
    for v in matches:
        fixed = f"fixed in {v.fixed_version}" if v.fixed_version else "no fixed version"
        what = f"{v.package_name} {v.package_version} ({v.package_type or 'package'})"
        rows.append((SEVERITY_ORDER.get(v.severity, 5), f"- {what}: {v.vuln_id}, {v.severity}, {fixed}"))
    for f in findings:
        where = f"{f.rule_id} ({f.tool}, {f.severity}) in {f.file or '?'}"
        rows.append((SEVERITY_ORDER.get(f.severity, 5), f"- {where}: {f.message[:300]}"))
    if not rows:
        return "no open vulnerable dependencies known"
    rows.sort()
    more = f"\n... and {len(rows) - MAX_VULNERABLE} more" if len(rows) > MAX_VULNERABLE else ""
    return "\n".join(line for _, line in rows[:MAX_VULNERABLE]) + more
