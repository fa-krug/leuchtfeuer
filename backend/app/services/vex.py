"""OpenVEX export of triage decisions on CVEs (https://github.com/openvex/spec).

Release images: the VEX status set on their vulnerability matches. Repositories: the triage of their
dependency findings.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.canonical import canonical_hash
from app.core.db import utcnow
from app.models import Finding, ReleaseImage, Repository, TriageDecision, VulnerabilityMatch
from app.models.findings import OPEN_STATUSES
from app.services.advisories import match_ids, vulnerability_id

VEX_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


class Assessed(Protocol):
    """What a VEX statement needs: a vulnerability match, or the triage of a repository's findings."""

    vuln_id: str
    aliases: list[str]
    purl: str | None
    package_name: str
    fixed_version: str | None
    vex_status: str
    vex_justification: str | None
    vex_at: datetime | None


@dataclass
class FindingAssessment:
    """The findings of one vulnerability in one repository, as one VEX status."""

    vuln_id: str
    aliases: list[str]
    purl: str | None
    package_name: str
    fixed_version: str | None
    vex_status: str
    vex_justification: str | None
    vex_at: datetime | None


#: Triage status → VEX status (``open`` is ``under_investigation``; a suppression is ``not_affected``).
AFFECTED = ("confirmed", "accepted_risk", "wont_fix")


def _assess(findings: Sequence[Finding], decisions: dict[uuid.UUID, TriageDecision]) -> tuple[str, str | None, Any]:
    """VEX status, justification and time of a vulnerability's findings in one repository. The finding that
    needs most work decides: affected, then under investigation, then not affected, then fixed."""

    def latest(fs: list[Finding]) -> tuple[str | None, datetime | None]:
        ds = sorted((d for f in fs if (d := decisions.get(f.id))), key=lambda d: d.created_at, reverse=True)
        return (ds[0].justification, ds[0].created_at) if ds else (None, None)

    affected = [f for f in findings if f.status in AFFECTED]
    if affected:
        just, at = latest(affected)
        accepted = next((f for f in affected if f.status == "accepted_risk" and f.accepted_until), None)
        if accepted and accepted.accepted_until:
            just = f"Risk accepted until {accepted.accepted_until.date().isoformat()}: {just or ''}".rstrip(": ")
        return "affected", just, at
    if any(f.status in OPEN_STATUSES and not f.suppressed for f in findings):
        return "under_investigation", None, None
    not_affected = [f for f in findings if f.status == "false_positive" or (f.suppressed and f.status != "fixed")]
    if not_affected:
        just, at = latest([f for f in not_affected if f.status == "false_positive"])
        if not just:
            just = next((f.suppression_reason for f in not_affected if f.suppression_reason), None)
        return "not_affected", just, at
    # A disabled scanner is no evidence of a fix: without another tool's, nobody knows.
    findings = [f for f in findings if f.fixed_reason != "tool_disabled"]
    if not findings:
        return "under_investigation", None, None
    fixed_at = max((f.fixed_at for f in findings if f.fixed_at), default=None)
    return "fixed", None, fixed_at


def repository_purl(path: str) -> str:
    return "pkg:generic/" + quote(path, safe="/")


def repository_items(db: Session, project_id: uuid.UUID) -> list[tuple[Assessed, ReleaseImage | None, str]]:
    """VEX items of a project's repositories: per repository and vulnerability, the triage of its dependency
    findings on the default branch (and fixed ones), with package data from the repository's matches."""
    repos = {r.id: r for r in db.scalars(select(Repository).where(Repository.project_id == project_id))}
    if not repos:
        return []
    groups: dict[tuple[uuid.UUID, str], list[Finding]] = {}
    for f in db.scalars(
        select(Finding).where(
            Finding.repository_id.in_(list(repos)),
            Finding.category == "sca",
            Finding.on_default_branch.is_(True) | (Finding.status == "fixed"),
        )
    ):
        if vid := vulnerability_id(f.rule_id):
            groups.setdefault((f.repository_id, vid), []).append(f)
    if not groups:
        return []
    ids = [f.id for fs in groups.values() for f in fs]
    decisions: dict[uuid.UUID, TriageDecision] = {}
    for d in db.scalars(select(TriageDecision).where(TriageDecision.finding_id.in_(ids))):
        if d.finding_id not in decisions or d.created_at > decisions[d.finding_id].created_at:
            decisions[d.finding_id] = d
    matches: dict[tuple[uuid.UUID, str], VulnerabilityMatch] = {}
    for m in db.scalars(
        select(VulnerabilityMatch)
        .where(VulnerabilityMatch.repository_id.in_(list(repos)))
        .order_by(VulnerabilityMatch.last_seen_at)
    ):
        for i in match_ids(m):
            matches[(m.repository_id, i)] = m  # type: ignore[index]  # the newest one wins
    out: list[tuple[Assessed, ReleaseImage | None, str]] = []
    for (repo_id, vid), fs in groups.items():
        status, just, at = _assess(fs, decisions)
        m = matches.get((repo_id, vid))
        item = FindingAssessment(
            vuln_id=vid,
            aliases=sorted(match_ids(m) - {vid}) if m else [],
            purl=m.purl if m else None,
            package_name=m.package_name if m else vid,
            fixed_version=m.fixed_version if m else None,
            vex_status=status,
            vex_justification=just,
            vex_at=at,
        )
        out.append((item, None, repository_purl(repos[repo_id].path)))
    return out


def split_ref(ref: str) -> tuple[str, str]:
    """``(registry, repository)`` of an image reference; Docker Hub names get ``docker.io`` and ``library/``."""
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref = ref.rsplit(":", 1)[0]
    parts = ref.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        return parts[0], "/".join(parts[1:])
    return "docker.io", ref if "/" in ref else f"library/{ref}"


def oci_purl(ref: str, digest: str) -> str:
    registry, repository = split_ref(ref)
    name = repository.rsplit("/", 1)[-1]
    return f"pkg:oci/{name}@{quote(digest)}?repository_url={registry}/{repository}"


def statement(m: Assessed, product_id: str) -> dict[str, Any]:
    st: dict[str, Any] = {
        "vulnerability": {"name": m.vuln_id, **({"aliases": m.aliases} if m.aliases else {})},
        "products": [{"@id": product_id, **({"subcomponents": [{"@id": m.purl}]} if m.purl else {})}],
        "status": m.vex_status,
    }
    if m.vex_at:
        st["timestamp"] = m.vex_at.isoformat()
    if m.vex_status == "not_affected":
        just = (m.vex_justification or "").strip()
        if just in JUSTIFICATIONS:
            st["justification"] = just
        else:
            st["impact_statement"] = just or "Assessed as not affected."
    elif m.vex_status == "affected":
        st["action_statement"] = m.vex_justification or (
            f"Update {m.package_name} to {m.fixed_version}." if m.fixed_version else "No fix available yet."
        )
    elif m.vex_justification:
        st["status_notes"] = m.vex_justification
    return st


def document(author: str, items: Sequence[tuple[Assessed, ReleaseImage | None, str]]) -> dict[str, Any]:
    statements = []
    for m, img, fallback_product in items:
        if m.vex_status == "under_investigation" and not m.vex_justification:
            continue
        product = oci_purl(img.ref, img.digest) if img and img.digest else fallback_product
        statements.append(statement(m, product))
    statements.sort(key=lambda s: (s["vulnerability"]["name"], s["products"][0]["@id"]))
    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "author": author,
        "role": "Document Creator",
        "timestamp": utcnow().isoformat(),
        "version": 1,
        "tooling": "Leuchtfeuer",
        "statements": statements,
    }
    doc["@id"] = "https://openvex.dev/docs/leuchtfeuer/" + canonical_hash(statements)[:32]
    return doc
