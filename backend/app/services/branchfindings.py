"""Findings of branches that ended.

A finding seen only on branches other than the default one (``on_default_branch`` false: a merge request's, or a
branch pushed without one) is open while its change may still reach the default branch. Only the default branch's
scans mark findings fixed, so a finding of a merge request that was closed, or merged without it, or of a branch
that was deleted, would stay open for good.

The repository's scheduled pipeline reports the branches that live (``POST /ci/branches``: a branch with an open
merge request, or one that exists); :func:`close_ended` then ends the findings none of whose branches lives with the
status ``branch_closed``. It is no fix (the change never reached the default branch, or reached it without the
finding), so the finding is not ``fixed`` and stays out of every list but its scans'. A finding that shows up again
in a scan opens again (``ingest``, audited as ``finding.reopened``).

A finding seen less than :data:`GRACE` ago waits, so the default branch's scan after a merge comes first (a finding
that ended early and is then found on the default branch just opens again).
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.models import Finding, FindingOccurrence, Repository, Scan
from app.models.findings import OPEN_STATUSES
from app.services import audit

#: The status of a finding whose branches all ended without it reaching the default branch.
STATUS = "branch_closed"
#: How long after it was last seen a finding waits at least (the default branch's scan after a merge comes first).
GRACE = timedelta(days=1)


def _candidates(repo: Repository) -> Select[Any]:
    """Open findings of the repository that only branches other than the default one have shown, not seen lately."""
    return select(Finding.id).where(
        Finding.repository_id == repo.id,
        Finding.on_default_branch.is_(False),
        Finding.status.in_(OPEN_STATUSES),
        Finding.last_seen_at < utcnow() - GRACE,
    )


def has_candidates(db: Session, repo: Repository) -> bool:
    return db.scalar(_candidates(repo).limit(1)) is not None


def _branches(db: Session, repo: Repository) -> dict[uuid.UUID, set[str]]:
    """The branches (other than the default one) each candidate was seen on: its occurrences' scans and the scan
    that saw it last."""
    ids = _candidates(repo).scalar_subquery()
    out: dict[uuid.UUID, set[str]] = defaultdict(set)
    seen = (
        select(FindingOccurrence.finding_id, Scan.branch)
        .join(Scan, Scan.id == FindingOccurrence.scan_id)
        .where(FindingOccurrence.finding_id.in_(ids), Scan.is_default_branch.is_(False))
        .distinct()
    )
    last = (
        select(Finding.id, Scan.branch)
        .join(Scan, Scan.id == Finding.last_seen_scan_id)
        .where(Finding.id.in_(ids), Scan.is_default_branch.is_(False))
    )
    for fid, branch in [*db.execute(seen), *db.execute(last)]:
        if branch and branch != repo.default_branch:
            out[fid].add(branch)
    return out


def close_ended(db: Session, repo: Repository, alive: set[str], by: audit.Actor = audit.SCHEDULER) -> int:
    """End the repository's open findings none of whose branches is in ``alive`` (``branch_closed``, audited);
    returns their number."""
    branches = _branches(db, repo)
    if not branches:
        return 0
    ended = [fid for fid, seen in branches.items() if not seen & alive]
    if not ended:
        return 0
    for f in db.scalars(select(Finding).where(Finding.id.in_(ended)).order_by(Finding.id)):
        prev = f.status
        f.status = STATUS
        audit.record(
            db,
            "finding.branch_closed",
            by=by,
            object_type="finding",
            object_id=f.id,
            before={"status": prev},
            after={"status": STATUS, "branches": sorted(branches[f.id])},
        )
    return len(ended)
