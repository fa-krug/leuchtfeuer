"""Finding occurrences: which findings a scan saw, and how long they are kept.

An occurrence row links a finding to every scan that saw it. Besides the finding's history, the rows are a
scan's fingerprint set: a baseline's set decides which findings of a later scan are new.

A month after a finding was fixed its occurrences are removed (:func:`prune_fixed`), which keeps the table from
growing with every pipeline forever. The finding keeps the span it existed in (from the scan that first saw it
to the scan that fixed it) and :func:`baseline_fingerprints` counts it as present for any baseline inside that
span: a branch from an old commit that still has the problem never meets it as new. Inside the span the finding
may have been fixed and back in between; the baseline then counts it as present all the same, which can only
keep a finding from counting as new, never make an old one new.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import delete, select, tuple_, update
from sqlalchemy.orm import Session, aliased

from app.core.db import utcnow
from app.models import Finding, FindingOccurrence, Scan

#: How long the occurrences of a fixed finding are kept after the fix.
KEEP_FIXED: Final = timedelta(days=30)
#: Findings pruned per transaction.
BATCH: Final = 500


def baseline_fingerprints(db: Session, baseline: Scan) -> set[str]:
    """The fingerprints present in ``baseline``: its occurrences plus fixed findings whose occurrences were
    removed and that existed at the baseline's time."""
    seen = set(
        db.scalars(
            select(Finding.fingerprint)
            .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
            .where(FindingOccurrence.scan_id == baseline.id)
        )
    )
    seen.update(
        db.scalars(
            select(Finding.fingerprint).where(
                Finding.repository_id == baseline.repository_id,
                Finding.occurrences_pruned_from <= baseline.created_at,
                Finding.occurrences_pruned_until > baseline.created_at,
            )
        )
    )
    return seen


def prune_fixed(db: Session, keep: timedelta = KEEP_FIXED) -> dict[str, int]:
    """Remove the occurrences of findings fixed longer than ``keep`` ago (committing per batch).

    Each finding is pruned once per fix: one that was seen again after its span (reopened and fixed again) is
    pruned again, its span extended to the new fix.
    """
    cutoff = utcnow() - keep
    first, fixing = aliased(Scan), aliased(Scan)
    findings = occurrences = 0
    after: tuple[datetime, uuid.UUID] | None = None
    while True:
        stmt = (
            select(Finding.id, Finding.first_seen_at, Finding.fixed_at, first.created_at, fixing.created_at)
            .outerjoin(first, first.id == Finding.first_seen_scan_id)
            .outerjoin(fixing, fixing.id == Finding.fixed_scan_id)
            .where(
                Finding.status == "fixed",
                Finding.fixed_at < cutoff,
                Finding.occurrences_pruned_until.is_(None) | (Finding.last_seen_at >= Finding.occurrences_pruned_until),
            )
            .order_by(Finding.fixed_at, Finding.id)
            .limit(BATCH)
        )
        if after is not None:  # each finding at most once per run
            stmt = stmt.where(tuple_(Finding.fixed_at, Finding.id) > tuple_(*after))
        rows = db.execute(stmt).all()
        if not rows:
            return {"findings": findings, "occurrences": occurrences}
        ids = [r[0] for r in rows]
        for fid, first_seen_at, fixed_at, first_scan_at, fixing_scan_at in rows:
            # Scan times when the scans are known, the finding's own times otherwise.
            db.execute(
                update(Finding)
                .where(Finding.id == fid)
                .values(
                    occurrences_pruned_from=first_scan_at or first_seen_at,
                    occurrences_pruned_until=fixing_scan_at or fixed_at,
                )
            )
        res = db.execute(delete(FindingOccurrence).where(FindingOccurrence.finding_id.in_(ids)))
        findings += len(ids)
        occurrences += res.rowcount or 0
        after = (rows[-1][2], rows[-1][0])
        db.commit()
