"""The current KPI snapshot of each project: read by the API, refreshed on change.

* ``services/kpichanges.py`` marks a project after every commit that changed one of its KPI inputs.
* The worker's KPI lane (:func:`refresh_next`) recomputes a marked project, stores the snapshot with a new
  version and writes today's history point.
* Readers use the stored snapshot; while a refresh is pending (or none was computed yet) they compute the
  KPIs live, so an answer never shows less than what was committed before it was asked.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from app.core.db import session_scope, utcnow
from app.models import KpiState, Project
from app.services import kpis

log = logging.getLogger(__name__)

#: A claimed refresh whose worker went away (crash, deploy) is taken over after this long.
CLAIM_TIMEOUT = timedelta(minutes=5)


#: The parts of a stored snapshot; one stored before a part existed is computed live until its next refresh.
_COMPLETE = frozenset({"kpis", "per_repo", "per_release", "dynamic", "findings"})


def _encode(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "kpis": data["kpis"],
        "per_repo": {str(k): v for k, v in data["per_repo"].items()},
        "per_release": {str(k): v for k, v in data["per_release"].items()},
        "dynamic": data["dynamic"],
        "findings": data["findings"],
    }


def _decode(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "kpis": raw["kpis"],
        "per_repo": {uuid.UUID(k): v for k, v in raw.get("per_repo", {}).items()},
        "per_release": {uuid.UUID(k): v for k, v in raw.get("per_release", {}).items()},
        "dynamic": raw["dynamic"],
        "findings": raw["findings"],
    }


def is_fresh(state: KpiState | None) -> bool:
    """A stored snapshot that covers every change committed so far (and has every part ``project_kpis`` has)."""
    return (
        state is not None
        and state.data is not None
        and state.covered >= state.requested
        and _COMPLETE.issubset(state.data)
    )


def states(db: Session, project_ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, KpiState]:
    ids = list(project_ids)
    if not ids:
        return {}
    return {s.project_id: s for s in db.scalars(select(KpiState).where(KpiState.project_id.in_(ids)))}


def current(db: Session, project: Project, state: KpiState | None = None) -> dict[str, Any]:
    """``kpis.project_kpis`` of the project: the stored snapshot when fresh, else computed now.

    ``state`` saves the lookup when the caller loaded the states of several projects at once.
    """
    if state is None:
        state = db.get(KpiState, project.id)
    if is_fresh(state):
        assert state is not None and state.data is not None
        return _decode(state.data)
    return kpis.project_kpis(db, project)


def repository(db: Session, project: Project, repo_id: uuid.UUID) -> dict[str, Any] | None:
    """The repository's KPIs from its project's fresh snapshot, or None (compute them live then)."""
    state = db.get(KpiState, project.id)
    if not is_fresh(state):
        return None
    assert state is not None and state.data is not None
    return state.data.get("per_repo", {}).get(str(repo_id))


def refresh_next(worker_id: str = "") -> bool:
    """Refresh one project whose snapshot is pending; False when there is none.

    The claim remembers the request it covers: a change committed while the KPIs are computed counts
    ``requested`` up again and the project stays pending, so no change is ever lost.
    """
    db = session_scope()
    try:
        row = db.execute(
            select(KpiState.project_id, KpiState.requested)
            .where(
                KpiState.requested > KpiState.covered,
                or_(KpiState.claimed_at.is_(None), KpiState.claimed_at < utcnow() - CLAIM_TIMEOUT),
            )
            .order_by(KpiState.computed_at.asc().nulls_first(), KpiState.project_id)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if row is None:
            db.rollback()
            return False
        project_id, requested = row
        db.execute(update(KpiState).where(KpiState.project_id == project_id).values(claimed_at=utcnow()))
        db.commit()

        project = db.get(Project, project_id)
        if project is None:  # deleted meanwhile; its snapshot went with it
            return True
        data = kpis.project_kpis(db, project)
        db.execute(
            update(KpiState)
            .where(KpiState.project_id == project_id)
            .values(
                data=_encode(data),
                version=KpiState.version + 1,
                computed_at=utcnow(),
                covered=func.greatest(KpiState.covered, requested),
                claimed_at=None,
            )
        )
        kpis.write_history(db, project_id, data)
        db.commit()
        log.debug("KPI snapshot of project %s refreshed by %s", project_id, worker_id)
        return True
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def refresh_all_pending(limit: int = 10_000) -> int:
    """Refresh every pending snapshot now (tests, tooling); returns how many were refreshed."""
    n = 0
    while n < limit and refresh_next():
        n += 1
    return n
