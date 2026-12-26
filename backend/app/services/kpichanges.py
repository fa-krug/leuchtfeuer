"""Which projects' KPIs a commit changed.

Every application session reports, after its commit, the projects whose KPI inputs it changed: open findings
on the default branch and their triage, default-branch scans (coverage, tests, size), SBOM packages,
vulnerability matches and their VEX status, releases and their images, repositories, measurement profiles.
Their KPI snapshot is then marked for a refresh (``kpi_states.requested`` counts up); the worker recomputes it.
Recording happens in a short transaction of its own after the commit, so a long
transaction (ingest) never holds the snapshot rows and a rolled back one marks nothing.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Connection, event, literal, or_, select, true
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, attributes, sessionmaker
from sqlalchemy.orm.unitofwork import UOWTransaction

from app.models import (
    Finding,
    KpiState,
    MeasurementProfile,
    Package,
    Project,
    Release,
    ReleaseImage,
    Repository,
    Scan,
    VulnerabilityMatch,
)

log = logging.getLogger(__name__)

_KEY = "leuchtfeuer.kpi_changes"
#: The finding columns the KPIs read; ingest touches every finding (last seen) without changing them.
FINDING_FIELDS = ("status", "suppressed", "on_default_branch", "kpi", "severity")


@dataclass
class Changes:
    """What changed, by the ids at hand; the projects are looked up when the refresh is requested."""

    projects: set[uuid.UUID] = field(default_factory=set)
    repositories: set[uuid.UUID] = field(default_factory=set)
    releases: set[uuid.UUID] = field(default_factory=set)
    images: set[uuid.UUID] = field(default_factory=set)
    scans: set[uuid.UUID] = field(default_factory=set)
    everything: bool = False

    def __bool__(self) -> bool:
        return self.everything or any((self.projects, self.repositories, self.releases, self.images, self.scans))

    def note(self, obj: Any, kind: str) -> None:
        """One object the flush inserted (``new``), updated (``dirty``) or deleted (``deleted``)."""
        match obj:
            case Finding():
                if kind == "new" and not obj.on_default_branch:
                    return  # a merge request's finding
                if kind == "dirty" and not any(attributes.get_history(obj, f).has_changes() for f in FINDING_FIELDS):
                    return
                self.repositories.add(obj.repository_id)
            case Scan():
                if obj.is_default_branch:
                    self.repositories.add(obj.repository_id)
            case Package():
                if obj.scan_id:
                    self.scans.add(obj.scan_id)
                if obj.release_image_id:
                    self.images.add(obj.release_image_id)
            case VulnerabilityMatch():
                if obj.repository_id:
                    self.repositories.add(obj.repository_id)
                if obj.release_image_id:
                    self.images.add(obj.release_image_id)
            case ReleaseImage():
                self.releases.add(obj.release_id)
            case Release():
                if kind != "dirty" or attributes.get_history(obj, "is_active").has_changes():
                    self.projects.add(obj.project_id)
            case Repository():
                if kind != "dirty":  # added or removed; its own fields are not KPI inputs
                    self.projects.add(obj.project_id)
            case Project():
                if kind == "new":
                    self.projects.add(obj.id)
            case MeasurementProfile():
                if obj.scope == "global":
                    # Creating the default global profile on first use changes no grade.
                    self.everything = self.everything or kind != "new"
                elif obj.project_id:
                    self.projects.add(obj.project_id)


def request(conn: Session | Connection, changes: Changes) -> None:
    """Mark the KPI snapshots of the changed projects for a refresh (in ``conn``'s transaction)."""
    if not changes:
        return
    conds = []
    if changes.everything:
        conds.append(true())
    if changes.projects:
        conds.append(Project.id.in_(changes.projects))
    if changes.repositories:
        conds.append(Project.id.in_(select(Repository.project_id).where(Repository.id.in_(changes.repositories))))
    if changes.releases:
        conds.append(Project.id.in_(select(Release.project_id).where(Release.id.in_(changes.releases))))
    if changes.images:
        conds.append(
            Project.id.in_(
                select(Release.project_id)
                .join(ReleaseImage, ReleaseImage.release_id == Release.id)
                .where(ReleaseImage.id.in_(changes.images))
            )
        )
    if changes.scans:
        conds.append(
            Project.id.in_(
                select(Repository.project_id)
                .join(Scan, Scan.repository_id == Repository.id)
                .where(Scan.id.in_(changes.scans))
            )
        )
    # Existing projects only (a deleted one takes its snapshot with it), in id order so that concurrent
    # requests lock the rows in the same order.
    projects = select(Project.id, literal(1)).where(or_(*conds)).order_by(Project.id)
    stmt = pg_insert(KpiState).from_select(["project_id", "requested"], projects)
    conn.execute(
        stmt.on_conflict_do_update(index_elements=[KpiState.project_id], set_={"requested": KpiState.requested + 1})
    )


def _after_flush(session: Session, _: UOWTransaction) -> None:
    changes = session.info.get(_KEY)
    if changes is None:
        changes = session.info[_KEY] = Changes()
    for obj in session.new:
        changes.note(obj, "new")
    for obj in session.dirty:
        if session.is_modified(obj, include_collections=False):
            changes.note(obj, "dirty")
    for obj in session.deleted:
        changes.note(obj, "deleted")


def _after_commit(session: Session) -> None:
    changes = session.info.pop(_KEY, None)
    if not changes:
        return
    try:
        with session.get_bind().connect() as conn:
            request(conn, changes)
            conn.commit()
    except Exception:  # never fail a commit that already happened; the daily refresh catches up
        log.exception("could not mark KPI snapshots for a refresh")


def _after_rollback(session: Session) -> None:
    session.info.pop(_KEY, None)


def watch(maker: sessionmaker[Session]) -> None:
    """Report the KPI changes of every session ``maker`` creates."""
    event.listen(maker, "after_flush", _after_flush)
    event.listen(maker, "after_commit", _after_commit)
    event.listen(maker, "after_rollback", _after_rollback)
