"""Dependency holds: a direct dependency of a repository that stays where it is for a recorded reason.

A maintainer records a hold (``leuchtfeuer deps hold``, the API or the repository page) with a reason, an optional
exclusive version ceiling ``below`` and an optional expiry. While it is active (no expiry, or one in the future):

* ``GET /ci/config`` hands it to the CLI, so ``leuchtfeuer daily`` and ``leuchtfeuer deps update`` respect it;
* ``POST /ci/dependencies`` lists the package as *held* instead of outdated (:func:`classify`), so a known blocker
  raises no event; an outdated package whose hold expired is outdated again, annotated with the expired hold.

Ecosystems are those of the outdated check (``npm``, ``pypi``, ``go``). ``pypi`` names are compared normalized
(PEP 503), the others as given. Versions compare numerically (:func:`version_key`): a leading ``v`` is dropped and
missing parts count as 0, so below ``7`` holds ``7.0.0`` but not ``6.9.9``.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.models import DependencyHold

#: The ecosystems of the outdated-dependency check.
ECOSYSTEMS = ("npm", "pypi", "go", "docker")
#: A version ceiling: a stable version such as ``7``, ``7.1`` or ``v1.2.3``.
BELOW_PATTERN = r"^v?\d+(\.\d+)*$"
_PEP503 = re.compile(r"[-_.]+")
_LEADING_DIGITS = re.compile(r"\d+")


def normalize_name(ecosystem: str, name: str) -> str:
    """The name holds are stored and compared by: PEP 503 for ``pypi`` (lowercase, runs of ``-_.`` as ``-``)."""
    name = name.strip()
    return _PEP503.sub("-", name).lower() if ecosystem == "pypi" else name


def version_key(version: str) -> tuple[int, ...] | None:
    """The numeric parts of a version (``v1.2.3`` → ``(1, 2, 3)``; ``7.0.0-rc.1`` → ``(7, 0, 0)``), or None when it
    does not start with a number. Trailing zeros are dropped, so ``7`` and ``7.0.0`` are equal."""
    text = version.strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    parts: list[int] = []
    for piece in text.split("."):
        m = _LEADING_DIGITS.match(piece)
        if m is None:
            break
        parts.append(int(m.group()))
        if m.end() != len(piece):  # a pre-release or build suffix ends the numeric part
            break
    if not parts:
        return None
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def compare_versions(a: str, b: str) -> int | None:
    """-1, 0 or 1 as ``a`` is lower than, equal to or higher than ``b``; None when one is no version."""
    ka, kb = version_key(a), version_key(b)
    if ka is None or kb is None:
        return None
    width = max(len(ka), len(kb))
    pa, pb = ka + (0,) * (width - len(ka)), kb + (0,) * (width - len(kb))
    return (pa > pb) - (pa < pb)


def reaches(version: str, below: str) -> bool:
    """``version`` is at or above the ceiling ``below`` (a version that cannot be read does not reach it)."""
    cmp = compare_versions(version, below)
    return cmp is not None and cmp >= 0


def is_active(hold: DependencyHold, now: datetime | None = None) -> bool:
    return hold.expires_at is None or hold.expires_at > (now or utcnow())


def holds_of(db: Session, repository_id: uuid.UUID, *, active_only: bool = False) -> list[DependencyHold]:
    """The repository's holds, sorted by ecosystem and name."""
    q = select(DependencyHold).where(DependencyHold.repository_id == repository_id)
    if active_only:
        q = q.where(or_(DependencyHold.expires_at.is_(None), DependencyHold.expires_at > utcnow()))
    return list(db.scalars(q.order_by(DependencyHold.ecosystem, DependencyHold.name)))


def find(db: Session, repository_id: uuid.UUID, ecosystem: str, name: str) -> DependencyHold | None:
    return db.scalar(
        select(DependencyHold).where(
            DependencyHold.repository_id == repository_id,
            DependencyHold.ecosystem == ecosystem,
            DependencyHold.name == normalize_name(ecosystem, name),
        )
    )


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _key(p: dict[str, Any]) -> tuple[str, str]:
    ecosystem = str(p.get("ecosystem") or "")
    return ecosystem, normalize_name(ecosystem, str(p.get("name") or ""))


def _newest(packages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per package and manifest: the one with the newest ``latest`` (a package the CLI reported both as
    outdated under its ceiling and as held, whose hold is gone, is outdated once, with its newest release)."""
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for p in packages:
        key = (*_key(p), str(p.get("manifest") or ""))
        have = out.get(key)
        if have is None or (compare_versions(str(p.get("latest") or ""), str(have.get("latest") or "")) or 0) > 0:
            out[key] = p
    return list(out.values())


def classify(
    db: Session, repository_id: uuid.UUID, packages: list[dict[str, Any]], held: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split what the dependency check reported into ``(outdated, held)`` by the repository's holds.

    * A ``packages`` item with an active hold is held when the hold has no ceiling or its ``latest`` reaches it
      (older CLIs send no ``held`` list); under the ceiling it stays outdated.
    * A ``held`` item without an active hold is outdated.
    * Held items carry the hold's ``below``, ``reason`` and ``expires_at``; an outdated item whose hold expired
      carries ``hold_expired: {reason, below, expired_at}``.

    Each matched hold row records what the check saw (``current``, ``latest``, ``checked_at``); a ``held`` item wins
    over a ``packages`` item of the same package, its ``latest`` is the newest release."""
    holds = {(h.ecosystem, h.name): h for h in holds_of(db, repository_id)}
    now = utcnow()
    outdated: list[dict[str, Any]] = []
    kept: list[dict[str, Any]] = []

    def seen(h: DependencyHold, p: dict[str, Any]) -> None:
        h.current = str(p.get("current") or "")[:200] or None
        h.latest = str(p.get("latest") or "")[:200] or None
        h.checked_at = now

    def as_outdated(p: dict[str, Any], h: DependencyHold | None) -> None:
        if h is not None and not is_active(h, now):
            p = {**p, "hold_expired": {"reason": h.reason, "below": h.below, "expired_at": _iso(h.expires_at)}}
        outdated.append(p)

    def as_held(p: dict[str, Any], h: DependencyHold) -> None:
        kept.append({**p, "below": h.below, "reason": h.reason, "expires_at": _iso(h.expires_at)})

    for p in packages:
        h = holds.get(_key(p))
        if h is not None:
            seen(h, p)
        if h is not None and is_active(h, now) and (h.below is None or reaches(str(p.get("latest") or ""), h.below)):
            as_held(p, h)
        else:
            as_outdated(p, h)
    for p in held:
        h = holds.get(_key(p))
        if h is not None:
            seen(h, p)
        if h is not None and is_active(h, now):
            as_held(p, h)
        else:
            as_outdated(p, h)
    return _newest(outdated), _newest(kept)
