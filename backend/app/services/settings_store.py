"""Server settings, one JSON document per area.

Secret fields are write-only: they are stored encrypted and reads return ``{"set": true|false}``.
Writing ``None`` (or omitting the field) keeps the stored secret, a string replaces it, and an empty
string clears it.
"""

from __future__ import annotations

import copy
from typing import Any

from sqlalchemy.orm import Session

from app.core import crypto
from app.models import Setting

ENC = "__enc__"

DEFAULTS: dict[str, dict[str, Any]] = {
    "scanners": {
        "custom_tools": [],  # [{id, name, category, kpi}]
    },
    "schedules": {
        "daily_time": "03:00",  # UTC: KPI snapshots, retention, expired risks, quiet bugs
        "retention_days": 365,
    },
}

#: Write-only fields per area (dotted paths, ``*`` for every item of a list).
SECRET_FIELDS: dict[str, list[str]] = {}

AREAS = list(DEFAULTS)


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and ENC not in v:
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _secret_paths(area: str, doc: dict[str, Any]) -> list[list[str | int]]:
    paths: list[list[str | int]] = []
    for spec in SECRET_FIELDS.get(area, []):
        parts = spec.split(".")
        if "*" in parts:
            idx = parts.index("*")
            lst = doc
            for p in parts[:idx]:
                lst = lst.get(p, []) if isinstance(lst, dict) else []
            for i in range(len(lst) if isinstance(lst, list) else 0):
                paths.append([*parts[:idx], i, *parts[idx + 1 :]])
        else:
            paths.append(list(parts))
    return paths


def _get(doc: Any, path: list[str | int]) -> Any:
    for p in path:
        if isinstance(p, int):
            doc = doc[p] if isinstance(doc, list) and p < len(doc) else None
        else:
            doc = doc.get(p) if isinstance(doc, dict) else None
        if doc is None:
            return None
    return doc


def _set(doc: Any, path: list[str | int], value: Any) -> None:
    for p in path[:-1]:
        doc = doc[p]
    doc[path[-1]] = value


def _raw(db: Session, area: str) -> dict[str, Any]:
    if area not in DEFAULTS:
        raise KeyError(area)
    row = db.get(Setting, area)
    return _deep_merge(DEFAULTS[area], row.value if row else {})


def get_internal(db: Session, area: str) -> dict[str, Any]:
    """Settings with secrets decrypted, for server-side use only."""
    doc = _raw(db, area)
    for path in _secret_paths(area, doc):
        v = _get(doc, path)
        if isinstance(v, dict) and ENC in v:
            _set(doc, path, crypto.decrypt(v[ENC]))
    return doc


def get_public(db: Session, area: str) -> dict[str, Any]:
    """Settings for the API: secrets are replaced by ``{"set": bool}``."""
    doc = _raw(db, area)
    for path in _secret_paths(area, doc):
        v = _get(doc, path)
        _set(doc, path, {"set": bool(v)})
    return doc


def update(db: Session, area: str, values: dict[str, Any], updated_by: str | None = None) -> dict[str, Any]:
    current = _raw(db, area)
    incoming = copy.deepcopy(values)
    # Resolve secret semantics before merging.
    for path in _secret_paths(area, _deep_merge(current, incoming)):
        try:
            new = _get(incoming, path)
            old = _old_secret(current, incoming, path)
            if new is None or (isinstance(new, dict) and "set" in new):
                if _get_parent(incoming, path) is not None:
                    _set(incoming, path, old)
            elif new == "":
                _set(incoming, path, None)
            else:
                _set(incoming, path, {ENC: crypto.encrypt(str(new))})
        except (KeyError, IndexError, TypeError):
            continue
    merged = _deep_merge(current, incoming)
    row = db.get(Setting, area)
    if row is None:
        row = Setting(key=area, value=merged, updated_by=updated_by)
        db.add(row)
    else:
        row.value = merged
        row.updated_by = updated_by
    db.flush()
    return get_public(db, area)


#: Keys that identify an item of a list of settings (by its id or host), so a kept secret stays with its item when
#: items are removed or reordered.
_ITEM_KEYS = ("id", "host")
#: Where a secret of an item goes: it is kept only while these are unchanged (an item whose host or auth kind
#: changes needs its secret again, or editing item A's host to B would send A's secret to B).
_SECRET_BINDING = ("host", "auth")


def _same_target(new: dict[str, Any], old: dict[str, Any]) -> bool:
    def norm(item: dict[str, Any], key: str) -> str:
        value = str(item.get(key) or "").strip()
        return value.lower() if key == "host" else value

    return all(norm(new, k) == norm(old, k) for k in _SECRET_BINDING)


def _old_secret(current: dict[str, Any], incoming: dict[str, Any], path: list[str | int]) -> Any:
    """The stored secret at ``path``. In a list, the item is found by its identity (``id``, else ``host``), never
    by its position: removing an item must not hand its secret to the next one. And only while the item still
    points where the secret was given for (:data:`_SECRET_BINDING`)."""
    idx = next((i for i, part in enumerate(path) if isinstance(part, int)), None)
    if idx is None:
        return _get(current, path)
    item = _get(incoming, path[: idx + 1])
    old_list = _get(current, path[:idx])
    if not isinstance(item, dict) or not isinstance(old_list, list):
        return None
    for key in _ITEM_KEYS:
        if item.get(key):
            match = next((o for o in old_list if isinstance(o, dict) and o.get(key) == item[key]), None)
            if match is None or not _same_target(item, match):
                return None
            return _get(match, path[idx + 1 :])
    return None  # an item without an identity never inherits a secret


def _get_parent(doc: Any, path: list[str | int]) -> Any:
    return _get(doc, path[:-1]) if len(path) > 1 else doc


def set_fields(db: Session, area: str, **fields: Any) -> None:
    """Internal update of non-secret fields (e.g. test results)."""
    current = _raw(db, area)
    current.update(fields)
    row = db.get(Setting, area)
    if row is None:
        db.add(Setting(key=area, value=current))
    else:
        row.value = current
    db.flush()


def redact_for_audit(area: str, values: dict[str, Any]) -> dict[str, Any]:
    doc = copy.deepcopy(values)
    for path in _secret_paths(area, doc):
        try:
            if _get(doc, path) is not None:
                _set(doc, path, "***")
        except (KeyError, IndexError, TypeError):
            continue
    return doc


def rotate_all(db: Session) -> int:
    """Re-encrypt every stored secret with the current key (the instance settings' SMTP password included)."""
    from app.services import instance_settings

    count = instance_settings.rotate(db)
    for area in AREAS:
        row = db.get(Setting, area)
        if not row:
            continue
        doc = copy.deepcopy(row.value)
        for path in _secret_paths(area, doc):
            v = _get(doc, path)
            if isinstance(v, dict) and ENC in v:
                _set(doc, path, {ENC: crypto.rotate(v[ENC])})
                count += 1
        row.value = doc
    return count
