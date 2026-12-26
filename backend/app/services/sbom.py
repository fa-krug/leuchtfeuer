"""SBOM parsing (CycloneDX / SPDX JSON), license policy and release diffs.

SBOMs are uploaded from CI and not trusted: entries and fields of the wrong type are left out instead of
failing the upload, nesting is bounded by :data:`MAX_DEPTH` and strings are cut to what the database stores.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from typing import Any, Final

MAX_DEPTH: Final = 50
"""Nested CycloneDX components deeper than this are left out."""
MAX_NAME: Final = 500
MAX_VERSION: Final = 200
MAX_TYPE: Final = 50
MAX_PURL: Final = 1000
"""A longer purl is dropped rather than cut: a cut purl names another package."""
MAX_LICENSE: Final = 200
MAX_LICENSES: Final = 50
"""License entries kept per package."""


@dataclass(frozen=True)
class Pkg:
    name: str
    version: str
    type: str = ""
    purl: str | None = None
    licenses: tuple[str, ...] = field(default_factory=tuple)


def _purl_type(purl: str | None) -> str:
    if purl and purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0][:MAX_TYPE]
    return ""


def _text(value: Any) -> str | None:
    """A string field of an SBOM (numbers as text); ``None`` for anything else and for empty strings."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _dicts(value: Any) -> list[dict[str, Any]]:
    """The objects of a JSON list; anything that is not a list gives none."""
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, dict)]


def _purl(value: Any) -> str | None:
    """A package URL: a string of at most :data:`MAX_PURL` characters."""
    purl = value.strip() if isinstance(value, str) else ""
    return purl if purl and len(purl) <= MAX_PURL else None


def _licenses(values: list[str]) -> tuple[str, ...]:
    return tuple(sorted({v[:MAX_LICENSE] for v in values}))[:MAX_LICENSES]


def _cyclonedx_licenses(component: dict[str, Any]) -> tuple[str, ...]:
    out: list[str] = []
    for entry in _dicts(component.get("licenses")):
        lic_obj = entry.get("license")
        if isinstance(lic_obj, dict):
            v = _text(lic_obj.get("id")) or _text(lic_obj.get("name"))
            if v:
                out.append(v)
        elif expression := _text(entry.get("expression")):
            out.append(expression)
    return _licenses(out)


_CDX_TYPES: Final = {"library", "framework", "application", "operating-system", "container", None}
_CDX_SKIPPED: Final = {"operating-system", "container"}


def parse_cyclonedx(doc: dict[str, Any]) -> list[Pkg]:
    """The packages of a CycloneDX document; ``ValueError`` when ``components`` is not a list."""
    components = doc.get("components")
    if components is not None and not isinstance(components, list):
        raise ValueError("CycloneDX components must be a list")
    out: list[Pkg] = []

    def walk(entries: list[dict[str, Any]], depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        for c in entries:
            kind = c.get("type")
            name = _text(c.get("name"))
            if name and kind in _CDX_TYPES and kind not in _CDX_SKIPPED:
                group = _text(c.get("group"))
                purl = _purl(c.get("purl"))
                out.append(
                    Pkg(
                        name=(f"{group}/{name}" if group else name)[:MAX_NAME],
                        version=(_text(c.get("version")) or "")[:MAX_VERSION],
                        type=_purl_type(purl) or (_text(kind) or "")[:MAX_TYPE],
                        purl=purl,
                        licenses=_cyclonedx_licenses(c),
                    )
                )
            walk(_dicts(c.get("components")), depth + 1)

    walk(_dicts(components), 0)
    return sorted(set(out), key=lambda p: (p.name, p.version, p.type))


def parse_spdx(doc: dict[str, Any]) -> list[Pkg]:
    """The packages of an SPDX document; ``ValueError`` when ``packages`` is not a list."""
    packages = doc.get("packages")
    if packages is not None and not isinstance(packages, list):
        raise ValueError("SPDX packages must be a list")
    out: list[Pkg] = []
    for p in _dicts(packages):
        name = _text(p.get("name"))
        if not name:
            continue
        purl = None
        for ref in _dicts(p.get("externalRefs")):
            if ref.get("referenceType") == "purl":
                purl = _purl(ref.get("referenceLocator")) or purl
        lic = _text(p.get("licenseConcluded")) or _text(p.get("licenseDeclared"))
        lics = _licenses([lic]) if lic and lic not in {"NOASSERTION", "NONE"} else ()
        version = (_text(p.get("versionInfo")) or "")[:MAX_VERSION]
        out.append(Pkg(name[:MAX_NAME], version, _purl_type(purl), purl, lics))
    return sorted(set(out), key=lambda p: (p.name, p.version, p.type))


def parse_any(doc: Any) -> list[Pkg]:
    """The packages of a CycloneDX or SPDX JSON document; ``ValueError`` for anything else."""
    if not isinstance(doc, dict):
        raise ValueError("an SBOM must be a JSON object")
    if doc.get("bomFormat") == "CycloneDX":
        return parse_cyclonedx(doc)
    if "spdxVersion" in doc:
        return parse_spdx(doc)
    raise ValueError("unsupported SBOM format (expected CycloneDX or SPDX JSON)")


def gz_json(doc: Any) -> bytes:
    return gzip.compress(json.dumps(doc, sort_keys=True).encode(), mtime=0)


def ungz_json(data: bytes | None) -> Any:
    if not data:
        return None
    return json.loads(gzip.decompress(data))


def _license_tokens(expr: str) -> list[str]:
    for sep in ("(", ")"):
        expr = expr.replace(sep, " ")
    return [t for t in expr.split() if t.upper() not in {"AND", "OR", "WITH"}]


def license_violations(pkgs: list[Any], allow: list[str], deny: list[str]) -> list[dict[str, Any]]:
    deny_set = {d.lower() for d in deny}
    allow_set = {a.lower() for a in allow}
    out = []
    for p in pkgs:
        licenses = list(p.licenses)
        tokens = [t.lower() for lic in licenses for t in _license_tokens(lic)]
        reason = None
        if any(t in deny_set for t in tokens):
            reason = "denied"
        elif allow_set and tokens and not any(t in allow_set for t in tokens):
            reason = "not_allowed"
        if reason:
            out.append({"name": p.name, "version": p.version, "licenses": licenses, "reason": reason, "purl": p.purl})
    return out


def diff(old: list[Any], new: list[Any]) -> dict[str, list[dict[str, Any]]]:
    def key(p: Any) -> tuple[str, str]:
        return (p.type or "", p.name)

    old_map: dict[tuple[str, str], set[str]] = {}
    for p in old:
        old_map.setdefault(key(p), set()).add(p.version)
    new_map: dict[tuple[str, str], set[str]] = {}
    for p in new:
        new_map.setdefault(key(p), set()).add(p.version)
    added, removed, upgraded = [], [], []
    for k in sorted(set(new_map) - set(old_map)):
        for v in sorted(new_map[k]):
            added.append({"type": k[0], "name": k[1], "version": v})
    for k in sorted(set(old_map) - set(new_map)):
        for v in sorted(old_map[k]):
            removed.append({"type": k[0], "name": k[1], "version": v})
    for k in sorted(set(old_map) & set(new_map)):
        if old_map[k] != new_map[k]:
            upgraded.append(
                {
                    "type": k[0],
                    "name": k[1],
                    "from": ", ".join(sorted(old_map[k])),
                    "to": ", ".join(sorted(new_map[k])),
                }
            )
    return {"added": added, "removed": removed, "upgraded": upgraded}
