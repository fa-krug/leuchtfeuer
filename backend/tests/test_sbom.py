"""SBOM parsing of untrusted uploads: malformed entries are left out, nesting and strings are bounded."""

from __future__ import annotations

from typing import Any

import pytest

from app.services import sbom
from tests.conftest import Api
from tests.test_releases import DIGEST


def _nested(depth: int) -> dict[str, Any]:
    """A CycloneDX document with one component per level, ``depth`` levels below the top one."""
    component: dict[str, Any] = {"type": "library", "name": f"lib{depth}", "version": "1"}
    for level in range(depth - 1, -1, -1):
        component = {"type": "library", "name": f"lib{level}", "version": "1", "components": [component]}
    return {"bomFormat": "CycloneDX", "components": [component]}


def test_cyclonedx_nesting_is_bounded() -> None:
    names = {p.name for p in sbom.parse_any(_nested(sbom.MAX_DEPTH + 20))}
    assert names == {f"lib{level}" for level in range(sbom.MAX_DEPTH + 1)}
    assert len(sbom.parse_any(_nested(10))) == 11


def test_cyclonedx_malformed_entries_are_skipped() -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "components": [
            "not a component",
            None,
            {"type": "library", "name": ["list"], "version": "1"},
            {"type": "library", "name": "", "version": "1"},
            {"type": "library", "name": 42, "version": 1.5, "purl": 7},
            {
                "type": "library",
                "name": "good",
                "group": {"not": "text"},
                "version": {"bad": True},
                "purl": ["pkg:npm/good@1"],
                "licenses": [
                    "MIT",
                    {"license": "MIT"},
                    {"license": {"id": 3}},
                    {"expression": None},
                    {"license": {"name": "BSD"}},
                ],
                "components": "not a list",
            },
            {"type": "library", "name": "child-holder", "components": [{"name": "child", "version": True}, 5]},
            {"type": "operating-system", "name": "debian", "version": "12"},
        ],
    }
    pkgs = {p.name: p for p in sbom.parse_any(doc)}
    assert set(pkgs) == {"42", "good", "child-holder", "child"}
    assert pkgs["42"].version == "1.5" and pkgs["42"].purl is None
    good = pkgs["good"]
    assert (good.version, good.purl, good.type, good.licenses) == ("", None, "library", ("3", "BSD"))
    assert pkgs["child"].version == ""


def test_long_strings_are_cut_and_long_purls_dropped() -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "type": "library",
                "name": "n" * 2000,
                "group": "g",
                "version": "v" * 2000,
                "purl": "pkg:npm/" + "x" * 2000,
                "licenses": [{"license": {"id": "L" * 1000}}] + [{"license": {"id": f"L{i}"}} for i in range(200)],
            },
            {"type": "library", "name": "ok", "purl": "pkg:" + "t" * 100 + "/ok@1"},
        ],
    }
    long, ok = sbom.parse_any(doc)
    assert len(long.name) == sbom.MAX_NAME and long.name.startswith("g/")
    assert len(long.version) == sbom.MAX_VERSION
    assert long.purl is None and long.type == "library"
    assert len(long.licenses) == sbom.MAX_LICENSES and all(len(lic) <= sbom.MAX_LICENSE for lic in long.licenses)
    assert len(ok.type) == sbom.MAX_TYPE


def test_spdx_malformed_entries_are_skipped() -> None:
    doc = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            "nope",
            {"versionInfo": "1"},
            {"name": None, "versionInfo": "1"},
            {
                "name": "pkg",
                "versionInfo": ["1"],
                "licenseConcluded": {"id": "MIT"},
                "licenseDeclared": "Apache-2.0",
                "externalRefs": [
                    "x",
                    {"referenceType": "purl", "referenceLocator": "pkg:pypi/pkg@1"},
                    {"referenceType": "purl", "referenceLocator": 5},
                ],
            },
            {"name": "none", "licenseConcluded": "NOASSERTION", "externalRefs": {"not": "a list"}},
        ],
    }
    pkgs = {p.name: p for p in sbom.parse_any(doc)}
    assert set(pkgs) == {"pkg", "none"}
    assert pkgs["pkg"].version == "" and pkgs["pkg"].purl == "pkg:pypi/pkg@1" and pkgs["pkg"].type == "pypi"
    assert pkgs["pkg"].licenses == ("Apache-2.0",)
    assert pkgs["none"].licenses == () and pkgs["none"].purl is None


@pytest.mark.parametrize(
    "doc",
    [
        [],
        "CycloneDX",
        {"bomFormat": "CycloneDX", "components": {"name": "x"}},
        {"spdxVersion": "SPDX-2.3", "packages": "x"},
        {"something": "else"},
    ],
)
def test_wrong_shapes_raise_value_error(doc: Any) -> None:
    with pytest.raises(ValueError):
        sbom.parse_any(doc)


def test_missing_component_lists_give_no_packages() -> None:
    assert sbom.parse_any({"bomFormat": "CycloneDX"}) == []
    assert sbom.parse_any({"spdxVersion": "SPDX-2.3", "packages": None}) == []


def test_ci_upload_of_a_malformed_sbom_keeps_the_valid_packages(admin: Api, repo_with_token: dict[str, Any]) -> None:
    rel = admin.post(
        f"/api/v1/projects/{repo_with_token['project']['id']}/releases",
        json={"name": "x", "version": "1", "images": ["registry.example.com/a:1"]},
    ).json()
    content = _nested(sbom.MAX_DEPTH + 5)
    content["components"] += [7, {"type": "library", "name": {"x": 1}}, {"type": "library", "name": "zlib", "purl": 1}]
    body = {"image_ref": "registry.example.com/a:1", "digest": DIGEST, "format": "cyclonedx", "content": content}
    r = admin.c.post("/api/v1/ci/sbom", json=body, headers={"Authorization": f"Bearer {repo_with_token['token']}"})
    assert r.status_code == 200, r.text
    img = admin.get(f"/api/v1/releases/{rel['id']}").json()["images"][0]
    assert img["status"] == "ready" and img["package_count"] == sbom.MAX_DEPTH + 2
