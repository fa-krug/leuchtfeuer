"""Releases, image SBOMs uploaded from CI and vulnerability matches (Grype JSON) against them."""

from __future__ import annotations

import json
import uuid
from typing import Any

from tests.conftest import Api, db_session
from tests.sarif_factory import upload
from tests.test_scans import post_scan

DIGEST = "sha256:" + "1" * 64
COMPONENTS = [
    {
        "type": "library",
        "name": "openssl",
        "version": "3.0.0",
        "purl": "pkg:deb/debian/openssl@3.0.0",
        "licenses": [{"license": {"id": "Apache-2.0"}}],
    },
    {"type": "library", "name": "flask", "version": "2.0.0", "purl": "pkg:pypi/flask@2.0.0"},
]
CDX = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": COMPONENTS}
SPDX = {
    "spdxVersion": "SPDX-2.3",
    "packages": [
        {
            "name": c["name"],
            "versionInfo": c["version"],
            "externalRefs": [{"referenceType": "purl", "referenceLocator": c["purl"]}],
        }
        for c in COMPONENTS
    ],
}
OPENSSL_CVE = {
    "vulnerability": {
        "id": "CVE-2026-0001",
        "severity": "Critical",
        "fix": {"versions": ["3.0.1"]},
        "knownExploited": [{"cve": "CVE-2026-0001"}],
    },
    "artifact": {"name": "openssl", "version": "3.0.0", "type": "deb", "purl": "pkg:deb/debian/openssl@3.0.0"},
}
FLASK_GHSA = {
    "vulnerability": {"id": "GHSA-flask", "severity": "High", "fix": {"versions": []}},
    "relatedVulnerabilities": [{"id": "CVE-2026-0002"}],
    "artifact": {"name": "flask", "version": "2.0.0", "type": "python"},
}


def upload_sbom(admin: Api, token: str, ref: str, doc: dict[str, Any], fmt: str = "cyclonedx") -> dict[str, Any]:
    body = {"image_ref": ref, "digest": DIGEST, "format": fmt, "content": doc}
    r = admin.post("/api/v1/ci/sbom", json=body, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    return dict(r.json())


def store_matches(matches: list[dict[str, Any]], *, image_id: str | None = None, repo_id: str | None = None) -> int:
    """Grype's matches as CI delivers them, stored for an image or a repository; the number of new ones."""
    from app.services.releases import parse_grype, upsert_matches

    db = db_session()
    try:
        new = upsert_matches(
            db,
            parse_grype({"matches": matches}),
            release_image_id=uuid.UUID(image_id) if image_id else None,
            repository_id=uuid.UUID(repo_id) if repo_id else None,
        )
        db.commit()
        return len(new)
    finally:
        db.close()


def make_release(admin: Api, project_id: str, version: str = "1.0") -> dict[str, Any]:
    r = admin.post(
        f"/api/v1/projects/{project_id}/releases",
        json={"name": "Shop", "version": version, "images": ["registry.example.com/shop/app:1.0"]},
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def test_release_sbom_matches_vex_and_search(admin: Api, repo_with_token: dict[str, Any]) -> None:
    p, token = repo_with_token["project"], repo_with_token["token"]
    rel = make_release(admin, p["id"])
    assert rel["images"][0]["status"] == "pending"
    pending_gate = rel["images"][0]["gate_results"][0]
    assert pending_gate["evaluated"] is False and pending_gate["passed"] is True
    ref = "registry.example.com/shop/app:1.0"
    assert upload_sbom(admin, token, ref, CDX)["stored"] is True
    assert upload_sbom(admin, token, ref, SPDX, "spdx")["stored"] is True
    image_id = rel["images"][0]["id"]
    assert store_matches([OPENSSL_CVE], image_id=image_id) == 1
    rel = admin.get(f"/api/v1/releases/{rel['id']}").json()
    img = rel["images"][0]
    assert img["status"] == "ready"
    assert img["digest"] == DIGEST
    assert img["package_count"] == 2
    assert set(img["sbom_formats"]) == {"cyclonedx", "spdx"}
    assert img["vulnerability_counts"]["critical"] == 1
    assert img["gate_results"][0]["passed"] is False  # fixable critical CVE
    assert img["gate_results"][0]["evaluated"] is True
    assert rel["kpi"]["grade"] == "E"
    vulns = admin.get(f"/api/v1/release-images/{img['id']}/vulnerabilities").json()
    assert vulns[0]["vuln_id"] == "CVE-2026-0001" and vulns[0]["kev"] is True
    pk = admin.get(f"/api/v1/release-images/{img['id']}/packages", params={"q": "ssl"}).json()
    assert [x["name"] for x in pk] == ["openssl"]
    sb = admin.get(f"/api/v1/release-images/{img['id']}/sbom", params={"format": "spdx"})
    assert sb.status_code == 200 and json.loads(sb.text)["spdxVersion"] == "SPDX-2.3"
    # project KPI picks up the release
    k = {x["key"]: x for x in admin.get(f"/api/v1/projects/{p['id']}/kpis").json()["kpis"]}
    assert k["supply_chain"]["grade"] == "E"

    # the next match finds a new CVE; the known one is not new
    assert store_matches([OPENSSL_CVE, FLASK_GHSA], image_id=image_id) == 1
    hits = admin.get("/api/v1/search/cves", params={"id": "cve-2026-0002"}).json()  # alias search
    assert hits[0]["package"] == "flask" and hits[0]["project"] == p["name"]
    pkgs = admin.get("/api/v1/search/packages", params={"name": "openssl", "version": "3.0.0"}).json()
    assert pkgs[0]["image"] == "registry.example.com/shop/app:1.0"

    # VEX triage
    v = admin.get(f"/api/v1/release-images/{img['id']}/vulnerabilities").json()
    crit = next(x for x in v if x["vuln_id"] == "CVE-2026-0001")
    assert admin.patch(f"/api/v1/vulnerabilities/{crit['id']}", json={"vex_status": "not_affected"}).status_code == 422
    r = admin.patch(
        f"/api/v1/vulnerabilities/{crit['id']}",
        json={"vex_status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"},
    )
    assert r.status_code == 200 and r.json()["vex_by"] == "admin"
    doc = admin.get(f"/api/v1/releases/{rel['id']}/vex").json()
    assert doc["@context"].startswith("https://openvex.dev")
    st = doc["statements"][0]
    assert st["status"] == "not_affected" and st["justification"] == "vulnerable_code_not_in_execute_path"
    assert st["products"][0]["@id"].startswith("pkg:oci/app@sha256")
    img = admin.get(f"/api/v1/release-images/{img['id']}").json()
    assert img["gate_results"][0]["passed"] is True
    assert admin.get(f"/api/v1/projects/{p['id']}/vex").status_code == 200


def test_release_diff(admin: Api, repo_with_token: dict[str, Any]) -> None:
    p = repo_with_token["project"]
    r1 = make_release(admin, p["id"], "1.0")
    upload_sbom(admin, repo_with_token["token"], "registry.example.com/shop/app:1.0", CDX)
    r2 = admin.post(f"/api/v1/projects/{p['id']}/releases", json={"name": "Shop", "version": "2.0"}).json()
    from app.models import Package, ReleaseImage

    db = db_session()
    try:
        img = ReleaseImage(release_id=r2["id"], ref="x", status="ready")
        db.add(img)
        db.flush()
        db.add(Package(release_image_id=img.id, name="openssl", version="3.0.1", type="deb"))
        db.add(Package(release_image_id=img.id, name="django", version="5.0", type="pypi"))
        db.commit()
    finally:
        db.close()
    d = admin.get(f"/api/v1/releases/{r2['id']}/diff", params={"against": r1["id"]}).json()
    assert d["added"] == [{"type": "pypi", "name": "django", "version": "5.0"}]
    assert d["removed"] == [{"type": "pypi", "name": "flask", "version": "2.0.0"}]
    assert d["upgraded"] == [{"type": "deb", "name": "openssl", "from": "3.0.0", "to": "3.0.1"}]


def test_source_sbom_and_license_policy(admin: Api, repo_with_token: dict[str, Any]) -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "components": [
            {"type": "library", "name": "openssl", "version": "3.0.0", "licenses": [{"license": {"id": "AGPL-3.0"}}]}
        ],
    }
    post_scan(admin, repo_with_token["token"], upload("a" * 40, runs=[], sbom=sbom))
    store_matches([OPENSSL_CVE], repo_id=repo_with_token["repo"]["id"])
    hits = admin.get("/api/v1/search/packages", params={"name": "openssl"}).json()
    assert hits[0]["repository"] == "group/app" and hits[0]["branch"] == "main"
    k = {x["key"]: x for x in admin.get(f"/api/v1/projects/{repo_with_token['project']['id']}/kpis").json()["kpis"]}
    assert k["supply_chain"]["grade"] == "D"  # AGPL denied → license violation (high)
    cves = admin.get("/api/v1/search/cves", params={"id": "CVE-2026-0001"}).json()
    assert cves[0]["repository"] == "group/app"


def test_ci_sbom_upload(admin: Api, repo_with_token: dict[str, Any]) -> None:
    rel = admin.post(
        f"/api/v1/projects/{repo_with_token['project']['id']}/releases",
        json={"name": "x", "version": "1", "images": ["registry.example.com/a:1"]},
    ).json()
    body = {
        "image_ref": "registry.example.com/a:1",
        "digest": DIGEST,
        "format": "cyclonedx",
        "content": {"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "zlib", "version": "1"}]},
    }
    r = admin.c.post("/api/v1/ci/sbom", json=body, headers={"Authorization": f"Bearer {repo_with_token['token']}"})
    assert r.json()["stored"] is True
    img = admin.get(f"/api/v1/releases/{rel['id']}").json()["images"][0]
    assert img["package_count"] == 1 and img["digest"] == DIGEST


def test_version_tags() -> None:
    from app.services.releases import version_tags

    assert version_tags("1.2.0") == ["1.2.0", "v1.2.0"]
    assert version_tags("v1.2.0") == ["v1.2.0", "1.2.0"]
    assert version_tags("spring") == ["spring"]


def test_dependency_findings_decide_repository_cves(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """A repository's dependency finding decides the match of the same vulnerability."""
    from app.models import Repository, VulnerabilityMatch
    from app.services import kpis
    from tests.sarif_factory import result, run

    repo_id, project_id = repo_with_token["repo"]["id"], repo_with_token["project"]["id"]
    sbom = {"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "openssl", "version": "3.0.0"}]}

    def outdated() -> int:
        db = db_session()
        try:
            repo = db.get(Repository, uuid.UUID(repo_id))
            assert repo is not None
            return int(kpis.repository_kpis(db, repo)["supply_chain"]["outdated_dependencies"])
        finally:
            db.close()

    # The match finds CVE-2026-0001 before any finding names it: it counts on its own.
    post_scan(admin, repo_with_token["token"], upload("a" * 40, runs=[], sbom=sbom))
    store_matches([OPENSSL_CVE], repo_id=repo_id)
    assert outdated() == 1
    cves = admin.get("/api/v1/search/cves", params={"id": "CVE-2026-0001"}).json()
    assert [(h["repository"], h["finding_id"]) for h in cves] == [("group/app", None)]

    sca = run(
        "grype",
        "sca",
        [
            result("grype", "CVE-2026-0001-openssl", "requirements.txt", 1, "openssl 3.0.0", level="error"),
            result("grype", "CVE-2026-00011", "requirements.txt", 2, "other", level="error"),
            result("grype", "CVE-2026-0002", "requirements.txt", 3, "flask", level="error"),
        ],
    )
    post_scan(admin, repo_with_token["token"], upload("b" * 40, runs=[sca], sbom=sbom))
    store_matches([OPENSSL_CVE], repo_id=repo_id)
    db = db_session()
    try:  # an alias the release images know: GHSA-aaaa-bbbb-cccc is CVE-2026-0002
        db.add(
            VulnerabilityMatch(
                repository_id=uuid.UUID(repo_id),
                target_key=f"repo:{repo_id}|GHSA-aaaa-bbbb-cccc|flask",
                vuln_id="GHSA-aaaa-bbbb-cccc",
                aliases=["CVE-2026-0002"],
                package_name="flask",
                resolved_at=None,
            )
        )
        db.commit()
    finally:
        db.close()

    # Findings filter by vulnerability id: Grype's package suffix and aliases match, a longer id does not.
    params = {"repository_id": repo_id, "vuln": "cve-2026-0001"}
    items = admin.get("/api/v1/findings", params=params).json()["items"]
    assert [f["rule_id"] for f in items] == ["CVE-2026-0001-openssl"]
    finding_id = items[0]["id"]
    params["vuln"] = "GHSA-aaaa-bbbb-cccc"
    assert [f["rule_id"] for f in admin.get("/api/v1/findings", params=params).json()["items"]] == ["CVE-2026-0002"]

    # The open finding keeps the match counting; the search shows the finding instead of the match.
    assert outdated() == 1
    cves = admin.get("/api/v1/search/cves", params={"id": "CVE-2026-0001"}).json()
    assert len(cves) == 1
    hit = cves[0]
    assert hit["finding_id"] == finding_id and hit["status"] == "open" and hit["file"] == "requirements.txt"
    assert hit["package"] == "openssl" and hit["fixed_version"] == "3.0.1" and hit["cve"] == "CVE-2026-0001"

    # Open findings are under investigation: no VEX statement yet.
    def statements() -> list[dict[str, Any]]:
        doc = admin.get(f"/api/v1/projects/{project_id}/vex").json()
        return [s for s in doc["statements"] if s["vulnerability"]["name"] == "CVE-2026-0001"]

    assert statements() == []

    # Triaged as a false positive: the match stops counting and the VEX export says not affected.
    r = admin.post(
        "/api/v1/findings/triage",
        json={"finding_ids": [finding_id], "status": "false_positive", "justification": "openssl is never loaded"},
    )
    assert r.status_code == 200, r.text
    assert outdated() == 0
    [st] = statements()
    assert st["status"] == "not_affected" and st["impact_statement"] == "openssl is never loaded"
    assert st["products"] == [
        {"@id": "pkg:generic/group/app", "subcomponents": [{"@id": "pkg:deb/debian/openssl@3.0.0"}]}
    ]

    # Confirmed: it counts again and is affected, with the fix as the action.
    admin.post("/api/v1/findings/triage", json={"finding_ids": [finding_id], "status": "confirmed"})
    assert outdated() == 1
    [st] = statements()
    assert st["status"] == "affected" and st["action_statement"] == "Update openssl to 3.0.1."
