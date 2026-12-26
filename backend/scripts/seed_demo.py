"""Seed demo data for local development (never run against production).

DATABASE_URL=... LEUCHTFEUER_SECRET_KEY=... uv run python scripts/seed_demo.py
"""

from __future__ import annotations

import hashlib
import random
from datetime import timedelta

from sqlalchemy import select

from app.core.db import session_scope, utcnow
from app.models import KpiSnapshot, Project, Release, ReleaseImage, Repository, VulnerabilityMatch
from app.services import kpis
from app.services.ingest import ScanUpload, ingest
from app.services.releases import store_image_sbom

RULES = [
    ("ruff", "lint", "F401", "warning", "`os` imported but unused"),
    ("ruff", "lint", "E501", "note", "Line too long (130 > 120)"),
    ("ruff", "lint", "S608", "warning", "Possible SQL injection vector through string-based query construction"),
    ("opengrep", "sast", "python.lang.security.audit.eval-detected", "error", "Detected the use of eval()"),
    ("opengrep", "sast", "javascript.browser.security.insecure-innerhtml", "warning", "innerHTML with user input"),
    ("eslint", "lint", "no-unused-vars", "warning", "'x' is assigned a value but never used."),
    (
        "tsc",
        "typecheck",
        "TS2345",
        "error",
        "Argument of type 'string' is not assignable to parameter of type 'number'.",
    ),
    ("mypy", "typecheck", "arg-type", "error", 'Argument 1 to "f" has incompatible type "str"; expected "int"'),
    ("gitleaks", "secrets", "generic-api-key", "error", "Detected a Generic API Key"),
    ("hadolint", "iac", "DL3008", "warning", "Pin versions in apt get install"),
    ("lizard", "complexity", "lizard:CCN", "warning", "Function `process` has cyclomatic complexity 23"),
    ("grype", "sca", "CVE-2026-1234", "error", "requests 2.31.0 is vulnerable to CVE-2026-1234"),
]
FILES = [
    "app/main.py",
    "app/db.py",
    "app/api/users.py",
    "web/src/app/app.ts",
    "web/src/app/list.component.ts",
    "Dockerfile",
    "scripts/deploy.sh",
    "app/services/billing.py",
]


def fp(*parts: str) -> str:
    return hashlib.sha256("\x00".join(parts).encode()).hexdigest()


def make_runs(seed: int, extra: int) -> list[dict]:
    rnd = random.Random(seed)
    by_tool: dict[str, dict] = {}
    for i in range(18 + extra):
        tool, cat, rule, level, msg = rnd.choice(RULES)
        file = rnd.choice(FILES)
        line = rnd.randint(1, 200)
        res = {
            "ruleId": rule,
            "level": level,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": line, "endLine": line},
                    }
                }
            ],
            "partialFingerprints": {"leuchtfeuer/v1": fp(tool, rule, file, str(i))},
        }
        if tool == "gitleaks":
            res["properties"] = {"leuchtfeuer/secretHash": fp("secret", str(i))}
        run = by_tool.setdefault(
            tool,
            {
                "tool": tool,
                "category": cat,
                "sarif": {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": tool, "rules": []}},
                            "invocations": [{"executionSuccessful": True}],
                            "results": [],
                        }
                    ],
                },
            },
        )
        run["sarif"]["runs"][0]["results"].append(res)
        rules = run["sarif"]["runs"][0]["tool"]["driver"]["rules"]
        if all(r["id"] != rule for r in rules):
            rules.append(
                {
                    "id": rule,
                    "name": rule,
                    "shortDescription": {"text": msg},
                    "helpUri": "https://docs.astral.sh/ruff/rules/" if tool == "ruff" else None,
                    "properties": {"tags": ["CWE-95"] if "eval" in rule else []},
                }
            )
    return list(by_tool.values())


def cobertura(pct: int) -> str:
    lines = "".join(f'<line number="{n}" hits="{1 if n <= pct else 0}"/>' for n in range(1, 101))
    return (
        f'<coverage><packages><package><classes><class filename="app/main.py"><lines>{lines}</lines>'
        f"</class></classes></package></packages></coverage>"
    )


def main() -> None:
    db = session_scope()
    try:
        if db.scalar(select(Project).where(Project.name == "Webshop")):
            print("demo data exists")
            return
        for pname, repos in (("Webshop", ["shop/backend", "shop/frontend"]), ("Billing", ["finance/billing"])):
            proj = Project(name=pname, owner="Team " + pname, description=f"Demo project {pname}")
            db.add(proj)
            db.flush()
            for ri, path in enumerate(repos):
                repo = Repository(
                    project_id=proj.id,
                    path=path,
                    url=f"https://gitlab.example.com/{path}",
                    default_branch="main",
                    provider_kind="gitlab",
                    languages={"python": 10},
                )
                db.add(repo)
                db.flush()
                for n in range(4):
                    sha = hashlib.sha1(f"{path}{n}".encode()).hexdigest()  # noqa: S324 - demo commit ids
                    up = ScanUpload(
                        commit_sha=sha,
                        branch="main",
                        runs=make_runs(ri, n * 2),
                        coverage=[{"format": "cobertura", "path": "coverage.xml", "content": cobertura(55 + n * 7)}],
                        junit=[{"path": "junit.xml", "content": '<testsuite><testcase name="a"/></testsuite>'}],
                        tool_versions={"ruff": "0.17.5", "opengrep": "1.33.1"},
                        stats={"loc": 4000},
                        pipeline_id=str(1000 + n),
                        cli_version="0.1.0",
                    )
                    ingest(db, repo, up)
                up = ScanUpload(
                    commit_sha="f" * 40,
                    branch="feature/checkout",
                    target_branch="main",
                    mr_id="42",
                    merge_base_sha=hashlib.sha1(f"{path}3".encode()).hexdigest(),  # noqa: S324
                    runs=make_runs(ri + 10, 3),
                    pipeline_id="2000",
                )
                ingest(db, repo, up)
            rel = Release(project_id=proj.id, name=pname, version="1.4.0")
            db.add(rel)
            db.flush()
            img = ReleaseImage(
                release_id=rel.id, ref=f"registry.example.com/{pname.lower()}/app:1.4.0", digest="sha256:" + "ab" * 32
            )
            db.add(img)
            db.flush()
            store_image_sbom(
                db,
                img,
                {
                    "bomFormat": "CycloneDX",
                    "components": [
                        {
                            "type": "library",
                            "name": "openssl",
                            "version": "3.0.13",
                            "purl": "pkg:deb/debian/openssl@3.0.13",
                        },
                        {
                            "type": "library",
                            "name": "requests",
                            "version": "2.31.0",
                            "purl": "pkg:pypi/requests@2.31.0",
                            "licenses": [{"license": {"id": "Apache-2.0"}}],
                        },
                    ],
                },
                {"spdxVersion": "SPDX-2.3", "packages": []},
            )
            img.last_scanned_at = utcnow()
            for cve, pkg, ver, sev, fix in (
                ("CVE-2026-1111", "openssl", "3.0.13", "critical", "3.0.14"),
                ("CVE-2026-2222", "requests", "2.31.0", "medium", None),
            ):
                db.add(
                    VulnerabilityMatch(
                        release_image_id=img.id,
                        target_key=f"img:{img.id}|{cve}|{pkg}|{ver}|",
                        vuln_id=cve,
                        package_name=pkg,
                        package_version=ver,
                        package_type="deb",
                        severity=sev,
                        fixed_version=fix,
                        kev=sev == "critical",
                        epss=0.42,
                    )
                )
            db.flush()
            kpis.snapshot_project(db, proj)
            # synthetic 90-day history for the trend sparkline
            for d in range(1, 90, 3):
                for k, g in (
                    ("security", "D"),
                    ("reliability", "C"),
                    ("maintainability", "B"),
                    ("coverage", "C"),
                    ("supply_chain", "E"),
                ):
                    db.add(
                        KpiSnapshot(
                            project_id=proj.id,
                            scope_key="project",
                            day=(utcnow() - timedelta(days=d)).date(),
                            kpi=k,
                            grade=g if d > 30 else "C",
                            value=float(90 - d % 20),
                        )
                    )
        db.commit()
        print("demo data created")
    finally:
        db.close()


if __name__ == "__main__":
    main()
