"""The CLI and the server agree: the CLI's canonical JSON (``normalize.Canonical``) is the server's, byte for byte,
and the CLI's golden scan request (``cli/internal/upload/testdata/scan-request.golden.json``, written by its
golden test from the normalizer's golden SARIF) goes through the whole upload as the CLI sends it."""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from app.core.canonical import canonical_hash, canonical_json
from app.models import Finding, ScanArtifact
from tests.conftest import Api, db_session
from tests.sarif_factory import run, upload

CLI = Path(__file__).resolve().parents[2] / "cli"
GOLDEN_REQUEST = CLI / "internal" / "upload" / "testdata" / "scan-request.golden.json"
GOLDEN_SARIF = CLI / "internal" / "normalize" / "testdata"


@pytest.mark.parametrize("name", ["golden.sarif.json", "golden-dast.sarif.json"])
def test_canonical_json_equals_the_clis(name: str) -> None:
    raw = (GOLDEN_SARIF / name).read_bytes().rstrip(b"\n")
    assert canonical_json(json.loads(raw)) == raw
    assert canonical_hash(json.loads(raw)) == hashlib.sha256(raw).hexdigest()


def test_the_clis_golden_upload_round_trip(admin: Api, repo_with_token: dict[str, Any]) -> None:
    body: dict[str, Any] = json.loads(GOLDEN_REQUEST.read_text(encoding="utf-8"))
    token = repo_with_token["token"]
    # The merge base's scan on the default branch: bandit ran there and found nothing.
    base = admin.c.post(
        "/api/v1/ci/scans",
        json=upload(body["merge_base_sha"], runs=[run("bandit", "sast", [])]),
        headers={"Authorization": f"Bearer {token}"},
    )
    assert base.status_code == 202, base.text

    # Exactly the CLI's request: the golden bytes, gzipped, with the CLI's headers.
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "User-Agent": "leuchtfeuer/0.1.0",
    }
    accepted = admin.c.post("/api/v1/ci/scans", content=gzip.compress(GOLDEN_REQUEST.read_bytes()), headers=headers)
    assert accepted.status_code == 202, accepted.text
    scan_id = accepted.json()["scan_id"]
    res = admin.c.get(f"/api/v1/ci/scans/{scan_id}", headers=headers).json()

    assert res["status"] == "done" and res["error"] is None
    assert res["baseline_scan_id"] == base.json()["scan_id"]
    assert res["new_findings"], res
    for key in ("scan_id", "url", "sarif_hash", "baseline_scan_id"):
        assert isinstance(res[key], str), key
    assert res["gate"]["status"] in {"passed", "failed"}

    # The stored run is the CLI's canonical SARIF, and the scan's hash covers exactly the set of runs.
    golden = (GOLDEN_SARIF / "golden.sarif.json").read_bytes().rstrip(b"\n")
    with db_session() as db:
        stored = db.scalars(
            select(ScanArtifact).where(ScanArtifact.scan_id == scan_id, ScanArtifact.kind == "sarif")
        ).one()
        assert stored.sha256 == hashlib.sha256(golden).hexdigest()
        sent = body["runs"][0]["sarif"]["runs"][0]["results"]
        fingerprints = {r["partialFingerprints"]["leuchtfeuer/v1"] for r in sent}
        found = set(
            db.scalars(select(Finding.fingerprint).where(Finding.repository_id == repo_with_token["repo"]["id"]))
        )
        assert fingerprints <= found
