"""The CLI sends every CI body gzip-compressed: each CI endpoint must accept that."""

from __future__ import annotations

import gzip
import json
from typing import Any

from tests.conftest import Api
from tests.test_scans import SHA1


def _post_gz(admin: Api, path: str, token: str, body: Any) -> Any:
    return admin.c.post(
        path,
        content=gzip.compress(json.dumps(body).encode()),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Content-Encoding": "gzip"},
    )


def test_compressed_bodies_reach_the_ci_check_endpoints(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    failure = {
        "system": "github",
        "branch": "main",
        "commit_sha": SHA1,
        "jobs": [{"name": "Lint & Test", "status": "failure", "log_tail": "prettier --check failed"}],
    }
    r = _post_gz(admin, "/api/v1/ci/failures", tok, failure)
    assert r.status_code == 200, r.text
    assert r.json()["diagnosis"][0]["name"] == "Lint & Test"
    r = _post_gz(admin, "/api/v1/ci/dependencies", tok, {"packages": []})
    assert r.status_code == 200, r.text
    r = _post_gz(admin, "/api/v1/ci/branches", tok, {"branches": ["main"]})
    assert r.status_code == 200, r.text


def test_broken_or_oversized_compressed_bodies_are_refused(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    headers = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Content-Encoding": "gzip"}
    r = admin.c.post("/api/v1/ci/dependencies", content=b"not gzip", headers=headers)
    assert r.status_code == 400 and r.json()["code"] == "invalid_body"
    bomb = gzip.compress(b" " * (51 * 1024 * 1024))
    r = admin.c.post("/api/v1/ci/dependencies", content=bomb, headers=headers)
    assert r.status_code == 413 and r.json()["code"] == "too_large"


def test_uncompressed_bodies_still_work(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": []}, headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
