"""OTLP log ingest: auth, parsing, the error filter, grouping into patterns, bug events and their lifecycle."""

from __future__ import annotations

import gzip
import json
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update

from app.core.db import utcnow
from app.models import LogPattern, Problem, ServiceVersion, UnknownService
from app.services import otlp
from app.workers.jobs import HANDLERS
from tests.conftest import Api, db_session

PY_TRACE = """Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/starlette/routing.py", line 74, in app
    await response(scope, receive, send)
  File "/app/ohana/worker/jobs.py", line 88, in run_job
    handle(job)
  File "/app/ohana/worker/handlers.py", line 12, in handle
    return CONFIG[job.kind]
KeyError: 'sync-42'"""


def _attr(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, int) and not isinstance(value, bool):
        return {"key": key, "value": {"intValue": str(value)}}
    return {"key": key, "value": {"stringValue": value}}


def export(service: str, *records: dict[str, Any], version: str = "1.4.2") -> dict[str, Any]:
    return {
        "resourceLogs": [
            {
                "resource": {"attributes": [_attr("service.name", service), _attr("service.version", version)]},
                "scopeLogs": [{"scope": {"name": "relay"}, "logRecords": list(records)}],
            }
        ]
    }


def record(body: str, severity: int = 17, text: str = "ERROR", **attrs: Any) -> dict[str, Any]:
    return {
        "timeUnixNano": "1765620000000000000",
        "severityNumber": severity,
        "severityText": text,
        "body": {"stringValue": body},
        "attributes": [_attr(k.replace("_", "."), v) for k, v in attrs.items()],
    }


def _ingest_token(admin: Api) -> str:
    r = admin.post("/api/v1/admin/tokens", json={"name": "arcane-relay", "kind": "ingest"})
    assert r.status_code == 201, r.text
    assert r.json()["kind"] == "ingest" and r.json()["token"].startswith("lfi_") and r.json()["scopes"] == []
    return str(r.json()["token"])


def _post(admin: Api, token: str, doc: dict[str, Any], **headers: str) -> Any:
    return admin.c.post(
        "/v1/logs",
        content=json.dumps(doc),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", **headers},
    )


def _project(admin: Api, services: list[str]) -> dict[str, Any]:
    r = admin.post("/api/v1/projects", json={"name": "ohana", "services": services})
    assert r.status_code == 201, r.text
    return dict(r.json())


def test_normalization_and_frames() -> None:
    msg = (
        "user 4711 not found in 'tenant-a' at 2026-12-13T10:00:01Z (req 3f2a9c1e-1b2c-4d5e-8f90-123456789abc, "
        "0xdeadbeef, host 10.0.0.7:5432, hash 9f86d081884c)"
    )
    assert otlp.normalize(msg) == "user <n> not found in <str> at <time> (req <uuid>, <hex>, host <ip>, hash <hex>)"
    assert otlp.frames(PY_TRACE) == ["worker/handlers.py:handle", "worker/jobs.py:run_job"]
    js = "TypeError: x is undefined\n    at render (/app/src/view.js:10:5)\n    at /app/node_modules/lib/index.js:1:1"
    assert otlp.frames(js) == ["src/view.js:render"]
    java = (
        "java.lang.IllegalStateException: boom\n\tat com.acme.Orders.place(Orders.java:42)\n"
        "\tat java.base/x.y(Z.java:1)"
    )
    assert otlp.frames(java) == ["com.acme.Orders:place"]
    assert otlp.parse_trace(PY_TRACE) == ("KeyError", "'sync-42'")
    assert otlp.parse_trace(java)[0] == "java.lang.IllegalStateException"


def test_auth_content_types_and_size(admin: Api) -> None:
    doc = export("ohana/worker", record("boom"))
    assert admin.c.post("/v1/logs", json=doc).status_code == 401
    assert _post(admin, "lfp_" + "x" * 30, doc).status_code == 401
    token = _ingest_token(admin)
    # the ingest token is refused by the API
    assert admin.c.get("/api/v1/projects", headers={"Authorization": f"Bearer {token}"}).status_code == 403
    r = admin.c.post(
        "/v1/logs",
        content=b"\x0a\x00",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/x-protobuf"},
    )
    assert r.status_code == 415 and "http/json" in r.json()["detail"]
    assert _post(admin, token, doc).status_code == 200
    r = admin.c.post(
        "/v1/logs",
        content=gzip.compress(json.dumps(doc).encode()),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Content-Encoding": "gzip"},
    )
    assert r.status_code == 200
    r = admin.c.post(
        "/v1/logs",
        content=b"not gzip",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Content-Encoding": "gzip"},
    )
    assert r.status_code == 400
    # a revoked ingest token stops working
    tok_id = admin.get("/api/v1/admin/tokens", params={"kind": "ingest"}).json()[0]["id"]
    assert admin.delete(f"/api/v1/admin/tokens/{tok_id}").status_code == 204
    assert _post(admin, token, doc).status_code == 401


def test_errors_become_one_bug_per_pattern(admin: Api) -> None:
    project = _project(admin, ["ohana/*"])
    token = _ingest_token(admin)
    secret = "pw-" + "abc123fake"
    doc = export(
        "ohana/worker",
        record(PY_TRACE.replace("handle(job)", f"handle(job, password={secret})")),
        record(PY_TRACE.replace("sync-42", "sync-43")),
        record("just info", severity=9, text="INFO"),
        record("handled", severity=9, text="INFO", exception_type="ValueError", exception_message="bad value 7"),
    )
    r = _post(admin, token, doc)
    assert r.status_code == 200 and r.json() == {}
    events = admin.get("/api/v1/events", params={"type": "bug"}).json()["items"]
    assert len(events) == 2  # KeyError pattern (both records) and the ValueError with exception attributes
    key_error = next(e for e in events if e["details"]["exception_type"] == "KeyError")
    assert key_error["occurrences"] == 2 and key_error["project"]["id"] == project["id"]
    d = key_error["details"]
    assert d["service"] == "ohana/worker" and d["version"] == "1.4.2" and d["count"] == 2
    assert d["frames"] == ["worker/handlers.py:handle", "worker/jobs.py:run_job"]
    prompt = admin.get(f"/api/v1/events/{key_error['id']}/prompt").text
    assert "ohana/worker" in prompt and "1.4.2" in prompt and "worker/handlers.py" in prompt
    assert secret not in prompt and secret not in json.dumps(events)
    db = db_session()
    try:
        assert all(secret not in json.dumps(p.details) for p in db.scalars(select(Problem)))
    finally:
        db.close()

    # the same pattern again: counted, no new event
    r = _post(admin, token, export("ohana/worker", record(PY_TRACE.replace("sync-42", "sync-99"))))
    assert r.status_code == 200
    events = admin.get("/api/v1/events", params={"type": "bug"}).json()["items"]
    assert len(events) == 2
    assert next(e for e in events if e["id"] == key_error["id"])["occurrences"] == 3


def test_quiet_bugs_are_fixed_and_come_back(admin: Api) -> None:
    _project(admin, ["ohana/worker"])
    token = _ingest_token(admin)
    _post(admin, token, export("ohana/worker", record(PY_TRACE)))
    [first] = admin.get("/api/v1/events").json()["items"]
    db = db_session()
    try:
        db.execute(update(Problem).values(last_seen_at=utcnow() - timedelta(days=otlp.QUIET_DAYS + 1)))
        db.commit()
        assert HANDLERS["bugs_quiet"](db, {}) == {"fixed": 1}
        db.commit()
    finally:
        db.close()
    assert admin.get("/api/v1/events").json()["items"] == []
    _post(admin, token, export("ohana/worker", record(PY_TRACE), version="1.4.3"))
    [again] = admin.get("/api/v1/events").json()["items"]
    assert again["id"] != first["id"] and again["details"]["version"] == "1.4.3"


def test_unknown_services_are_counted_and_dropped(admin: Api) -> None:
    _project(admin, ["ohana/worker"])
    token = _ingest_token(admin)
    r = _post(admin, token, export("other/api", record("boom"), record("bang")))
    assert r.status_code == 200
    assert (
        r.json()["partialSuccess"]["rejectedLogRecords"] == 2
        and "other/api" in r.json()["partialSuccess"]["errorMessage"]
    )
    _post(admin, token, export("other/api", record("boom")))
    rows = admin.get("/api/v1/admin/ingest/unknown-services").json()
    assert rows[0]["service"] == "other/api" and rows[0]["records"] == 3
    assert admin.get("/api/v1/events").json()["items"] == []
    db = db_session()
    try:
        assert db.get(UnknownService, "other/api") is not None
    finally:
        db.close()


def test_new_patterns_per_request_are_capped(admin: Api) -> None:
    _project(admin, ["svc"])
    token = _ingest_token(admin)
    records = [
        record("x", exception_type=f"Error{chr(65 + i // 26)}{chr(65 + i % 26)}", exception_message="boom")
        for i in range(otlp.MAX_NEW_PATTERNS + 5)
    ]
    assert _post(admin, token, export("svc", *records)).status_code == 200
    assert admin.get("/api/v1/events").json()["total"] == otlp.MAX_NEW_PATTERNS


def test_project_services_belong_to_one_project(admin: Api) -> None:
    p = _project(admin, ["ohana/worker"])
    assert p["services"] == ["ohana/worker"]
    r = admin.post("/api/v1/projects", json={"name": "other", "services": ["ohana/worker"]})
    assert r.status_code == 409 and r.json()["code"] == "service_taken"
    assert admin.post("/api/v1/projects", json={"name": "bad", "services": ["has space"]}).status_code == 422
    r = admin.patch(f"/api/v1/projects/{p['id']}", json={"services": ["ohana/*"]})
    assert r.status_code == 200 and r.json()["services"] == ["ohana/*"]


def test_urls_emails_and_paths_are_grouped() -> None:
    a = otlp.normalize("[images] could not extract an image from https://ajaychavda.com/blog/post-1?x=2#top")
    b = otlp.normalize("[images] could not extract an image from https://ajaychavda.com/blog/other-post")
    assert a == b == "[images] could not extract an image from https://ajaychavda.com/<path>"
    # the host and port stay: another site is another pattern
    assert (
        otlp.normalize("fetch https://other.example:8443/x failed") == "fetch https://other.example:8443/<path> failed"
    )
    assert otlp.normalize("fetch http://10.0.0.7:8080/api/7 failed") == "fetch http://10.0.0.7:8080/<path> failed"
    assert otlp.normalize("GET https://Example.com/ timed out") == "GET https://example.com timed out"
    assert otlp.normalize("postgres://app:pw@db:5432/app refused") == "postgres://db:5432/<path> refused"
    assert otlp.normalize("mail to bob.smith+x@example.co.uk bounced") == "mail to <email> bounced"
    assert otlp.normalize("cannot open /var/lib/app/data-17.db: denied") == "cannot open <path>: denied"
    assert otlp.normalize("cannot open C:\\data\\x.txt") == "cannot open <path>"
    assert otlp.normalize("and/or a /tmp file") == "and/or a /tmp file"  # one segment is no path


def _bugs(admin: Api) -> list[dict[str, Any]]:
    return list(admin.get("/api/v1/events", params={"type": "bug"}).json()["items"])


def test_plain_error_lines_become_a_bug_after_three_occurrences(admin: Api) -> None:
    _project(admin, ["yana/web"])
    token = _ingest_token(admin)

    def line(site: str, path: str) -> dict[str, Any]:
        return export("yana/web", record(f"[images] could not extract an image from https://{site}/{path}"))

    # counted silently across requests until the third occurrence
    _post(admin, token, line("ajaychavda.com", "blog/a"))
    _post(admin, token, line("other.example", "x"))
    _post(admin, token, line("ajaychavda.com", "blog/b"))
    assert _bugs(admin) == []
    _post(admin, token, line("ajaychavda.com", "blog/c"))
    [bug] = _bugs(admin)
    assert bug["occurrences"] == 3 and bug["details"]["count"] == 3
    assert bug["details"]["normalized"] == "[images] could not extract an image from https://ajaychavda.com/<path>"
    # known now: counted at once
    _post(admin, token, line("ajaychavda.com", "blog/d"))
    assert _bugs(admin)[0]["occurrences"] == 4
    # occurrences outside the 24-hour window do not add up
    db = db_session()
    try:
        [pending] = list(db.scalars(select(LogPattern)))
        assert pending.occurrences == 1 and "other.example" in pending.details["normalized"]
        pending.recent = [(utcnow() - timedelta(hours=25)).isoformat()] * 2
        db.commit()
    finally:
        db.close()
    _post(admin, token, line("other.example", "y"))
    assert len(_bugs(admin)) == 1
    # an error with exception attributes or a stack trace is raised at once
    _post(admin, token, export("yana/web", record("x", exception_type="ValueError", exception_message="bad")))
    _post(admin, token, export("yana/web", record(PY_TRACE)))
    assert len(_bugs(admin)) == 3
    # the daily job forgets plain patterns that left the window
    db = db_session()
    try:
        db.execute(update(LogPattern).values(last_seen_at=utcnow() - timedelta(hours=25)))
        db.commit()
        HANDLERS["bugs_quiet"](db, {})
        db.commit()
        assert list(db.scalars(select(LogPattern))) == []
    finally:
        db.close()


def test_a_fixed_plain_bug_comes_back_only_after_the_threshold(admin: Api) -> None:
    _project(admin, ["yana/web"])
    token = _ingest_token(admin)
    doc = export("yana/web", record("upstream timed out"), record("upstream timed out"), record("upstream timed out"))
    _post(admin, token, doc)
    [bug] = _bugs(admin)
    assert admin.post(f"/api/v1/events/{bug['id']}/state", json={"state": "fixed"}).status_code == 200
    _post(admin, token, export("yana/web", record("upstream timed out")))
    assert _bugs(admin) == []
    _post(admin, token, export("yana/web", record("upstream timed out"), record("upstream timed out")))
    [again] = _bugs(admin)
    assert again["id"] != bug["id"] and again["occurrences"] == 6


def test_a_new_version_fixes_bugs_not_seen_since(admin: Api) -> None:
    _project(admin, ["ohana/worker"])
    token = _ingest_token(admin)
    other = record("x", exception_type="RuntimeError", exception_message="still broken")
    _post(admin, token, export("ohana/worker", record(PY_TRACE), other, version="1.4.2"))
    assert len(_bugs(admin)) == 2
    # the new version logs the RuntimeError again, never the KeyError
    _post(admin, token, export("ohana/worker", other, version="1.5.0"))
    db = db_session()
    try:
        [sv] = list(db.scalars(select(ServiceVersion)))
        assert (sv.version, sv.previous_version) == ("1.5.0", "1.4.2")
        assert otlp.fixed_by_version(db) == 0  # less than a day since the new version started
        later = utcnow() - otlp.VERSION_QUIET - timedelta(minutes=1)
        db.execute(update(ServiceVersion).values(version_seen_at=later))
        db.execute(update(Problem).values(last_seen_at=later - timedelta(minutes=1)))
        db.execute(
            update(Problem)
            .where(Problem.details["exception_type"].as_string() == "RuntimeError")
            .values(last_seen_at=utcnow())
        )
        db.commit()
        assert HANDLERS["bugs_quiet"](db, {}) == {"fixed": 1}
        db.commit()
    finally:
        db.close()
    [open_bug] = _bugs(admin)
    assert open_bug["details"]["exception_type"] == "RuntimeError"
    [fixed] = admin.get("/api/v1/events", params={"type": "bug", "state": "fixed"}).json()["items"]
    assert fixed["details"]["exception_type"] == "KeyError" and fixed["resolution"] == "not seen since version 1.5.0"


def test_the_first_version_seen_fixes_nothing(admin: Api) -> None:
    _project(admin, ["ohana/worker"])
    token = _ingest_token(admin)
    _post(admin, token, export("ohana/worker", record(PY_TRACE)))
    db = db_session()
    try:
        old = utcnow() - timedelta(days=2)
        db.execute(update(ServiceVersion).values(version_seen_at=old))
        db.execute(update(Problem).values(last_seen_at=old - timedelta(minutes=1)))
        db.commit()
        assert otlp.fixed_by_version(db) == 0
    finally:
        db.close()
