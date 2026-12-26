"""Delivery: webhook formats, signatures, the target rules (SSRF), e-mail through SMTP, the delivery job."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from sqlalchemy import select, update

from app.core import config
from app.core.db import utcnow
from app.models import Delivery, Job
from app.services import instance_settings, notifications, problems, webhooks
from app.workers.jobs import HANDLERS
from tests.conftest import Api, db_session

SECRET = "whsec-" + "fake"  # obviously fake

EVENT: dict[str, Any] = {
    "id": "6f1c0f7e-0000-4000-8000-000000000001",
    "type": "bug",
    "problem_id": "7d1c2b8e-0000-4000-8000-000000000001",
    "project": {"id": "p", "name": "ohana", "repository": "home/ohana", "provider": "github", "web_url": None},
    "repository": {"id": "r", "path": "home/ohana", "provider": "github", "web_url": None},
    "branch": None,
    "commit": None,
    "summary": "KeyError in ohana/worker: <str>",
    "details": {"service": "ohana/worker"},
    "prompt": "# Fix KeyError\n" + "x" * 50,
    "handoff": "KeyError in ohana/worker\nRun `leuchtfeuer prompt 6f1c…` in the repository for the details.",
    "url": "https://lf.example.com/problems/7d1c2b8e-0000-4000-8000-000000000001",
    "created_at": "2026-12-13T10:00:00+00:00",
}


@pytest.fixture
def lan(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """Host names resolve to whatever the test puts here (default: a private LAN address)."""
    table: dict[str, list[str]] = {}
    monkeypatch.setattr(webhooks, "resolve", lambda host, port: table.get(host, ["192.168.1.20"]))
    return table


def _capture(status: int = 204) -> tuple[list[httpx.Request], httpx.MockTransport]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, headers={"Location": "https://elsewhere.example.com"} if status == 302 else {})

    return seen, httpx.MockTransport(handler)


def test_signature_verifies_the_exact_body() -> None:
    body = webhooks.body_of({"b": 1, "a": "ä"})
    assert body == '{"a":"ä","b":1}'.encode()
    sig = webhooks.sign(SECRET, body)
    assert sig.startswith("sha256=") and webhooks.verify(SECRET, body, sig)
    assert not webhooks.verify(SECRET, body + b" ", sig)
    assert not webhooks.verify("other", body, sig)
    assert not webhooks.verify(SECRET, body, "")


def test_json_format_is_signed_and_sent_to_the_checked_address(lan: dict[str, list[str]]) -> None:
    seen, transport = _capture()
    body, headers = webhooks.request_of(
        "json", EVENT, secret=SECRET, headers={"X-Custom": "1"}, ref=None, prompt_url=""
    )
    assert webhooks.send("https://ha.example.com:8123/api/webhook/lf", body, headers, transport=transport) == 204
    req = seen[0]
    assert json.loads(req.content) == EVENT
    assert webhooks.verify(SECRET, req.content, req.headers[webhooks.SIGNATURE_HEADER])
    assert req.headers[webhooks.EVENT_HEADER] == "bug" and req.headers["x-custom"] == "1"
    # the request goes to the resolved address, with the name in Host (TLS checks the name)
    assert req.url.host == "192.168.1.20" and req.url.port == 8123
    assert req.headers["host"] == "ha.example.com:8123"
    assert req.extensions.get("sni_hostname") == "ha.example.com"
    # without a secret: no signature
    body, headers = webhooks.request_of("json", EVENT, secret=None, headers={}, ref=None, prompt_url="")
    assert webhooks.SIGNATURE_HEADER not in headers


def test_github_dispatch_body_has_at_most_ten_payload_keys() -> None:
    big = {**EVENT, "prompt": "p" * (webhooks.DISPATCH_PROMPT + 100)}
    body, headers = webhooks.request_of(
        "github-dispatch", big, secret=SECRET, headers={"Authorization": "Bearer fake"}, ref=None, prompt_url=""
    )
    doc = json.loads(body)
    assert doc["event_type"] == "leuchtfeuer.bug"
    assert len(doc["client_payload"]) <= 10 and "details" not in doc["client_payload"]
    assert set(doc["client_payload"]) == set(webhooks.DISPATCH_KEYS)
    assert doc["client_payload"]["problem_id"] == EVENT["problem_id"]
    assert doc["client_payload"]["repository"] == EVENT["repository"]
    assert doc["client_payload"]["prompt"].endswith(f"run `leuchtfeuer prompt {EVENT['id']}` for the full text]")
    assert headers["Accept"] == "application/vnd.github+json" and headers["Authorization"] == "Bearer fake"
    assert webhooks.verify(SECRET, body, headers[webhooks.SIGNATURE_HEADER])


def test_gitlab_trigger_is_a_form_with_token_ref_and_variables() -> None:
    body, headers = webhooks.request_of(
        "gitlab-trigger",
        EVENT,
        secret="glptt-" + "fake",
        headers={},
        ref="main",
        prompt_url="https://lf.example.com/api/v1/events/x/prompt",
    )
    form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
    assert form == {
        "token": "glptt-fake",
        "ref": "main",
        "variables[LEUCHTFEUER_EVENT]": "bug",
        "variables[LEUCHTFEUER_EVENT_ID]": EVENT["id"],
        "variables[LEUCHTFEUER_PROMPT_URL]": "https://lf.example.com/api/v1/events/x/prompt",
        "variables[LEUCHTFEUER_PROBLEM_URL]": EVENT["url"],
    }
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert webhooks.SIGNATURE_HEADER not in headers  # the secret is the trigger token, never an HMAC key here


@pytest.mark.parametrize(
    "addresses",
    [
        ["127.0.0.1"],
        ["::1"],
        ["169.254.169.254"],
        ["fe80::1"],
        ["0.0.0.0"],  # noqa: S104
        ["192.168.1.5", "127.0.0.1"],  # every address must be allowed
        ["::ffff:127.0.0.1"],
        ["100.100.100.200"],
        ["fd00:ec2::254"],
    ],
)
def test_refused_targets_are_never_contacted(lan: dict[str, list[str]], addresses: list[str]) -> None:
    lan["evil.example.com"] = addresses
    seen, transport = _capture()
    with pytest.raises(webhooks.DeliveryFailed, match="refused"):
        webhooks.send("https://evil.example.com/hook", b"{}", {}, transport=transport)
    assert seen == []


def test_private_addresses_are_allowed_and_redirects_not_followed(lan: dict[str, list[str]]) -> None:
    for address in ("10.0.0.5", "172.16.3.4", "192.168.178.2", "fd12::5"):
        lan["ha.lan"] = [address]
        seen, transport = _capture()
        assert webhooks.send("http://ha.lan:8123/api/webhook/x", b"{}", {}, transport=transport) == 204
    seen, transport = _capture(302)
    with pytest.raises(webhooks.DeliveryFailed, match="302"):
        webhooks.send("http://ha.lan/api/webhook/x", b"{}", {}, transport=transport)
    assert len(seen) == 1
    with pytest.raises(webhooks.UnsafeTarget):
        webhooks.check_url("file:///etc/passwd")


def test_header_rules() -> None:
    assert webhooks.check_headers({"Authorization": "Bearer x"}) == {"Authorization": "Bearer x"}
    for bad in (
        {"Host": "x"},
        {"Content-Length": "1"},
        {"X-Leuchtfeuer-Signature": "x"},
        {"X-A": "a\r\nB: c"},
        {"bad name": "x"},
    ):
        with pytest.raises(ValueError):
            webhooks.check_headers(bad)


class FakeSMTP:
    sent: list[Any] = []
    started_tls = False

    def __init__(self, host: str, port: int, timeout: int = 0) -> None:
        self.host, self.port = host, port

    def __enter__(self) -> FakeSMTP:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def starttls(self, context: Any = None) -> None:
        FakeSMTP.started_tls = True

    def login(self, user: str, password: str) -> None:
        self.user = user

    def send_message(self, msg: Any) -> None:
        FakeSMTP.sent.append(msg)


def test_email_goes_through_the_configured_smtp_server(monkeypatch: pytest.MonkeyPatch) -> None:
    db = db_session()
    try:
        unset = instance_settings.load(db)
        assert notifications.send_mail(unset, ["dev@example.com"], "s", "b") is False  # no host configured
        instance_settings.update(db, {"smtp_host": "mail.example.com", "smtp_password": "not-a-real-password"})
        db.commit()
        configured = instance_settings.load(db)
    finally:
        db.close()
    monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
    FakeSMTP.sent = []
    subject, body = notifications.mail_of(EVENT)
    assert notifications.send_mail(configured, ["dev@example.com"], subject, body) is True
    [msg] = FakeSMTP.sent
    assert FakeSMTP.started_tls and msg["From"] == "leuchtfeuer@localhost" and msg["To"] == "dev@example.com"
    assert msg["Subject"] == "[Leuchtfeuer] ohana: KeyError in ohana/worker: <str>"
    text = msg.get_content()
    assert EVENT["handoff"] in text and EVENT["url"] in text and "# Fix KeyError" not in text


def test_the_delivery_job_builds_the_request_from_the_subscription(
    admin: Api, repo_with_token: dict[str, Any], lan: dict[str, list[str]]
) -> None:
    pid = repo_with_token["project"]["id"]
    sub = {"kind": "webhook", "url": "https://hooks.example.com/lf", "secret": SECRET, "project_id": pid}
    assert admin.post("/api/v1/subscriptions", json=sub).status_code == 201
    pkg = {"ecosystem": "npm", "name": "left-pad", "current": "1.0.0", "latest": "1.3.0", "manifest": "package.json"}
    r = admin.c.post(
        "/api/v1/ci/dependencies",
        json={"packages": [pkg]},
        headers={"Authorization": f"Bearer {repo_with_token['token']}"},
    )
    event_id = r.json()["events"][0]["id"]
    assert len(r.json()["events"]) == 1
    db = db_session()
    try:
        [job] = list(db.scalars(select(Job).where(Job.kind == problems.DELIVERY_JOB)))
        assert job.max_attempts == problems.DELIVERY_ATTEMPTS and SECRET not in json.dumps(job.payload)
        seen, transport = _capture()
        assert notifications.deliver(db, job.payload, transport=transport) == {"channel": "webhook", "status": 204}
        req = seen[0]
        sent = json.loads(req.content)
        assert sent["id"] == event_id and sent["type"] == "dependencies_outdated"
        # no public URL configured and the web UI never used: the problem's page is a relative link
        assert sent["project"]["repository"] == "group/app" and sent["url"] == f"/problems/{sent['problem_id']}"
        assert set(sent) == {
            "id",
            "type",
            "problem_id",
            "project",
            "repository",
            "branch",
            "commit",
            "summary",
            "details",
            "prompt",
            "handoff",
            "url",
            "created_at",
        }
        assert webhooks.verify(SECRET, req.content, req.headers[webhooks.SIGNATURE_HEADER])
        # a failure raises (the queue retries), a deleted subscription gets nothing
        _seen, refusing = _capture(500)
        with pytest.raises(webhooks.DeliveryFailed):
            notifications.deliver(db, job.payload, transport=refusing)
        gone = {**job.payload, "subscription_id": str(uuid.uuid4())}
        assert "skipped" in notifications.deliver(db, gone)
        assert HANDLERS[problems.DELIVERY_JOB] is not None
    finally:
        db.close()


def test_the_worker_has_only_its_jobs() -> None:
    assert set(HANDLERS) == {"risk_expiry", "retention", "kpi_snapshots", "bugs_quiet", problems.DELIVERY_JOB}


def _deps(admin: Api, token: str, *names: str) -> list[dict[str, Any]]:
    pkgs = [
        {"ecosystem": "npm", "name": n, "current": "1.0.0", "latest": "2.0.0", "manifest": "package.json"}
        for n in names
    ]
    r = admin.c.post("/api/v1/ci/dependencies", json={"packages": pkgs}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    return list(r.json()["events"])


def _delivery_jobs() -> list[Job]:
    db = db_session()
    try:
        return list(db.scalars(select(Job).where(Job.kind == problems.DELIVERY_JOB).order_by(Job.id)))
    finally:
        db.close()


def test_a_problem_raised_again_within_the_cooldown_is_not_delivered_again(
    admin: Api, repo_with_token: dict[str, Any], lan: dict[str, list[str]]
) -> None:
    pid, tok = repo_with_token["project"]["id"], repo_with_token["token"]
    hook = {"kind": "webhook", "name": "phone", "url": "https://hooks.example.com/lf", "project_id": pid}
    assert admin.post("/api/v1/subscriptions", json=hook).status_code == 201
    # the first event of a problem always goes out
    [first] = _deps(admin, tok, "left-pad")
    [job] = _delivery_jobs()
    db = db_session()
    try:
        _seen, transport = _capture()
        notifications.deliver(db, job.payload, transport=transport)
        db.commit()
    finally:
        db.close()
    [delivery] = admin.get(f"/api/v1/events/{first['id']}").json()["deliveries"]
    assert delivery["state"] == "delivered" and delivery["subscription_name"] == "phone"
    # a new item raises the problem again: recorded and in the inbox, but not sent again
    [again] = _deps(admin, tok, "left-pad", "is-odd")
    assert len(_delivery_jobs()) == 1
    detail = admin.get(f"/api/v1/events/{again['id']}").json()
    assert detail["state"] == "open" and [d["state"] for d in detail["deliveries"]] == ["suppressed"]
    assert admin.get("/api/v1/events").json()["items"][0]["id"] == again["id"]
    # fixed and back within the cooldown: suppressed as well
    assert _deps(admin, tok) == []
    [back] = _deps(admin, tok, "left-pad")
    assert len(_delivery_jobs()) == 1
    assert admin.get(f"/api/v1/events/{back['id']}").json()["deliveries"][0]["state"] == "suppressed"
    # after the cooldown it is delivered again
    db = db_session()
    try:
        db.execute(update(Delivery).values(created_at=utcnow() - timedelta(hours=7)))
        db.commit()
    finally:
        db.close()
    [later] = _deps(admin, tok, "left-pad", "is-even")
    assert len(_delivery_jobs()) == 2
    assert admin.get(f"/api/v1/events/{later['id']}").json()["deliveries"][0]["state"] == "queued"


def test_cooldown_zero_delivers_every_event(
    admin: Api, repo_with_token: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS", "0")
    config.get_settings.cache_clear()
    try:
        pid, tok = repo_with_token["project"]["id"], repo_with_token["token"]
        assert (
            admin.post("/api/v1/subscriptions", json={"kind": "email", "email": "dev@example.com"}).status_code == 201
        )
        hook = {"kind": "webhook", "url": "https://hooks.example.com/lf", "project_id": pid}
        assert admin.post("/api/v1/subscriptions", json=hook).status_code == 201
        _deps(admin, tok, "left-pad")
        _deps(admin, tok, "left-pad", "is-odd")
        assert len(_delivery_jobs()) == 4
    finally:
        config.get_settings.cache_clear()
