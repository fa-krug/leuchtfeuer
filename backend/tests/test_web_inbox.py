"""The web UI's conveniences: the first-login hint, the first-run checklist, the inbox (state filter, bulk actions,
badge), the CLI box with the served installer, and personal e-mail subscriptions for every member."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from sqlalchemy import select

from app.core import config
from app.models import AuditEvent, Job, Problem, Subscription, User
from app.services import instance_settings, notifications, problems
from tests.conftest import ADMIN_PASSWORD, USER_PASSWORD, Api, Browser, browser_login, db_session, make_user
from tests.sarif_factory import upload
from tests.test_scans import SHA1, baseline_runs, post_scan
from tests.test_web import _problem

ROOT = Path(__file__).resolve().parents[2]
PKG = {"ecosystem": "npm", "name": "left-pad", "current": "1.0.0", "latest": "1.3.0", "manifest": "package.json"}


def _form(b: Browser, url: str, data: dict[str, Any] | None = None) -> Any:
    return b.c.post(url, data={**(data or {}), "csrf_token": b.csrf}, follow_redirects=False)


def _flash(response: Any) -> str:
    match = re.search(r"lf_flash=([^;]*)", response.headers.get("set-cookie", ""))
    return unquote(unquote(match.group(1))).strip('"') if match else ""


@pytest.fixture
def env() -> Iterator[pytest.MonkeyPatch]:
    mp = pytest.MonkeyPatch()
    config.get_settings.cache_clear()
    try:
        yield mp
    finally:
        mp.undo()
        config.get_settings.cache_clear()


def _set_user(name: str, **values: Any) -> None:
    db = db_session()
    try:
        user = db.scalar(select(User).where(User.username == name))
        assert user is not None
        for key, value in values.items():
            setattr(user, key, value)
        db.commit()
    finally:
        db.close()


def _settings(**changes: Any) -> None:
    db = db_session()
    try:
        instance_settings.update(db, changes)
        db.commit()
    finally:
        db.close()


# --- login hint -------------------------------------------------------------------------------------------------
def test_the_login_page_names_the_first_login_only_while_it_is_pending(client: Any, env: pytest.MonkeyPatch) -> None:
    # the tests' bootstrap admin has its password from LEUCHTFEUER_ADMIN_PASSWORD: no hint
    assert "password <code>admin</code>" not in client.get("/login").text
    env.setenv("LEUCHTFEUER_ADMIN_PASSWORD", "")
    config.get_settings.cache_clear()
    _set_user("admin", must_change_password=True, password_changed_at=None)
    page = client.get("/login").text
    assert "the user <code>admin</code> has the password <code>admin</code>" in page
    # changed (or reset by an admin): the built-in password is gone
    from app.core.db import utcnow

    _set_user("admin", password_changed_at=utcnow())
    assert "password <code>admin</code>" not in client.get("/login").text


def test_the_login_hint_uses_the_configured_bootstrap_name(client: Any, env: pytest.MonkeyPatch) -> None:
    _set_user("admin", username="root", must_change_password=True, password_changed_at=None)
    env.setenv("LEUCHTFEUER_ADMIN_PASSWORD", "")
    env.setenv("LEUCHTFEUER_ADMIN_USERNAME", "root")
    config.get_settings.cache_clear()
    assert "the user <code>root</code> has the password" in client.get("/login").text
    env.setenv("LEUCHTFEUER_ADMIN_USERNAME", "admin")
    config.get_settings.cache_clear()
    assert "has the password" not in client.get("/login").text


def test_a_user_created_under_the_bootstrap_name_gets_no_login_hint(
    admin: Api, client: Any, env: pytest.MonkeyPatch
) -> None:
    """The hint is for the record ensure_bootstrap made: a user an admin creates later under that name (after the
    bootstrap admin was deleted) has its own initial password, not admin."""
    make_user(admin, "boss", is_admin=True)
    boss = browser_login("boss", USER_PASSWORD)
    [old] = [u for u in boss.get("/api/v1/admin/users").json() if u["username"] == "admin"]
    assert boss.delete(f"/api/v1/admin/users/{old['id']}").status_code == 204
    r = boss.post("/api/v1/admin/users", json={"username": "admin", "password": "fake-initial-pass-1234"})
    assert r.status_code == 201 and r.json()["must_change_password"] and r.json()["password_changed_at"]
    env.setenv("LEUCHTFEUER_ADMIN_PASSWORD", "")
    config.get_settings.cache_clear()
    assert "has the password" not in client.get("/login").text


# --- first-run checklist ----------------------------------------------------------------------------------------
def test_admins_see_the_first_run_checklist_until_every_step_is_done(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    project = repo_with_token["project"]
    make_user(admin, "dana", projects={project["id"]: "viewer"})
    boss = browser_login("admin", ADMIN_PASSWORD)
    page = boss.get("/").text
    assert "Set up Leuchtfeuer" in page
    assert '<a href="/admin/settings">Set the public URL</a>' in page
    assert '<a href="/admin/settings">Configure e-mail (SMTP)</a>' in page
    assert f'<a href="/repositories/{repo_with_token["repo"]["id"]}">Add a repository' in page
    assert "Add the people who use Leuchtfeuer</span>" in page  # done: dana exists
    assert "Set up Leuchtfeuer" not in browser_login("dana", USER_PASSWORD).get("/").text

    _settings(public_url="https://leuchtfeuer.example.com", smtp_host="mail.home.arpa")
    page = boss.get("/").text
    assert '<a href="/admin/settings">Set the public URL</a>' in page  # an example host is no real address
    assert "Configure e-mail (SMTP)</span>" in page
    _settings(public_url="https://leuchtfeuer.home.arpa")
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    assert "Set up Leuchtfeuer" not in boss.get("/").text


def test_an_admin_finishes_the_setup_with_steps_still_open(admin: Api, client: Any) -> None:
    make_user(admin, "dana")
    make_user(admin, "boss", is_admin=True)
    first = browser_login("admin", ADMIN_PASSWORD)
    page = first.get("/").text
    assert 'Configure e-mail (SMTP)</a> <span class="muted">(optional)</span>' in page
    assert 'action="/admin/setup/finish"' in page

    # only admins, and only with the CSRF token
    assert _form(browser_login("dana", USER_PASSWORD), "/admin/setup/finish").status_code == 403
    assert first.c.post("/admin/setup/finish", follow_redirects=False).status_code == 403
    assert "Set up Leuchtfeuer" in first.get("/").text

    for _ in range(2):  # a second click (or admin) changes nothing
        r = _form(first, "/admin/setup/finish")
        assert r.status_code == 303 and r.headers["location"] == "/"
        assert _flash(r).startswith("ok:Setup finished.")
    assert "Set up Leuchtfeuer" not in first.get("/").text
    assert "Set up Leuchtfeuer" not in browser_login("boss", USER_PASSWORD).get("/").text  # for every admin
    db = db_session()
    try:
        [event] = db.scalars(select(AuditEvent).where(AuditEvent.action == "setup.finished")).all()
        assert event.object_id == "setup" and event.after == {"finished": True}
    finally:
        db.close()


# --- inbox ------------------------------------------------------------------------------------------------------
def test_the_inbox_filters_by_state_and_closes_problems_in_bulk(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    gate = _problem(admin, repo_with_token["token"])
    deps = admin.c.post(
        "/api/v1/ci/dependencies",
        json={"packages": [PKG]},
        headers={"Authorization": f"Bearer {repo_with_token['token']}"},
    )
    assert deps.status_code == 200 or deps.status_code == 202, deps.text
    db = db_session()
    try:
        ids = [p.id for p in db.scalars(select(Problem).order_by(Problem.first_seen_at))]
    finally:
        db.close()
    assert len(ids) == 2 and ids[0] == gate
    make_user(admin, "dana", projects={project["id"]: "viewer"})
    make_user(admin, "erin")
    dana, erin = browser_login("dana", USER_PASSWORD), browser_login("erin", USER_PASSWORD)

    page = dana.get("/inbox").text
    assert "2 open problems" in page and 'action="/inbox/state"' in page
    assert all(f'name="problem_ids" value="{pid}"' in page for pid in ids)
    assert re.search(r'class="badge"[^>]*>.*?2.*?</span></a>', page)  # the Inbox link's badge
    assert 'class="badge"' not in erin.get("/inbox").text  # erin sees no project: no badge

    # erin's ticks are not hers: nothing changes; no CSRF token: refused
    r = _form(erin, "/inbox/state", {"state": "fixed", "problem_ids": [str(i) for i in ids]})
    assert r.status_code == 303 and _flash(r) == "ok:0 problems marked fixed. 2 not found."
    assert dana.c.post("/inbox/state", data={"state": "fixed", "problem_ids": str(ids[0])}).status_code == 403
    assert "Tick at least one" in _flash(_form(dana, "/inbox/state", {"state": "fixed"}))

    r = _form(
        dana,
        "/inbox/state",
        {"state": "dismissed", "problem_ids": [str(i) for i in ids], "back": "/inbox?state=open&page=1"},
    )
    assert r.headers["location"] == "/inbox?state=open&page=1" and _flash(r) == "ok:2 problems dismissed."
    assert "Nothing open" in dana.get("/inbox").text
    closed = dana.get("/inbox?state=closed").text
    assert "2 closed problems" in closed and ">Dismissed</span>" in closed and ">Reopen</button>" in closed
    assert "2 dismissed problems" in dana.get("/inbox?state=dismissed").text
    assert "No such" not in dana.get("/inbox?state=bogus").text  # an unknown state falls back to open
    r = _form(dana, "/inbox/state", {"state": "open", "problem_ids": str(ids[1]), "back": "https://evil.example/x"})
    assert r.headers["location"] == "/inbox" and _flash(r) == "ok:1 problem reopened."

    db = db_session()
    try:
        states = {p.id: p.state for p in db.scalars(select(Problem))}
        assert states == {ids[0]: "dismissed", ids[1]: "open"}
        rows = list(db.scalars(select(AuditEvent).where(AuditEvent.action == "problem.state_changed")))
        assert len(rows) == 3 and {r.token_name for r in rows} == {"dana"}
    finally:
        db.close()
    # the API lists closed problems too
    closed_api = admin.get("/api/v1/events", params={"state": "closed"}).json()
    assert [e["problem_id"] for e in closed_api["items"]] == [str(ids[0])]


def test_the_problem_page_says_dismiss_and_the_real_rule_for_bugs(admin: Api, repo_with_token: dict[str, Any]) -> None:
    problem_id = _problem(admin, repo_with_token["token"])
    boss = browser_login("admin", ADMIN_PASSWORD)
    page = boss.get(f"/problems/{problem_id}").text
    assert ">Dismiss</button>" in page and "Mute" not in page and "raised again only when a new item" in page
    r = _form(boss, f"/problems/{problem_id}/state", {"state": "dismissed"})
    assert _flash(r) == "ok:Dismissed."
    page = boss.get(f"/problems/{problem_id}").text
    assert ">Dismissed</span>" in page and "This problem is dismissed" in page
    db = db_session()
    try:
        problem = db.get(Problem, problem_id)
        assert problem is not None
        problem.type = "bug"
        db.commit()
    finally:
        db.close()
    assert "does not raise this error pattern again" in boss.get(f"/problems/{problem_id}").text


def test_times_carry_the_utc_text_for_the_script(admin: Api, repo_with_token: dict[str, Any]) -> None:
    _problem(admin, repo_with_token["token"])
    page = browser_login("admin", ADMIN_PASSWORD).get("/inbox").text
    assert re.search(r'<time datetime="\d{4}-\d\d-\d\dT[^"]+\+00:00" title="[^"]+ UTC">[^<]+ UTC</time>', page)
    js = admin.c.get("/static/app.js").text
    assert "localizeTimes" in js and "data-select-all" in js


# --- CLI box and installer --------------------------------------------------------------------------------------
def test_the_installer_is_served_and_the_profile_shows_the_commands(admin: Api) -> None:
    r = admin.c.get("/install.sh")
    assert r.status_code == 200 and r.content == (ROOT / "backend/app/data/install.sh").read_bytes()
    assert r.headers["content-type"].startswith("text/x-shellscript") and "max-age" in r.headers["cache-control"]
    assert r.content == (ROOT / "install.sh").read_bytes(), "re-sync: cp install.sh backend/app/data/install.sh"
    make_user(admin, "dana")
    dana = browser_login("dana", USER_PASSWORD)
    page = dana.get("/profile").text
    assert "curl -fsSL http://testserver/install.sh | sh -s -- --from http://testserver" in page
    assert "leuchtfeuer login --url http://testserver" in page
    _settings(public_url="https://lf.home.arpa")
    assert "--from https://lf.home.arpa" in dana.get("/profile").text


# --- personal notifications -------------------------------------------------------------------------------------
def test_viewers_keep_their_own_email_subscriptions(admin: Api, repo_with_token: dict[str, Any]) -> None:
    pid = repo_with_token["project"]["id"]
    other = admin.post("/api/v1/projects", json={"name": "Other"}).json()
    dana = make_user(admin, "dana", projects={pid: "viewer"})
    erin = make_user(admin, "erin", projects={pid: "maintainer"})
    b = browser_login("dana", USER_PASSWORD)

    page = b.get("/profile").text
    assert 'id="notifications"' in page and "Ask an admin to set one" in page
    r = _form(b, "/profile/notifications", {"project_id": pid})
    assert "no e-mail address" in _flash(r)
    assert admin.patch(f"/api/v1/admin/users/{dana['id']}", json={"email": "dana@example.com"}).status_code == 200

    r = _form(b, "/profile/notifications", {"project_id": pid, "name": "mine", "event_types": ["gate_failed"]})
    assert r.headers["location"] == "/profile#notifications" and "You get e-mails" in _flash(r)
    assert _form(b, "/profile/notifications", {"project_id": other["id"]}).status_code == 404  # not a member
    assert _form(b, "/profile/notifications", {"project_id": ""}).status_code == 403  # every project: admins

    # the API: personal only, no other address; others' personal ones stay hidden
    viewer = b
    r = viewer.post("/api/v1/subscriptions", json={"kind": "email", "email": "x@example.com", "project_id": pid})
    assert r.status_code == 403  # a plain subscription still needs a maintainer
    bad = {"kind": "email", "email": "x@example.com", "project_id": pid, "personal": True}
    assert viewer.post("/api/v1/subscriptions", json=bad).json()["code"] == "invalid_subscription"
    [mine] = viewer.get("/api/v1/subscriptions").json()
    assert mine["personal"] and mine["owner"] == "dana" and mine["email"] == "dana@example.com"
    assert viewer.patch(f"/api/v1/subscriptions/{mine['id']}", json={"email": "x@example.com"}).status_code == 422
    assert viewer.patch(f"/api/v1/subscriptions/{mine['id']}", json={"name": "renamed"}).status_code == 200
    maintainer = browser_login("erin", USER_PASSWORD)
    erin_sub = _form(maintainer, "/profile/notifications", {"project_id": pid})
    assert "You get e-mails" not in _flash(erin_sub)  # erin has no address either
    assert admin.patch(f"/api/v1/admin/users/{erin['id']}", json={"email": "erin@example.com"}).status_code == 200
    assert "You get e-mails" in _flash(_form(maintainer, "/profile/notifications", {"project_id": pid}))
    assert len(viewer.get("/api/v1/subscriptions").json()) == 1  # not erin's
    erin_api = maintainer
    assert len(erin_api.get(f"/api/v1/subscriptions?project_id={pid}").json()) == 2  # a maintainer sees the project's
    erin_own = next(s for s in erin_api.get("/api/v1/subscriptions").json() if s["owner"] == "erin")
    assert viewer.delete(f"/api/v1/subscriptions/{erin_own['id']}").status_code == 403

    page = b.get("/profile").text
    assert "renamed" in page and "personal: dana" in page and "erin" not in page.split('id="notifications"')[1]
    r = _form(b, f"/subscriptions/{mine['id']}/toggle")
    assert r.headers["location"] == "/profile#notifications" and _flash(r) == "ok:Subscription paused."
    assert _form(b, f"/subscriptions/{mine['id']}/toggle").status_code == 303

    # an event of the project goes to dana's current address, and stops when she leaves the project
    admin.patch(f"/api/v1/admin/users/{dana['id']}", json={"email": "dana@example.org"})
    sent: list[list[str]] = []
    original = notifications.send_mail
    notifications.send_mail = lambda s, to, subject, body: sent.append(to) or True  # type: ignore[assignment,misc,func-returns-value]
    try:
        _problem(admin, repo_with_token["token"])
        db = db_session()
        try:
            jobs = list(db.scalars(select(Job).where(Job.kind == problems.DELIVERY_JOB)))
            subs = {s.id: s for s in db.scalars(select(Subscription))}
            mine_jobs = [j for j in jobs if subs[uuid.UUID(j.payload["subscription_id"])].user_id is not None]
            assert len(mine_jobs) == 2  # dana's (gate_failed) and erin's (every event)
            dana_job = next(j for j in mine_jobs if str(subs[uuid.UUID(j.payload["subscription_id"])].id) == mine["id"])
            assert notifications.deliver(db, dana_job.payload) == {"channel": "email", "sent": True}
            assert sent == [["dana@example.org"]]
            assert admin.delete(f"/api/v1/projects/{pid}/members/{dana['id']}").status_code == 204
            db.expire_all()
            assert "skipped" in notifications.deliver(db, dana_job.payload)
            db.commit()
        finally:
            db.close()
    finally:
        notifications.send_mail = original  # type: ignore[assignment]

    r = _form(b, f"/subscriptions/{mine['id']}/delete")
    assert r.headers["location"] == "/profile#notifications" and _flash(r) == "ok:Subscription deleted."
    db = db_session()
    try:
        actions = [
            a
            for a in db.scalars(select(AuditEvent.action).where(AuditEvent.token_name == "dana"))
            if a.startswith("subscription.")
        ]
        assert actions.count("subscription.created") == 1 and actions.count("subscription.updated") == 3
        assert actions.count("subscription.deleted") == 1
    finally:
        db.close()


def test_a_personal_subscription_shows_its_address_only_to_its_owner_and_admins(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    pid = repo_with_token["project"]["id"]
    dana = make_user(admin, "dana", projects={pid: "viewer"})
    make_user(admin, "erin", projects={pid: "maintainer"})
    assert admin.patch(f"/api/v1/admin/users/{dana['id']}", json={"email": "dana@example.com"}).status_code == 200
    owner = browser_login("dana", USER_PASSWORD)
    r = owner.post("/api/v1/subscriptions", json={"kind": "email", "project_id": pid, "personal": True, "name": "d"})
    assert r.status_code == 201 and r.json()["email"] == "dana@example.com"
    sub_id = r.json()["id"]
    assert owner.get(f"/api/v1/subscriptions/{sub_id}").json()["email"] == "dana@example.com"
    assert next(s for s in admin.get("/api/v1/subscriptions").json() if s["id"] == sub_id)["email"] == (
        "dana@example.com"
    )

    maintainer = browser_login("erin", USER_PASSWORD)
    [seen] = maintainer.get(f"/api/v1/subscriptions?project_id={pid}").json()
    assert (seen["personal"], seen["owner"], seen["email"]) == (True, "dana", None)
    assert maintainer.get(f"/api/v1/subscriptions/{sub_id}").json()["email"] is None
    page = maintainer.get(f"/projects/{pid}/settings").text
    assert "personal e-mail of dana" in page and "dana@example.com" not in page

    assert owner.patch(f"/api/v1/subscriptions/{sub_id}", json={"name": "renamed"}).status_code == 200
    db = db_session()
    try:
        rows = list(db.scalars(select(AuditEvent).where(AuditEvent.object_id == sub_id)))
        assert {a.action for a in rows} == {"subscription.created", "subscription.updated"}
        assert "dana@example.com" not in json.dumps([[a.before, a.after] for a in rows], default=str)
    finally:
        db.close()


def test_admins_set_a_users_name_and_email_on_the_users_page(admin: Api) -> None:
    dana = make_user(admin, "dana")
    boss = browser_login("admin", ADMIN_PASSWORD)
    page = boss.get("/admin/users").text
    assert f'action="/admin/users/{dana["id"]}/profile"' in page

    r = _form(boss, f"/admin/users/{dana['id']}/profile", {"display_name": "Dana D.", "email": " dana@example.com "})
    assert r.headers["location"] == "/admin/users" and _flash(r) == "ok:Saved the name and e-mail address of dana."
    user = admin.get(f"/api/v1/admin/users/{dana['id']}").json()
    assert (user["display_name"], user["email"]) == ("Dana D.", "dana@example.com")
    assert 'value="dana@example.com"' in boss.get("/admin/users").text
    r = _form(boss, f"/admin/users/{dana['id']}/profile", {"display_name": "Dana D.", "email": "not-an-address"})
    assert _flash(r).startswith("error:")
    assert admin.get(f"/api/v1/admin/users/{dana['id']}").json()["email"] == "dana@example.com"

    # dana can subscribe to her own address now, but never change it herself
    b = browser_login("dana", USER_PASSWORD)
    assert "Ask an admin to set one" not in b.get("/profile").text
    assert _form(b, f"/admin/users/{dana['id']}/profile", {"email": "x@example.com"}).status_code == 403

    r = _form(boss, f"/admin/users/{dana['id']}/profile", {"display_name": "", "email": ""})  # empty clears
    user = admin.get(f"/api/v1/admin/users/{dana['id']}").json()
    assert (user["display_name"], user["email"]) == ("", None)
    db = db_session()
    try:
        updates = list(db.scalars(select(AuditEvent).where(AuditEvent.action == "user.updated")))
        assert len(updates) == 2 and updates[0].token_name == "admin"
    finally:
        db.close()


# --- forced password change keeps the page that sent the user there -----------------------------------------------
def test_a_forced_password_change_returns_to_the_pending_cli_login(admin: Api) -> None:
    import base64
    import hashlib
    from urllib.parse import urlencode

    dana = make_user(admin, "dana")
    admin.post(f"/api/v1/admin/users/{dana['id']}/password", json={"password": "initial-pass-1234"})
    b = browser_login("dana", "initial-pass-1234")
    verifier = "v" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "redirect_uri": "http://127.0.0.1:53682/callback",
        "state": "s" * 16,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "name": "cli@laptop",
    }
    login_url = "/cli/login?" + urlencode(params)
    r = b.get(login_url, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/password?next=")
    page = b.get(r.headers["location"]).text
    next_value = re.search(r'name="next" value="([^"]+)"', page)
    assert next_value is not None
    target = next_value.group(1).replace("&amp;", "&")
    assert target == login_url
    data = {"current_password": "initial-pass-1234", "new_password": "a-brand-new-password", "next": target}
    r = _form(b, "/password", {**data, "confirm_password": "nope"})
    assert r.headers["location"].startswith("/password?next=/cli/login") and "do not match" in _flash(r)
    r = _form(b, "/password", {**data, "confirm_password": "a-brand-new-password"})
    assert r.status_code == 303 and r.headers["location"] == login_url and "Password changed" in _flash(r)
    assert b.get(login_url).status_code == 200
    # another host is never a target
    r = _form(b, "/password", {"current_password": "x", "new_password": "y", "confirm_password": "y", "next": "//evil"})
    assert r.headers["location"] == "/password"
