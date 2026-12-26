"""The web UI: pages per role, forms with CSRF, the forced password change, adding a repository, the problem page and
the settings page."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core import config
from app.main import create_app
from app.models import AuditEvent, Finding, Problem, User
from app.services import pipelines, problems
from tests.conftest import (
    ADMIN_PASSWORD,
    USER_PASSWORD,
    Api,
    Browser,
    add_repository,
    browser_login,
    db_session,
    make_user,
)
from tests.sarif_factory import result, upload
from tests.test_scans import SHA1, SHA2, baseline_runs, post_scan

SQLI = result("opengrep", "python.sql-injection", "app/db.py", 4, "sql concat", level="error")


def _project(admin: Api, name: str) -> dict[str, Any]:
    r = admin.post("/api/v1/projects", json={"name": name})
    assert r.status_code == 201, r.text
    return dict(r.json())


def _form(b: Browser, url: str, data: dict[str, Any] | None = None) -> Any:
    """A form post as the browser sends it: the CSRF token in the form field, no redirect followed."""
    return b.c.post(url, data={**(data or {}), "csrf_token": b.csrf}, follow_redirects=False)


def _flash(response: Any) -> str:
    cookie = response.headers.get("set-cookie", "")
    match = re.search(r"lf_flash=([^;]*)", cookie)
    from urllib.parse import unquote

    return unquote(unquote(match.group(1))).strip('"') if match else ""


def _problem(admin: Api, token: str) -> uuid.UUID:
    """A gate_failed problem of the token's repository (a new SQL injection on a branch)."""
    post_scan(admin, token, upload(SHA1, runs=baseline_runs()))
    runs = baseline_runs()
    runs[1]["sarif"]["runs"][0]["results"] = [*runs[1]["sarif"]["runs"][0]["results"], SQLI]
    body = upload(SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, runs=runs)
    r = admin.c.post("/api/v1/ci/scans", json=body, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 202 and r.json()["events"], r.text
    db = db_session()
    try:
        problem = db.scalar(select(Problem))
        assert problem is not None
        return problem.id
    finally:
        db.close()


@pytest.fixture
def env() -> Iterator[pytest.MonkeyPatch]:
    mp = pytest.MonkeyPatch()
    config.get_settings.cache_clear()
    try:
        yield mp
    finally:
        mp.undo()
        config.get_settings.cache_clear()


# --- login, CSP, password ----------------------------------------------------------------------------------------
def test_pages_need_a_login_and_set_a_strict_csp(client: TestClient) -> None:
    r = client.get("/projects/x?show=all", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/projects/x%3Fshow%3Dall"
    assert client.get("/", follow_redirects=False).headers["location"] == "/login?next=/"
    r = client.get("/login")
    assert r.status_code == 200 and 'action="/login"' in r.text
    csp = r.headers["content-security-policy"]
    for part in ("default-src 'self'", "script-src 'self'", "style-src 'self'", "form-action 'self'"):
        assert part in csp
    assert "frame-ancestors 'none'" in csp and "img-src 'self' data:" in csp and "unsafe-inline" not in csp
    assert r.headers["cache-control"] == "no-store" and r.headers["x-frame-options"] == "DENY"
    assert "style=" not in r.text and "<script>" not in r.text
    css = client.get("/static/app.css")
    assert css.status_code == 200 and "prefers-color-scheme: dark" in css.text
    assert client.get("/static/app.js").status_code == 200
    # API errors stay JSON; page errors are pages
    assert client.get("/api/v1/nothing").json()["code"] == "not_found"
    assert "text/html" in client.get("/no-such-page").headers["content-type"]
    assert client.get("/login?error=invalid_credentials").text.count("wrong") == 1


def test_a_logged_in_user_skips_the_login_page(admin: Api) -> None:
    make_user(admin, "dana")
    b = browser_login("dana", USER_PASSWORD)
    r = b.get("/login?next=/inbox", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/inbox"
    assert b.get("/logout").status_code == 200
    r = _form(b, "/logout")
    assert r.status_code == 303 and b.get("/", follow_redirects=False).status_code == 303


def test_the_first_login_forces_a_password_change(admin: Api) -> None:
    dana = make_user(admin, "dana")
    assert admin.post(f"/api/v1/admin/users/{dana['id']}/password", json={"password": "initial-pass-1234"}).status_code
    b = browser_login("dana", "initial-pass-1234")
    for page in ("/", "/inbox", "/profile", "/projects/new"):
        r = b.get(page, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/password" + (
            "?next=" + page if page != "/" else ""
        ), page
    r = b.get("/password")
    assert r.status_code == 200 and "Choose your password" in r.text and "Initial password" in r.text
    data = {"current_password": "initial-pass-1234", "new_password": "a-brand-new-password", "confirm_password": "x"}
    # no CSRF token: refused
    assert b.c.post("/password", data=data, follow_redirects=False).status_code == 403
    r = _form(b, "/password", data)
    assert r.headers["location"] == "/password" and "do not match" in _flash(r)
    r = _form(b, "/password", {**data, "confirm_password": "a-brand-new-password"})
    assert r.status_code == 303 and r.headers["location"] == "/" and "Password changed" in _flash(r)
    assert b.get("/", follow_redirects=False).status_code == 200
    db = db_session()
    try:
        assert db.scalar(select(User).where(User.username == "dana")).must_change_password is False  # type: ignore[union-attr]
    finally:
        db.close()


def test_an_environment_managed_password_shows_a_note() -> None:
    b = browser_login("admin", ADMIN_PASSWORD)
    r = b.get("/password")
    assert "LEUCHTFEUER_ADMIN_PASSWORD" in r.text and 'name="new_password"' not in r.text


# --- overview and projects ------------------------------------------------------------------------------------
def test_pages_follow_the_project_roles(admin: Api) -> None:
    shop, other = _project(admin, "Shop"), _project(admin, "Other")
    make_user(admin, "dana", projects={shop["id"]: "viewer"})
    make_user(admin, "erin")
    dana, erin = browser_login("dana", USER_PASSWORD), browser_login("erin", USER_PASSWORD)

    r = dana.get("/")
    assert r.status_code == 200 and "Shop" in r.text and "Other" not in r.text
    assert "No repository yet" in r.text
    r = dana.get(f"/projects/{shop['id']}")
    assert r.status_code == 200 and "Your role: viewer" in r.text
    assert "Add a repository" not in r.text and 'action="/subscriptions"' not in r.text
    assert dana.get(f"/projects/{other['id']}").status_code == 404
    assert dana.get(f"/projects/{shop['id']}/repositories/new").status_code == 403
    for page in ("/admin/users", "/admin/notifications", "/admin/tokens", "/admin/settings"):
        assert dana.get(page).status_code == 403, page
    assert dana.get("/inbox").status_code == 200

    r = erin.get("/")
    assert "No project yet" in r.text and 'href="/projects/new"' in r.text
    assert erin.get(f"/projects/{shop['id']}").status_code == 404

    boss = browser_login("admin", ADMIN_PASSWORD)
    r = boss.get(f"/projects/{other['id']}")
    assert r.status_code == 200 and "Add a repository" in r.text and "Your role: admin" in r.text


def test_a_user_creates_a_project_and_maintains_its_members(admin: Api) -> None:
    make_user(admin, "dana")
    make_user(admin, "erin")
    dana = browser_login("dana", USER_PASSWORD)
    r = _form(dana, "/projects/new", {"name": "Shop", "services": "shop/*, shop-worker"})
    assert r.status_code == 303 and "created" in _flash(r)
    project_id = r.headers["location"].rsplit("/", 1)[1]
    page = dana.get(f"/projects/{project_id}/settings").text
    assert "Your role: maintainer" in page and "shop/*\nshop-worker" in page
    r = _form(dana, "/projects/new", {"name": "shop"})
    assert r.status_code == 422 and "exists" in r.text

    r = _form(dana, f"/projects/{project_id}/members", {"username": "erin", "role": "viewer"})
    assert "erin is a viewer" in _flash(r)
    r = _form(dana, f"/projects/{project_id}/members", {"username": "nobody", "role": "viewer"})
    assert "no user nobody" in _flash(r)
    erin = browser_login("erin", USER_PASSWORD)
    assert erin.get(f"/projects/{project_id}").status_code == 200
    # a viewer manages nothing
    assert _form(erin, f"/projects/{project_id}/members", {"username": "erin", "role": "maintainer"}).status_code == 403
    assert _form(erin, f"/projects/{project_id}/services", {"services": "x"}).status_code == 403
    erin_id = admin.get("/api/v1/admin/users").json()[-1]["id"]
    r = _form(dana, f"/projects/{project_id}/members/{erin_id}/remove")
    assert "removed" in _flash(r)
    assert erin.get(f"/projects/{project_id}").status_code == 404
    db = db_session()
    try:
        actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.token_name == "dana")))
        assert {"project.created", "member.set", "member.removed"} <= actions
    finally:
        db.close()


def test_gates_are_switched_on_the_project_page(admin: Api) -> None:
    shop = _project(admin, "Shop")
    boss = browser_login("admin", ADMIN_PASSWORD)
    page = boss.get(f"/projects/{shop['id']}/settings").text
    assert 'value="no_secrets" checked' in page
    gates = [g["id"] for g in admin.get(f"/api/v1/projects/{shop['id']}/profile").json()["effective"]["gates"]]
    enabled = [g for g in gates if g != "no_secrets"]
    r = boss.c.post(
        f"/projects/{shop['id']}/gates",
        data={"enabled": enabled, "csrf_token": boss.csrf},
        follow_redirects=False,
    )
    assert "Gates saved" in _flash(r)
    effective = admin.get(f"/api/v1/projects/{shop['id']}/profile").json()["effective"]["gates"]
    assert {g["id"]: g["enabled"] for g in effective}["no_secrets"] is False
    assert {g["id"]: g["enabled"] for g in effective}["no_new_critical_high"] is True


# --- adding a repository --------------------------------------------------------------------------------------
def test_adding_a_github_repository_shows_its_ci_file_and_the_token_once(admin: Api) -> None:
    shop = _project(admin, "Shop")
    make_user(admin, "dana", projects={shop["id"]: "maintainer"})
    dana = browser_login("dana", USER_PASSWORD)
    form = dana.get(f"/projects/{shop['id']}/repositories/new")
    assert form.status_code == 200 and 'value="python"' in form.text
    r = _form(
        dana,
        f"/projects/{shop['id']}/repositories/new",
        {"provider": "github", "path": "acme/shop", "default_branch": "main", "languages": ["python"]},
    )
    assert r.status_code == 200, r.text
    page = r.text
    tokens = set(re.findall(r"lfci_[A-Za-z0-9_\-]+", page))
    assert len(tokens) == 1 and page.count(next(iter(tokens))) == 1
    assert "gh secret set LEUCHTFEUER_TOKEN --repo acme/shop" in page
    assert "gh variable set LEUCHTFEUER_URL --body http://testserver --repo acme/shop" in page
    assert ".github/workflows/leuchtfeuer.yml" in page and "leuchtfeuer run" in page
    assert ".leuchtfeuer.yml" in page and ".githooks/pre-commit" in page and "bandit" in page
    assert "leuchtfeuer init --project Shop" in page and 'data-download="' in page
    assert "Pipeline schedules" not in page
    assert r.headers["cache-control"] == "no-store"
    # the token works for the repository's uploads and is never shown again
    token = next(iter(tokens))
    post_scan(admin, token, upload(SHA1, runs=baseline_runs()))
    [repo] = admin.get(f"/api/v1/projects/{shop['id']}/repositories").json()
    again = dana.get(f"/repositories/{repo['id']}").text
    assert token not in again and token[:12] in again
    assert token not in dana.get(f"/projects/{shop['id']}").text


def test_adding_a_gitlab_repository_shows_the_schedule(admin: Api) -> None:
    shop = _project(admin, "Shop")
    boss = browser_login("admin", ADMIN_PASSWORD)
    r = _form(
        boss,
        f"/projects/{shop['id']}/repositories/new",
        {
            "provider": "gitlab",
            "path": "group/shop",
            "url": "https://gitlab.example.com/group/shop",
            "default_branch": "develop",
            "config": "tools:\n  ruff:\n    enabled: true\n",
        },
    )
    assert r.status_code == 200, r.text
    [repo] = admin.get(f"/api/v1/projects/{shop['id']}/repositories").json()
    page = r.text
    assert "glab variable set LEUCHTFEUER_TOKEN --masked --repo https://gitlab.example.com/group/shop" in page
    assert "LEUCHTFEUER_TRIGGER" in page and pipelines.schedule_cron(repo["id"]) in page
    assert "Leuchtfeuer daily checks" in page and "<code>develop</code>" in page
    assert ".gitlab-ci.yml" in page and "Merge the stage and jobs" in page
    assert "Your file, kept as it is." in page
    # the same path twice: the form again with the error, nothing created
    r = _form(boss, f"/projects/{shop['id']}/repositories/new", {"provider": "gitlab", "path": "group/shop"})
    assert r.status_code == 422 and "already part of this project" in r.text
    assert len(admin.get(f"/api/v1/projects/{shop['id']}/repositories").json()) == 1
    tokens = admin.get(f"/api/v1/repositories/{repo['id']}/ci-tokens").json()
    assert len(tokens) == 1


def test_the_repository_page_regenerates_files_and_manages_ci_tokens(admin: Api) -> None:
    shop = _project(admin, "Shop")
    repo = add_repository(admin, shop["id"], "acme/shop", provider="github")
    make_user(admin, "dana", projects={shop["id"]: "viewer"})
    boss, dana = browser_login("admin", ADMIN_PASSWORD), browser_login("dana", USER_PASSWORD)
    page = dana.get(f"/repositories/{repo['id']}").text
    assert "Waiting for the first scan" in page and "CI tokens" not in page
    assert _form(dana, f"/repositories/{repo['id']}/ci-tokens").status_code == 403

    r = _form(boss, f"/repositories/{repo['id']}/pipeline", {"languages": ["go"]})
    assert r.status_code == 200 and "gosec" in r.text and "lfci_" not in r.text
    r = _form(boss, f"/repositories/{repo['id']}/ci-tokens", {"name": "deploy"})
    assert r.status_code == 200 and len(re.findall(r"lfci_[A-Za-z0-9_\-]{20,}", r.text)) == 1
    [tok] = admin.get(f"/api/v1/repositories/{repo['id']}/ci-tokens").json()
    r = _form(boss, f"/repositories/{repo['id']}/ci-tokens/{tok['id']}/revoke")
    assert "revoked" in _flash(r)
    assert admin.get(f"/api/v1/repositories/{repo['id']}/ci-tokens").json()[0]["revoked_at"]
    assert dana.get(f"/repositories/{uuid.uuid4()}").status_code == 404


# --- problems and findings --------------------------------------------------------------------------------------
def test_the_problem_page_marks_fixed_mutes_and_reopens(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    problem_id = _problem(admin, repo_with_token["token"])
    make_user(admin, "dana", projects={project["id"]: "viewer"})
    make_user(admin, "erin")
    dana, erin = browser_login("dana", USER_PASSWORD), browser_login("erin", USER_PASSWORD)

    r = dana.get(f"/problems/{problem_id}")
    assert r.status_code == 200
    page = r.text
    assert "Handoff" in page and "Prompt" in page and "data-share=" in page and "data-copy=" in page
    assert ">Fixed</button>" in page and ">Dismiss</button>" in page and "feature/x" in page
    assert f'title="{problem_id}">{str(problem_id)[:8]}</code>' in page
    assert "Not sent to any subscription" not in page  # deliveries: admins only
    assert erin.get(f"/problems/{problem_id}").status_code == 404
    assert erin.get(f"/problems/{uuid.uuid4()}").status_code == 404

    # without the CSRF token: refused
    assert dana.c.post(f"/problems/{problem_id}/state", data={"state": "fixed"}).status_code == 403
    assert _form(erin, f"/problems/{problem_id}/state", {"state": "fixed"}).status_code == 404
    r = _form(dana, f"/problems/{problem_id}/state", {"state": "fixed"})
    assert r.status_code == 303 and r.headers["location"] == f"/problems/{problem_id}"
    assert _flash(r) == "ok:Marked fixed."
    dana.c.cookies.set("lf_flash", "ok%3AMarked%20fixed.")
    page = dana.get(f"/problems/{problem_id}").text
    assert "Marked fixed." in page and ">Reopen</button>" in page and "This problem is fixed" in page
    assert _form(dana, f"/problems/{problem_id}/state", {"state": "open"}).status_code == 303
    assert _form(dana, f"/problems/{problem_id}/state", {"state": "dismissed"}).status_code == 303
    db = db_session()
    try:
        problem = db.get(Problem, problem_id)
        assert problem is not None and problem.state == "dismissed"
        changes = list(
            db.scalars(
                select(AuditEvent)
                .where(AuditEvent.action == "problem.state_changed", AuditEvent.object_id == str(problem_id))
                .order_by(AuditEvent.id)
            )
        )
        assert [c.after["state"] for c in changes] == ["fixed", "open", "dismissed"]
        assert {c.token_name for c in changes} == {"dana"}
    finally:
        db.close()

    boss = browser_login("admin", ADMIN_PASSWORD)
    assert "Not sent to any subscription" in boss.get(f"/problems/{problem_id}").text
    inbox = dana.get("/inbox").text
    assert "Nothing open" in inbox


def test_the_inbox_lists_open_problems_with_filters(admin: Api, repo_with_token: dict[str, Any]) -> None:
    problem_id = _problem(admin, repo_with_token["token"])
    boss = browser_login("admin", ADMIN_PASSWORD)
    r = boss.get("/inbox")
    assert r.status_code == 200 and f"/problems/{problem_id}" in r.text and "1 open problem" in r.text
    assert f"/problems/{problem_id}" not in boss.get("/inbox?type=bug").text
    assert f"/problems/{problem_id}" in boss.get(f"/inbox?project={repo_with_token['project']['id']}").text
    overview = boss.get("/").text
    assert f"/problems/{problem_id}" in overview and "1</strong> open problem" in overview


def test_the_overview_counts_only_problems_the_inbox_lists(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """A problem recorded silently (the baseline of a first check) is open without an event: the inbox and its
    badge leave it out, so the overview's count must too."""
    project_id = uuid.UUID(repo_with_token["project"]["id"])
    db = db_session()
    try:
        problems.report(
            db,
            problems.Report(
                project_id=project_id,
                type="cve_new",
                key="cve:test:npm/left-pad",
                items=["CVE-2000-0001"],
                details={},
                silent=True,
            ),
        )
        db.commit()
    finally:
        db.close()
    boss = browser_login("admin", ADMIN_PASSWORD)
    assert "Nothing open for this filter" in boss.get(f"/inbox?project={project_id}").text
    overview = boss.get("/").text
    assert "0</strong> open problems" in overview and "1</strong> open problem" not in overview


def test_findings_are_triaged_on_the_project_page(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    make_user(admin, "dana", projects={project["id"]: "viewer"})
    dana = browser_login("dana", USER_PASSWORD)
    page = dana.get(f"/projects/{project['id']}/findings?show=all&tool=ruff").text
    assert "F401" in page and "unused import" in page
    db = db_session()
    try:
        finding = db.scalar(select(Finding).where(Finding.rule_id == "F401"))
        assert finding is not None
        finding_id = finding.id
    finally:
        db.close()
    url = f"/projects/{project['id']}/findings/{finding_id}/triage"
    r = _form(dana, url, {"status": "false_positive"})
    assert "justification" in _flash(r).lower()
    r = _form(dana, url, {"status": "false_positive", "justification": "test fixture", "back": "https://evil.example"})
    assert r.headers["location"] == f"/projects/{project['id']}/findings" and "false positive" in _flash(r)
    r = _form(dana, url, {"status": "accepted_risk", "justification": "later", "until": "2099-01-31"})
    assert "accepted risk" in _flash(r)
    assert ">Reopen</button>" in dana.get(f"/projects/{project['id']}/findings?show=all&tool=ruff").text
    r = _form(dana, url, {"status": "open"})
    assert "reopened" in _flash(r)
    db = db_session()
    try:
        assert db.get(Finding, finding_id).status == "open"  # type: ignore[union-attr]
    finally:
        db.close()


# --- admin and profile ------------------------------------------------------------------------------------------
def test_admins_manage_users_in_the_ui(admin: Api) -> None:
    boss = browser_login("admin", ADMIN_PASSWORD)
    assert "Add a user" in boss.get("/admin/users").text
    r = _form(boss, "/admin/users", {"username": "frank", "password": "short"})
    assert "12 characters" in _flash(r)
    r = _form(boss, "/admin/users", {"username": "frank", "password": "initial-pass-1234", "is_admin": "true"})
    assert "frank created" in _flash(r)
    frank = next(u for u in admin.get("/api/v1/admin/users").json() if u["username"] == "frank")
    assert frank["is_admin"] and frank["must_change_password"]
    assert "disabled" in _flash(_form(boss, f"/admin/users/{frank['id']}/update", {"change": "disable"}))
    assert "no admin any more" in _flash(_form(boss, f"/admin/users/{frank['id']}/update", {"change": "revoke_admin"}))
    r = _form(boss, f"/admin/users/{frank['id']}/password", {"password": "another-pass-1234"})
    assert "Password set" in _flash(r)
    frank = next(u for u in admin.get("/api/v1/admin/users").json() if u["username"] == "frank")
    assert frank["disabled"] and not frank["is_admin"]
    me = next(u for u in admin.get("/api/v1/admin/users").json() if u["username"] == "admin")
    assert "last enabled admin" in _flash(_form(boss, f"/admin/users/{me['id']}/update", {"change": "disable"}))


def test_tokens_are_shown_once_on_the_profile_and_the_admin_page(admin: Api) -> None:
    make_user(admin, "dana")
    dana = browser_login("dana", USER_PASSWORD)
    r = _form(dana, "/profile/tokens", {"name": "laptop", "scopes": ["read"]})
    assert r.status_code == 200 and len(re.findall(r"lfp_[A-Za-z0-9_\-]{20,}", r.text)) == 1
    raw = re.findall(r"lfp_[A-Za-z0-9_\-]{20,}", r.text)[0]
    assert Api(TestClient(create_app()), raw).get("/api/v1/whoami").json()["scopes"] == ["read"]
    page = dana.get("/profile").text
    assert raw not in page and "laptop" in page
    assert "admin: admin actions" not in page
    [tok] = Api(TestClient(create_app()), raw).get("/api/v1/tokens").json()
    assert "revoked" in _flash(_form(dana, f"/profile/tokens/{tok['id']}/revoke"))

    boss = browser_login("admin", ADMIN_PASSWORD)
    r = _form(boss, "/admin/tokens", {"name": "pi-logs"})
    assert r.status_code == 200 and len(re.findall(r"lfi_[A-Za-z0-9_\-]{20,}", r.text)) == 1
    page = boss.get("/admin/tokens").text
    assert "pi-logs" in page and not re.findall(r"lfi_[A-Za-z0-9_\-]{20,}", page)


def test_the_settings_page_is_read_only_for_environment_settings(admin: Api, env: pytest.MonkeyPatch) -> None:
    env.setenv("LEUCHTFEUER_SMTP_HOST", "mail.example.com")
    config.get_settings.cache_clear()
    boss = browser_login("admin", ADMIN_PASSWORD)
    page = boss.get("/admin/settings").text
    assert "set by LEUCHTFEUER_SMTP_HOST" in page
    assert re.search(r'name="smtp_host" value="mail.example.com"[^>]*disabled', page)
    assert 'placeholder="not set"' in page
    form = {"smtp_host": "other.example.com", "smtp_port": "2525", "smtp_password": "a-fake-password"}
    form.update(smtp_from="ci@example.com", smtp_starttls="true", notify_cooldown_hours="6", public_url="")
    r = _form(boss, "/admin/settings", form)
    assert _flash(r) == "ok:Settings saved."
    settings = admin.get("/api/v1/settings").json()
    assert settings["smtp_host"] == {"value": "mail.example.com", "source": "env", "env": "LEUCHTFEUER_SMTP_HOST"}
    assert settings["smtp_port"]["value"] == 2525 and settings["smtp_from"]["value"] == "ci@example.com"
    assert settings["smtp_password"]["set"] is True
    page = boss.get("/admin/settings").text
    assert "a-fake-password" not in page and 'placeholder="set"' in page
    assert _flash(_form(boss, "/admin/settings", form | {"smtp_password": ""})) == "ok:Nothing changed."
    r = _form(boss, "/admin/settings", form | {"smtp_password": "", "clear_smtp_password": "true"})
    assert admin.get("/api/v1/settings").json()["smtp_password"]["set"] is False
    r = _form(boss, "/admin/settings", form | {"smtp_port": "many"})
    assert "must be a number" in _flash(r)


def test_admin_pages_render(admin: Api) -> None:
    boss = browser_login("admin", ADMIN_PASSWORD)
    assert boss.get("/admin", follow_redirects=False).headers["location"] == "/admin/users"
    page = boss.get("/admin/notifications").text
    assert "/api/webhook/" in page and "trigger.json.url" in page and "{{ trigger.json.summary }}" in page
    r = _form(
        boss,
        "/subscriptions",
        {"kind": "webhook", "name": "hook", "url": "https://hooks.example.com/x", "event_types": ["bug"]},
    )
    assert "added" in _flash(r) and r.headers["location"] == "/admin/notifications"
    [sub] = admin.get("/api/v1/subscriptions").json()
    assert sub["project_id"] is None and sub["event_types"] == ["bug"]
    assert "paused" in _flash(_form(boss, f"/subscriptions/{sub['id']}/toggle"))
    r = _form(boss, "/subscriptions", {"kind": "webhook", "url": "http://127.0.0.1/x"})
    assert "not allowed" in _flash(r)
    assert "deleted" in _flash(_form(boss, f"/subscriptions/{sub['id']}/delete"))
    assert boss.get("/admin/tokens").status_code == 200
    assert boss.get("/profile").status_code == 200


def test_every_form_needs_the_csrf_token(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project_id, repo_id = repo_with_token["project"]["id"], repo_with_token["repo"]["id"]
    some = uuid.uuid4()
    boss = browser_login("admin", ADMIN_PASSWORD)
    posts = [
        "/logout",
        "/password",
        "/profile/tokens",
        f"/profile/tokens/{some}/revoke",
        "/projects/new",
        f"/projects/{project_id}/findings/{some}/triage",
        f"/projects/{project_id}/members",
        f"/projects/{project_id}/members/{some}/remove",
        f"/projects/{project_id}/services",
        f"/projects/{project_id}/gates",
        f"/projects/{project_id}/repositories/new",
        f"/repositories/{repo_id}/pipeline",
        f"/repositories/{repo_id}/ci-tokens",
        f"/repositories/{repo_id}/ci-tokens/{some}/revoke",
        f"/problems/{some}/state",
        "/subscriptions",
        f"/subscriptions/{some}/toggle",
        f"/subscriptions/{some}/delete",
        "/admin/users",
        f"/admin/users/{some}/password",
        f"/admin/users/{some}/update",
        "/admin/tokens",
        f"/admin/tokens/{some}/revoke",
        "/admin/settings",
        "/admin/settings/test-mail",
    ]
    for url in posts:
        r = boss.c.post(url, data={"csrf_token": "wrong"}, follow_redirects=False)
        assert r.status_code == 403 and "CSRF" in r.text, url
        assert "text/html" in r.headers["content-type"], url
