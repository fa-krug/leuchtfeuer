"""The project and repository pages: pasted repository URLs, the setup page's hints, the project's settings tab, the
findings list's links, filters and triage."""

from __future__ import annotations

import re
from typing import Any

import pytest
from pydantic import ValidationError

from app.api.schemas import RepositoryIn, split_repository_url
from tests.conftest import ADMIN_PASSWORD, USER_PASSWORD, Api, Browser, browser_login, make_user
from tests.sarif_factory import upload
from tests.test_scans import SHA1, SHA2, baseline_runs, post_scan


def _project(admin: Api, name: str) -> dict[str, Any]:
    r = admin.post("/api/v1/projects", json={"name": name})
    assert r.status_code == 201, r.text
    return dict(r.json())


def _form(b: Browser, url: str, data: dict[str, Any] | None = None) -> Any:
    return b.c.post(url, data={**(data or {}), "csrf_token": b.csrf}, follow_redirects=False)


def _flash(response: Any) -> str:
    from urllib.parse import unquote

    match = re.search(r"lf_flash=([^;]*)", response.headers.get("set-cookie", ""))
    return unquote(unquote(match.group(1))).strip('"') if match else ""


# --- repository paths -------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "provider", "path", "url"),
    [
        ("https://github.com/acme/shop", "github", "acme/shop", "https://github.com/acme/shop"),
        ("https://github.com/acme/shop/", "github", "acme/shop", "https://github.com/acme/shop"),
        ("https://github.com/acme/shop/tree/main/src", "github", "acme/shop", "https://github.com/acme/shop"),
        ("git@github.com:acme/shop.git", "github", "acme/shop", "https://github.com/acme/shop"),
        (
            "https://gitlab.example.com/group/sub/proj.git",
            "gitlab",
            "group/sub/proj",
            "https://gitlab.example.com/group/sub/proj",
        ),
        (
            "https://user:secret@gitlab.example.com:8443/group/proj/-/tree/main",
            "gitlab",
            "group/proj",
            "https://gitlab.example.com:8443/group/proj",
        ),
        (
            "ssh://git@gitlab.example.com:2222/group/proj.git",
            "gitlab",
            "group/proj",
            "https://gitlab.example.com/group/proj",
        ),
        ("/group/proj/", "gitlab", "group/proj", ""),
        # the host's provider decides before the form's: github.com cuts to owner/repo, a GitLab host keeps subgroups
        ("https://github.com/acme/app/tree/main", "gitlab", "acme/app", "https://github.com/acme/app"),
        (
            "https://gitlab.corp/group/sub/project",
            "github",
            "group/sub/project",
            "https://gitlab.corp/group/sub/project",
        ),
        ("https://gitlab.com/group/sub/project", "github", "group/sub/project", "https://gitlab.com/group/sub/project"),
        (
            "https://git.corp/group/sub/project/-/tree/main",
            "github",
            "group/sub/project",
            "https://git.corp/group/sub/project",
        ),
        ("https://github.corp/acme/app/pulls", "github", "acme/app", "https://github.corp/acme/app"),
        ("https://git.corp/group/sub/project", "gitlab", "group/sub/project", "https://git.corp/group/sub/project"),
        (
            "git@gitlab.corp:group/sub/my.project.git",
            "github",
            "group/sub/my.project",
            "https://gitlab.corp/group/sub/my.project",
        ),
        ("git@github.com:acme/my.app.git", "gitlab", "acme/my.app", "https://github.com/acme/my.app"),
        (
            "ssh://git@gitlab.corp:2222/group/sub/proj.git",
            "github",
            "group/sub/proj",
            "https://gitlab.corp/group/sub/proj",
        ),
        # IPv6 hosts keep their brackets
        ("https://[::1]:8443/group/proj", "gitlab", "group/proj", "https://[::1]:8443/group/proj"),
        ("http://[FD00::5]/group/sub/proj.git", "gitlab", "group/sub/proj", "http://[fd00::5]/group/sub/proj"),
    ],
)
def test_a_pasted_repository_url_becomes_path_and_web_url(raw: str, provider: str, path: str, url: str) -> None:
    assert split_repository_url(raw, provider)[1:] == (path, url)


def test_the_repository_model_normalizes_and_rejects() -> None:
    r = RepositoryIn(path="https://github.com/acme/shop.git", provider="gitlab")
    assert (r.path, r.url, r.provider) == ("acme/shop", "https://github.com/acme/shop", "github")
    r = RepositoryIn(path="acme/shop", provider="github", url="https://github.example.com/acme/shop/")
    assert r.url == "https://github.example.com/acme/shop"
    r = RepositoryIn(path="group/app")
    assert (r.path, r.url) == ("group/app", None)
    r = RepositoryIn(path="https://github.com/acme/app/tree/main", provider="gitlab")
    assert (r.path, r.url, r.provider) == ("acme/app", "https://github.com/acme/app", "github")
    r = RepositoryIn(path="https://gitlab.corp/group/sub/project", provider="github")
    assert (r.path, r.url, r.provider) == ("group/sub/project", "https://gitlab.corp/group/sub/project", "github")
    r = RepositoryIn(path="https://gitlab.com/group/sub/project", provider="github")
    assert (r.path, r.provider) == ("group/sub/project", "gitlab")
    r = RepositoryIn(path="https://[::1]:8443/group/proj")
    assert (r.path, r.url) == ("group/proj", "https://[::1]:8443/group/proj")
    r = RepositoryIn(path="group/proj", url="https://[::1]:8443/group/proj/")
    assert r.url == "https://[::1]:8443/group/proj"
    for bad in ("acme shop", "ftp://host/acme/shop", "a/../b", "javascript:alert(1)"):
        with pytest.raises(ValidationError):
            RepositoryIn(path=bad)
    with pytest.raises(ValidationError, match="Web URL"):
        RepositoryIn(path="acme/shop", url="javascript:alert(1)")


def test_the_api_and_the_form_store_the_path_of_a_pasted_url(admin: Api) -> None:
    shop = _project(admin, "Shop")
    r = admin.post(
        f"/api/v1/projects/{shop['id']}/repositories",
        json={"path": "git@gitlab.example.com:group/sub/proj.git", "provider": "gitlab"},
    )
    assert r.status_code == 201, r.text
    assert (r.json()["path"], r.json()["url"]) == ("group/sub/proj", "https://gitlab.example.com/group/sub/proj")
    r = admin.post(f"/api/v1/projects/{shop['id']}/repositories", json={"path": "acme shop"})
    assert r.status_code == 422 and "owner/repo" in r.text

    boss = browser_login("admin", ADMIN_PASSWORD)
    r = _form(
        boss,
        f"/projects/{shop['id']}/repositories/new",
        {"provider": "github", "path": " https://github.com/acme/shop/ ", "default_branch": "main"},
    )
    assert r.status_code == 200, r.text
    assert "gh secret set LEUCHTFEUER_TOKEN --repo acme/shop\n" in r.text
    assert "https://github.com/acme/shop</a>" not in r.text  # the breadcrumb names the path
    assert '">acme/shop</a></p>' in r.text
    repos = {x["path"]: x for x in admin.get(f"/api/v1/projects/{shop['id']}/repositories").json()}
    assert repos["acme/shop"]["url"] == "https://github.com/acme/shop"
    r = _form(boss, f"/projects/{shop['id']}/repositories/new", {"provider": "github", "path": "acme shop"})
    assert r.status_code == 422 and "owner/repo or group/sub/project" in r.text


# --- the setup page -----------------------------------------------------------------------------------------------
def test_the_setup_page_warns_about_the_server_url_and_avoids_a_second_token(admin: Api) -> None:
    shop = _project(admin, "My Shop")
    boss = browser_login("admin", ADMIN_PASSWORD)
    r = _form(
        boss,
        f"/projects/{shop['id']}/repositories/new",
        {"provider": "gitlab", "path": "https://gitlab.example.com/group/shop", "default_branch": "develop"},
    )
    assert r.status_code == 200, r.text
    page = r.text
    assert "No public URL is configured" in page and "plain http" in page
    # The agent skill: one block for both paths, with its note.
    assert page.count('id="file-claude-skills-leuchtfeuer-SKILL-md"') == 1
    assert 'id="file-agents-skills-leuchtfeuer-SKILL-md"' not in page
    assert "Agent skill: tells coding agents" in page
    assert "Commit the same file as .agents/skills/leuchtfeuer/SKILL.md too." in page
    assert "LEUCHTFEUER_PUBLIC_URL" in page and 'href="/admin/settings"' in page
    assert "leuchtfeuer init --project &#39;My Shop&#39; --no-token" in page
    assert "LEUCHTFEUER_GITLAB_TOKEN" in page and "read_api" in page
    assert re.search(
        r"glab schedule create --description &#39;Leuchtfeuer daily checks&#39; --cron &#39;\d+ \d \* \* \*&#39; "
        r"--cronTimeZone UTC --ref develop --variable LEUCHTFEUER_TRIGGER:schedule "
        r"--repo https://gitlab.example.com/group/shop",
        page,
    )

    assert admin.patch("/api/v1/settings", json={"public_url": "https://lf.example.com"}).status_code == 200
    [repo] = admin.get(f"/api/v1/projects/{shop['id']}/repositories").json()
    page = _form(boss, f"/repositories/{repo['id']}/pipeline").text
    assert "lf.example.com is a reserved example domain" in page and "No public URL" not in page
    assert "--no-token" in page and "regenerated files" in page

    assert admin.patch("/api/v1/settings", json={"public_url": "http://192.168.1.20:8080"}).status_code == 200
    page = _form(boss, f"/repositories/{repo['id']}/pipeline").text
    assert "192.168.1.20 is a private address" in page and "plain http" in page

    assert admin.patch("/api/v1/settings", json={"public_url": "https://leuchtfeuer.acme.dev"}).status_code == 200
    page = _form(boss, f"/repositories/{repo['id']}/pipeline").text
    assert "server-warning" not in page


def test_the_add_repository_page_leads_with_the_cli_and_names_languages(admin: Api) -> None:
    shop = _project(admin, "Shop")
    boss = browser_login("admin", ADMIN_PASSWORD)
    page = boss.get(f"/projects/{shop['id']}/repositories/new").text
    assert page.index("leuchtfeuer init --project Shop") < page.index(
        f'action="/projects/{shop["id"]}/repositories/new"'
    )
    assert re.search(r'value="objective-c"\s*>\s*Objective-C', page)
    assert re.search(r'value="typescript"\s*>\s*TypeScript', page) and re.search(r'value="css"\s*>\s*CSS', page)
    r = _form(
        boss,
        f"/projects/{shop['id']}/repositories/new",
        {"provider": "github", "path": "acme/web", "languages": ["typescript", "objective-c"]},
    )
    assert r.status_code == 200
    [repo] = admin.get(f"/api/v1/projects/{shop['id']}/repositories").json()
    assert set(repo["languages"]) == {"typescript", "objective-c"}


# --- the project page and its settings --------------------------------------------------------------------------
def test_a_project_without_repositories_leads_with_adding_one(admin: Api) -> None:
    shop = _project(admin, "Shop")
    make_user(admin, "dana", projects={shop["id"]: "viewer"})
    boss, dana = browser_login("admin", ADMIN_PASSWORD), browser_login("dana", USER_PASSWORD)
    page = boss.get(f"/projects/{shop['id']}").text
    assert "No repository yet" in page and 'class="empty-state project-start"' in page
    assert 'id="findings"' not in page and "Open problems" not in page and 'name="severity"' not in page
    assert f'href="/projects/{shop["id"]}/settings"' in page
    page = dana.get(f"/projects/{shop['id']}").text
    assert "No repository yet" in page and "Add a repository" not in page


def test_the_settings_tab_holds_members_logs_subscriptions_and_gates(admin: Api) -> None:
    shop = _project(admin, "Shop")
    make_user(admin, "dana", projects={shop["id"]: "maintainer"})
    make_user(admin, "erin")
    make_user(admin, "fred", projects={shop["id"]: "viewer"})
    boss = browser_login("admin", ADMIN_PASSWORD)
    dana, fred = browser_login("dana", USER_PASSWORD), browser_login("fred", USER_PASSWORD)

    overview = dana.get(f"/projects/{shop['id']}").text
    assert 'id="members"' not in overview and 'id="gates"' not in overview and 'action="/subscriptions"' not in overview
    page = dana.get(f"/projects/{shop['id']}/settings").text
    assert 'aria-current="page">Settings</a>' in page
    for anchor in ('id="members"', 'id="logs"', 'id="subscriptions"', 'id="gates"', 'action="/subscriptions"'):
        assert anchor in page, anchor
    # only admins get the list of user names
    assert "<datalist" not in page and ">erin<" not in page
    admin_page = boss.get(f"/projects/{shop['id']}/settings").text
    assert '<datalist id="mb-users">' in admin_page and '<option value="erin">' in admin_page
    # viewers read it
    page = fred.get(f"/projects/{shop['id']}/settings").text
    assert 'id="gates"' in page and 'action="/subscriptions"' not in page and 'name="username"' not in page

    # the forms answer with the settings tab
    r = _form(dana, f"/projects/{shop['id']}/members", {"username": "erin", "role": "viewer"})
    assert r.headers["location"] == f"/projects/{shop['id']}/settings#members" and "erin is a viewer" in _flash(r)
    r = _form(dana, f"/projects/{shop['id']}/services", {"services": "shop/*"})
    assert r.headers["location"] == f"/projects/{shop['id']}/settings#logs"
    r = _form(dana, f"/projects/{shop['id']}/gates", {"enabled": ["no_secrets"]})
    assert r.headers["location"] == f"/projects/{shop['id']}/settings#gates" and "Gates saved" in _flash(r)
    erin_id = next(u["id"] for u in admin.get("/api/v1/admin/users").json() if u["username"] == "erin")
    r = _form(dana, f"/projects/{shop['id']}/members/{erin_id}/remove")
    assert r.headers["location"] == f"/projects/{shop['id']}/settings#members"
    assert fred.get(f"/projects/{shop['id']}/settings").status_code == 200
    assert browser_login("erin", USER_PASSWORD).get(f"/projects/{shop['id']}/settings").status_code == 404


def test_a_repository_without_scans_says_so_once_and_repeats_the_setup(admin: Api) -> None:
    shop = _project(admin, "Shop")
    boss = browser_login("admin", ADMIN_PASSWORD)
    r = admin.post(f"/api/v1/projects/{shop['id']}/repositories", json={"path": "acme/shop", "provider": "github"})
    repo = r.json()
    page = boss.get(f"/projects/{shop['id']}").text
    assert page.count("Waiting for the first scan") == 1 and "No scan yet" not in page
    assert f'href="/repositories/{repo["id"]}#setup"' in page
    page = boss.get(f"/repositories/{repo['id']}").text
    assert 'id="setup"' in page and 'href="#regenerate"' in page and 'href="#tokens"' in page
    assert "gh secret set LEUCHTFEUER_TOKEN --repo acme/shop" in page
    assert "gh variable set LEUCHTFEUER_URL --body http://testserver --repo acme/shop" in page
    assert "No public URL is configured" in page


# --- findings -----------------------------------------------------------------------------------------------------
def test_findings_link_to_the_code_filter_and_show_their_range(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    other = admin.post(
        f"/api/v1/projects/{project['id']}/repositories",
        json={"path": "acme/other", "provider": "github", "url": "https://github.com/acme/other"},
    ).json()
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    dana_id = make_user(admin, "dana", projects={project["id"]: "viewer"})["id"]
    assert dana_id
    dana = browser_login("dana", USER_PASSWORD)
    base = f"/projects/{project['id']}"
    findings = f"{base}/findings"

    page = dana.get(f"{findings}?show=all").text
    # group/app is on gitlab.example.com (the fixture's URL): links at the commit the finding was seen at
    assert f'href="https://gitlab.example.com/group/app/-/blob/{SHA1}/app/a.py#L3" rel="noopener noreferrer"' in page
    assert "1\u20133 of 3" in page
    assert 'name="q"' in page and 'name="repository"' in page and 'name="status"' in page
    assert f'<option value="{other["id"]}"' in page

    page = dana.get(f"{findings}?show=all&q=eval").text
    assert "eval is dangerous" in page and "unused import" not in page and "1\u20131 of 1" in page
    page = dana.get(f"{findings}?show=all&repository={other['id']}").text
    assert "No findings match" in page
    page = dana.get(f"{findings}?show=all&repository={repo_with_token['repo']['id']}").text
    assert "unused import" in page
    page = dana.get(f"{findings}?show=all&repository=not-a-uuid&status=bogus").text
    assert "unused import" in page

    finding_id = re.search(r"/findings/([0-9a-f-]{36})/triage", page)
    assert finding_id is not None
    url = f"{base}/findings/{finding_id.group(1)}/triage"
    r = _form(dana, url, {"status": "accepted_risk", "justification": "later"})
    assert "expiry date" in _flash(r)
    r = _form(dana, url, {"status": "wont_fix", "justification": "legacy code"})
    assert "won't fix" in _flash(r) or "wont fix" in _flash(r)
    assert "triage-until" in page and "triage-form" in page
    triaged = dana.get(f"{findings}?show=all&status=triaged").text
    assert triaged.count('class="finding"') == 1 and ">Reopen</button>" in triaged
    opened = dana.get(f"{findings}?show=all&status=open").text
    assert opened.count('class="finding"') == 2


def test_the_findings_pager_shows_the_range(admin: Api, repo_with_token: dict[str, Any]) -> None:
    from tests.sarif_factory import result, run

    many = [result("ruff", "E501", f"app/m{i}.py", 1, f"long line {i}") for i in range(55)]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=[run("ruff", "lint", many)]))
    boss = browser_login("admin", ADMIN_PASSWORD)
    base = f"/projects/{repo_with_token['project']['id']}/findings?show=all"
    assert "1\u201350 of 55" in boss.get(base).text
    page = boss.get(base + "&page=2").text
    assert "51\u201355 of 55" in page and ">Previous</a>" in page and ">Next</a>" not in page
    # links from before the findings tab still work
    r = boss.get(f"/projects/{repo_with_token['project']['id']}?show=all&page=2", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == base + "&page=2"


def test_the_project_is_split_into_overview_problems_findings_and_settings(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    from tests.sarif_factory import result, run

    project = repo_with_token["project"]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs()))
    exec_call = result("opengrep", "python.exec", "app/c.py", 4, "exec is dangerous", level="error")
    fresh = run("opengrep", "sast", [exec_call])
    post_scan(admin, repo_with_token["token"], upload(SHA2, runs=[*baseline_runs(), fresh]))
    make_user(admin, "dana", projects={project["id"]: "viewer"})
    dana = browser_login("dana", USER_PASSWORD)
    base = f"/projects/{project['id']}"

    overview = dana.get(base).text
    assert 'aria-current="page">Overview</a>' in overview
    for tab in ("problems", "findings", "settings"):
        assert f'href="{base}/{tab}"' in overview, tab
    # the overview counts new findings by severity and lists none of them
    assert 'class="sev-counts"' in overview and f'href="{base}/findings?severity=' in overview
    assert 'class="finding"' not in overview and 'name="severity"' not in overview

    page = dana.get(f"{base}/findings").text
    assert 'aria-current="page">Findings</a>' in page and 'name="severity"' in page and "Open problems" not in page
    page = dana.get(f"{base}/problems").text
    assert 'aria-current="page">Problems</a>' in page and f'href="/inbox?project={project["id"]}"' in page
    assert 'name="severity"' not in page
    assert browser_login("admin", ADMIN_PASSWORD).get(f"{base}/problems?page=0").status_code == 422
    make_user(admin, "erin")
    erin = browser_login("erin", USER_PASSWORD)
    for tab in ("problems", "findings"):
        assert erin.get(f"{base}/{tab}").status_code == 404, tab
