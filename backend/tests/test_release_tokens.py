"""One-time release tokens (``lfo_``): the problem page's release step marks a problem fixed once its fix is released
(services/release_tokens.py, ``POST /api/v1/problems/{id}/release-tokens`` and ``.../release``)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update

from app.core.db import utcnow
from app.models import ApiToken, AuditEvent, Event, Problem
from app.services import prompts
from app.workers.jobs import HANDLERS
from tests.conftest import (
    USER_PASSWORD,
    Api,
    add_repository,
    browser_login,
    db_session,
    make_user,
    user_token,
)
from tests.sarif_factory import result, upload
from tests.test_scans import SHA1, SHA2, baseline_runs, post_scan

SQLI = result("opengrep", "python.sql-injection", "app/db.py", 4, "sql concat", level="error")


def _problem_of(admin: Api, token: str, repo_id: str) -> uuid.UUID:
    """A gate_failed problem of the repository (a new SQL injection on a branch)."""
    post_scan(admin, token, upload(SHA1, runs=baseline_runs()))
    runs = baseline_runs()
    runs[1]["sarif"]["runs"][0]["results"] = [*runs[1]["sarif"]["runs"][0]["results"], SQLI]
    body = upload(SHA2, branch="feature/x", target_branch="main", merge_base_sha=SHA1, runs=runs)
    r = admin.c.post("/api/v1/ci/scans", json=body, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 202 and r.json()["events"], r.text
    with db_session() as db:
        problem_id = db.scalar(select(Problem.id).where(Problem.repository_id == uuid.UUID(repo_id)))
        assert problem_id is not None
        return problem_id


def _problem(admin: Api, setup: dict[str, Any]) -> uuid.UUID:
    return _problem_of(admin, setup["token"], setup["repo"]["id"])


def _issue(client: Api, problem_id: uuid.UUID) -> str:
    r = client.post(f"/api/v1/problems/{problem_id}/release-tokens")
    assert r.status_code == 201, r.text
    return str(r.json()["token"])


def _release(api: Api, problem_id: uuid.UUID | str, token: str, reason: str | None = None) -> Any:
    body = {"reason": reason} if reason is not None else {}
    return api.c.post(f"/api/v1/problems/{problem_id}/release", json=body, headers={"Authorization": f"Bearer {token}"})


def _state(problem_id: uuid.UUID) -> tuple[str, str | None, str | None]:
    with db_session() as db:
        p = db.get(Problem, problem_id)
        assert p is not None
        return p.state, p.resolution, p.resolved_by


def test_a_viewer_gets_a_release_token_for_an_open_problem(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    problem_id = _problem(admin, repo_with_token)
    dana = make_user(admin, "dana", projects={project["id"]: "viewer"})
    erin = make_user(admin, "erin")
    as_dana = admin.as_token(user_token(admin, dana["id"]))
    as_erin = admin.as_token(user_token(admin, erin["id"]))
    reader = admin.as_token(user_token(admin, dana["id"], name="reader", scopes=["read"]))

    r = as_dana.post(f"/api/v1/problems/{problem_id}/release-tokens")
    assert r.status_code == 201, r.text
    out = r.json()
    raw = out["token"]
    assert raw.startswith("lfo_") and out["problem_id"] == str(problem_id)
    assert out["url"].endswith(f"/api/v1/problems/{problem_id}/release")
    assert as_erin.post(f"/api/v1/problems/{problem_id}/release-tokens").status_code == 404
    assert as_dana.post(f"/api/v1/problems/{uuid.uuid4()}/release-tokens").status_code == 404
    r = reader.post(f"/api/v1/problems/{problem_id}/release-tokens")
    assert r.status_code == 403 and r.json()["code"] == "insufficient_scope"

    with db_session() as db:
        tok = db.scalar(select(ApiToken).where(ApiToken.kind == "release"))
        assert tok is not None
        assert tok.problem_id == problem_id and tok.token_hash != raw and raw not in tok.prefix + tok.name
        assert tok.name == f"release:{str(problem_id)[:8]}" and tok.user_id == uuid.UUID(dana["id"])
        assert tok.expires_at is not None
        assert timedelta(days=13, hours=23) < tok.expires_at - utcnow() <= timedelta(days=14)
        created = db.scalar(
            select(AuditEvent).where(AuditEvent.action == "token.created", AuditEvent.object_id == str(tok.id))
        )
        assert created is not None and created.after["kind"] == "release"
        assert all(raw not in str(a.after) + str(a.before) for a in db.scalars(select(AuditEvent)))

    # Never listed with the other tokens.
    listed = admin.get("/api/v1/admin/tokens", params={"include_revoked": True}).json()
    assert listed and all(t["kind"] != "release" and not t["name"].startswith("release:") for t in listed)
    assert all(t["kind"] == "personal" for t in as_dana.get("/api/v1/tokens").json())


def test_a_release_token_works_only_on_its_own_endpoint(admin: Api, repo_with_token: dict[str, Any]) -> None:
    problem_id = _problem(admin, repo_with_token)
    raw = _issue(admin, problem_id)
    as_release = admin.as_token(raw)
    for url in (f"/api/v1/problems/{problem_id}", "/api/v1/events", "/api/v1/whoami", "/api/v1/projects"):
        r = as_release.get(url)
        assert r.status_code == 401 and r.json()["code"] == "invalid_token", url
    r = as_release.post(f"/api/v1/problems/{problem_id}/state", json={"state": "fixed"})
    assert r.status_code == 401
    assert as_release.post("/api/v1/ci/scans", json={}).status_code == 401
    assert as_release.post("/v1/logs", json={}).status_code == 401
    assert _state(problem_id)[0] == "open"
    # Still unused: it works on its endpoint.
    assert _release(admin, problem_id, raw).status_code == 200


def test_wrong_used_expired_or_foreign_tokens_are_refused(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    problem_id = _problem(admin, repo_with_token)
    other_repo = add_repository(admin, project["id"], "group/other")
    other_ci = admin.post(f"/api/v1/repositories/{other_repo['id']}/ci-tokens", json={"name": "ci"}).json()["token"]
    other_problem = _problem_of(admin, other_ci, other_repo["id"])
    personal = user_token(admin, make_user(admin, "dana", projects={project["id"]: "maintainer"})["id"])

    raw = _issue(admin, problem_id)
    refused = [
        _release(admin, problem_id, "lfo_" + "x" * 43),  # unknown
        _release(admin, problem_id, personal),  # another kind of token
        _release(admin, other_problem, raw),  # another problem
        _release(admin, uuid.uuid4(), raw),  # no such problem
        admin.c.post(f"/api/v1/problems/{problem_id}/release", json={}),  # no token
    ]
    for r in refused:
        assert r.status_code == 401 and r.json()["code"] == "invalid_token", r.text
    # A session (and its CSRF token) does not count either.
    browser = browser_login("dana", USER_PASSWORD)
    assert browser.post(f"/api/v1/problems/{problem_id}/release", json={}).status_code == 401

    expired = _issue(admin, problem_id)
    with db_session() as db:
        db.execute(
            update(ApiToken)
            .where(ApiToken.prefix == expired[:12], ApiToken.kind == "release")
            .values(expires_at=utcnow() - timedelta(seconds=1))
        )
        db.commit()
    assert _release(admin, problem_id, expired).status_code == 401
    assert _state(problem_id)[0] == "open" and _state(other_problem)[0] == "open"

    assert _release(admin, problem_id, raw).status_code == 200
    r = _release(admin, problem_id, raw)  # used
    assert r.status_code == 401 and r.json()["code"] == "invalid_token"


def test_the_release_marks_the_problem_fixed_and_audits_it(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    problem_id = _problem(admin, repo_with_token)
    dana = make_user(admin, "dana", projects={project["id"]: "viewer"})
    raw = _issue(admin.as_token(user_token(admin, dana["id"], name="laptop")), problem_id)

    r = _release(admin, problem_id, raw, reason="  released   v1.4.2 ")
    assert r.status_code == 200, r.text
    assert r.json() == {"problem_id": str(problem_id), "state": "fixed", "resolution": "released v1.4.2"}
    state, resolution, by = _state(problem_id)
    assert (state, resolution) == ("fixed", "released v1.4.2") and by == "release token of laptop (dana)"
    with db_session() as db:
        tok = db.scalar(select(ApiToken).where(ApiToken.kind == "release"))
        assert tok is not None and tok.revoked_at is not None and tok.last_used_at is not None
        change = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "problem.state_changed", AuditEvent.object_id == str(problem_id)
            )
        )
        assert change is not None and change.token_name == "release token of laptop (dana)"
        assert change.before["state"] == "open" and change.after["state"] == "fixed"
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "token.used")) is not None
        assert all(raw not in str(a.after) + str(a.before) for a in db.scalars(select(AuditEvent)))

    # Fixed now: no new token for it.
    r = admin.post(f"/api/v1/problems/{problem_id}/release-tokens")
    assert r.status_code == 409 and r.json()["code"] == "problem_closed"


def test_a_problem_closed_first_stays_as_it_is(admin: Api, repo_with_token: dict[str, Any]) -> None:
    problem_id = _problem(admin, repo_with_token)
    raw = _issue(admin, problem_id)
    assert (
        admin.post(f"/api/v1/problems/{problem_id}/state", json={"state": "dismissed", "reason": "noise"}).status_code
        == 200
    )
    r = _release(admin, problem_id, raw)
    assert r.status_code == 200 and r.json()["state"] == "dismissed" and r.json()["resolution"] == "noise"
    assert _state(problem_id)[:2] == ("dismissed", "noise")
    assert _release(admin, problem_id, raw).status_code == 401  # used up all the same
    with db_session() as db:
        assert (
            db.scalar(
                select(AuditEvent).where(
                    AuditEvent.token_name.startswith("release token"), AuditEvent.action == "problem.state_changed"
                )
            )
            is None
        )


def test_retention_deletes_release_tokens_a_month_after_they_expired(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    problem_id = _problem(admin, repo_with_token)
    old, recent = _issue(admin, problem_id), _issue(admin, problem_id)
    with db_session() as db:
        db.execute(update(ApiToken).where(ApiToken.prefix == old[:12]).values(expires_at=utcnow() - timedelta(days=31)))
        db.execute(
            update(ApiToken).where(ApiToken.prefix == recent[:12]).values(expires_at=utcnow() - timedelta(days=1))
        )
        db.commit()
    with db_session() as db:
        out = HANDLERS["retention"](db, {})
        db.commit()
    assert out is not None and out["release_tokens_deleted"] == 1
    with db_session() as db:
        left = list(db.scalars(select(ApiToken.prefix).where(ApiToken.kind == "release")))
    assert left == [recent[:12]]
    assert admin.get("/api/v1/admin/tokens").status_code == 200  # personal and CI tokens untouched


def test_the_release_section_is_added_before_the_footer() -> None:
    problem_id = uuid.uuid4()
    section = prompts.release_section("https://lf.example.com/", problem_id)
    assert section.startswith("## After the release")
    assert f'"https://lf.example.com/api/v1/problems/{problem_id}/release"' in section
    assert section.count(prompts.TOKEN_PLACEHOLDER) == 2
    assert (
        f"leuchtfeuer event fixed https://lf.example.com/problems/{problem_id} --token <one-time-token>"
        ' --reason "released <version or commit>"' in section
    )
    assert "14 days" in section and "works once" in section
    footer = "_Event 12345678 · `leuchtfeuer prompt 12345678` prints this again._"
    prompt = f"# Title\n\nProject **p**.\n\n## Done when\n\nGreen.\n\n{footer}\n"
    out = prompts.with_release(prompt, section)
    assert out.index("## Done when") < out.index("## After the release") < out.index("_Event 12345678")
    assert out.endswith("prints this again._\n") and "\n\n\n" not in out


# --- web UI ----------------------------------------------------------------------------------------------------
def test_the_problem_page_offers_the_release_step_while_open(admin: Api, repo_with_token: dict[str, Any]) -> None:
    project = repo_with_token["project"]
    problem_id = _problem(admin, repo_with_token)
    make_user(admin, "dana", projects={project["id"]: "viewer"})
    make_user(admin, "erin")
    dana, erin = browser_login("dana", USER_PASSWORD), browser_login("erin", USER_PASSWORD)
    with db_session() as db:
        problem = db.get(Problem, problem_id)
        assert problem is not None
        stored = db.get(Event, problem.last_event_id)
        assert stored is not None
        stored_prompt = stored.prompt
    assert "After the release" not in stored_prompt and prompts.TOKEN_PLACEHOLDER not in stored_prompt

    page = dana.get(f"/problems/{problem_id}").text
    assert 'data-release-for="prompt"' in page and " checked " in page
    assert f'data-release-url="/problems/{problem_id}/release-token"' in page
    assert f'data-csrf="{dana.csrf}"' in page
    assert "## After the release" in page and "&lt;one-time-token&gt;" in page
    assert '<template id="prompt-plain">' in page
    # The stored prompt is unchanged (API, webhooks, e-mail, the CLI).
    detail = admin.get(f"/api/v1/problems/{problem_id}").json()
    assert detail["prompt"] == stored_prompt and "After the release" not in detail["prompt"]

    # The script's request: the session's CSRF token in the header.
    url = f"/problems/{problem_id}/release-token"
    assert dana.c.post(url).status_code == 403  # no CSRF token
    r = dana.post(url)
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.json()["token"].startswith("lfo_") and r.json()["expires_at"]
    r = erin.post(url)
    assert r.status_code == 404 and r.json()["code"] == "not_found"

    assert _release(admin, problem_id, dana.post(url).json()["token"]).status_code == 200
    page = dana.get(f"/problems/{problem_id}").text
    assert "data-release-for" not in page and "After the release" not in page
    r = dana.post(url)
    assert r.status_code == 409 and r.json()["code"] == "problem_closed"
