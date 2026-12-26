"""Dependency holds: the API (access, create-or-replace, audit), the CI config, how the dependency check treats held
packages (no events, expired holds, older CLIs), the repository page and the version comparison."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.core.db import utcnow
from app.models import DependencyHold
from app.services import depholds, prompts
from tests.conftest import USER_PASSWORD, Api, browser_login, db_session, make_user, user_token
from tests.test_web_projects import _flash, _form


def _ci(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _pkg(name: str, latest: str = "2.0.0", current: str = "1.0.0", ecosystem: str = "npm") -> dict[str, str]:
    return {"ecosystem": ecosystem, "name": name, "current": current, "latest": latest, "manifest": "package.json"}


def _hold(api: Api, repo_id: str, **body: Any) -> Any:
    return api.post(f"/api/v1/repositories/{repo_id}/dependency-holds", json={"ecosystem": "npm", **body})


def _report(admin: Api, token: str, packages: list[dict[str, str]], held: list[dict[str, str]] | None = None) -> Any:
    body: dict[str, Any] = {"packages": packages}
    if held is not None:
        body["held"] = held
    r = admin.c.post("/api/v1/ci/dependencies", json=body, headers=_ci(token))
    assert r.status_code == 200, r.text
    return r.json()


def _problem(admin: Api) -> dict[str, Any] | None:
    events = admin.get("/api/v1/events", params={"type": "dependencies_outdated", "state": "all"}).json()["items"]
    return admin.get(f"/api/v1/events/{events[0]['id']}").json() if events else None


def _expire(hold_id: str) -> None:
    db = db_session()
    try:
        db.execute(
            update(DependencyHold)
            .where(DependencyHold.id == uuid.UUID(hold_id))
            .values(expires_at=utcnow() - timedelta(days=1))
        )
        db.commit()
    finally:
        db.close()


# --- versions -------------------------------------------------------------------------------------------------
def test_versions_compare_numerically_with_missing_parts_as_zero() -> None:
    assert depholds.compare_versions("7", "7.0.0") == 0
    assert depholds.compare_versions("v7.0", "7") == 0
    assert depholds.compare_versions("6.9.9", "7") == -1
    assert depholds.compare_versions("7.0.1", "7") == 1
    assert depholds.compare_versions("10.0", "9.99") == 1
    assert depholds.reaches("7.0.0", "7") and depholds.reaches("7.0.1", "7") and not depholds.reaches("6.9.9", "7")
    assert depholds.reaches("v31.0.0", "31") and not depholds.reaches("30.2.1", "v31")
    assert depholds.version_key("7.0.0-rc.1") == (7,)
    assert depholds.version_key("latest") is None and not depholds.reaches("latest", "7")


def test_pypi_names_are_normalized() -> None:
    assert depholds.normalize_name("pypi", "Foo.Bar__baz") == "foo-bar-baz"
    assert depholds.normalize_name("npm", "@Scope/Pkg") == "@Scope/Pkg"
    assert depholds.normalize_name("go", "github.com/A/b") == "github.com/A/b"


# --- API ------------------------------------------------------------------------------------------------------
@pytest.fixture
def people(admin: Api, client: TestClient, repo_with_token: dict[str, Any]) -> dict[str, Api]:
    pid = repo_with_token["project"]["id"]
    viewer = make_user(admin, "vera", projects={pid: "viewer"})
    maintainer = make_user(admin, "max", projects={pid: "maintainer"})
    outsider = make_user(admin, "otto")
    return {
        "viewer": Api(client, user_token(admin, viewer["id"])),
        "maintainer": Api(client, user_token(admin, maintainer["id"]), actor="max"),
        "outsider": Api(client, user_token(admin, outsider["id"])),
    }


def test_holds_crud_access_and_audit(admin: Api, repo_with_token: dict[str, Any], people: dict[str, Api]) -> None:
    repo_id = repo_with_token["repo"]["id"]
    maintainer, viewer, outsider = people["maintainer"], people["viewer"], people["outsider"]

    r = _hold(maintainer, repo_id, name="typescript", below="7", reason="ESLint's TS plugin refuses TS 7")
    assert r.status_code == 200, r.text
    hold = r.json()
    assert hold["name"] == "typescript" and hold["below"] == "7" and hold["active"] is True
    assert hold["expires_at"] is None and hold["created_by"]
    assert hold["current"] is None and hold["latest"] is None and hold["checked_at"] is None

    # viewers list, cannot write; outsiders see nothing
    assert [h["id"] for h in viewer.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()] == [hold["id"]]
    assert _hold(viewer, repo_id, name="jsdom", reason="x").status_code == 403
    assert viewer.patch(f"/api/v1/dependency-holds/{hold['id']}", json={"reason": "y"}).status_code == 403
    assert viewer.delete(f"/api/v1/dependency-holds/{hold['id']}").status_code == 403
    assert outsider.get(f"/api/v1/repositories/{repo_id}/dependency-holds").status_code == 404
    assert outsider.patch(f"/api/v1/dependency-holds/{hold['id']}", json={"reason": "y"}).status_code == 404
    assert outsider.delete(f"/api/v1/dependency-holds/{hold['id']}").status_code == 404
    assert maintainer.delete(f"/api/v1/dependency-holds/{uuid.uuid4()}").status_code == 404
    # a CI token cannot manage holds
    assert _hold(admin.as_token(repo_with_token["token"]), repo_id, name="a", reason="b").status_code in (401, 403)

    # create-or-replace: the same package again changes the hold
    until = (utcnow() + timedelta(days=30)).isoformat()
    r = _hold(maintainer, repo_id, name="typescript", reason="still blocked", expires_at=until)
    assert r.status_code == 200 and r.json()["id"] == hold["id"]
    assert r.json()["below"] is None and r.json()["reason"] == "still blocked" and r.json()["expires_at"]

    # PATCH: only sent fields; null clears below and expires_at
    url = f"/api/v1/dependency-holds/{hold['id']}"
    r = maintainer.patch(url, json={"below": "v7.1"})
    assert r.status_code == 200 and r.json()["below"] == "v7.1" and r.json()["reason"] == "still blocked"
    r = maintainer.patch(url, json={"below": None, "expires_at": None})
    assert r.json()["below"] is None and r.json()["expires_at"] is None and r.json()["reason"] == "still blocked"
    assert maintainer.patch(url, json={"reason": None}).status_code == 422
    assert maintainer.patch(url, json={"below": "7.x"}).status_code == 422
    past = (utcnow() - timedelta(days=1)).isoformat()
    assert maintainer.patch(url, json={"expires_at": past}).status_code == 422

    # validation
    assert _hold(maintainer, repo_id, name="x", reason="r", below=">=7").status_code == 422
    assert _hold(maintainer, repo_id, name="x", reason="  ").status_code == 422
    assert _hold(maintainer, repo_id, name="x", reason="r", ecosystem="maven").status_code == 422
    assert _hold(maintainer, repo_id, name="x", reason="r", expires_at=past).status_code == 422

    # sorted by ecosystem, name, with expired ones
    _hold(maintainer, repo_id, name="jsdom", below="31", reason="Vitest reads a renamed jsdom internal")
    _hold(maintainer, repo_id, ecosystem="go", name="golang.org/x/net", reason="pinned by the SDK")
    names = [(h["ecosystem"], h["name"]) for h in viewer.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()]
    assert names == [("go", "golang.org/x/net"), ("npm", "jsdom"), ("npm", "typescript")]

    assert maintainer.delete(url).status_code == 204
    assert maintainer.delete(url).status_code == 404

    audit = admin.get("/api/v1/admin/audit", params={"object_type": "repository", "page_size": 500}).json()["items"]
    audit = [a for a in audit if a["object_id"] == repo_id and a["action"].startswith("dependency_hold.")]
    actions = [a["action"] for a in audit]
    assert actions.count("dependency_hold.created") == 3
    assert actions.count("dependency_hold.updated") == 3
    assert actions.count("dependency_hold.deleted") == 1
    replaced = next(
        a
        for a in audit
        if a["action"] == "dependency_hold.updated" and (a["before"] or {}).get("reason") != a["after"]["reason"]
    )
    assert replaced["before"]["below"] == "7" and replaced["actor"] == "max"


def test_pypi_hold_matches_normalized_names(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    r = _hold(admin, repo_id, ecosystem="pypi", name="Zope.Interface", reason="r")
    assert r.json()["name"] == "zope-interface"
    again = _hold(admin, repo_id, ecosystem="pypi", name="zope_interface", reason="r2")
    assert again.json()["id"] == r.json()["id"]
    out = _report(admin, tok, [_pkg("ZOPE__interface", ecosystem="pypi")])
    assert out == {"outdated": 0, "held": 1, "events": []}


def test_ci_config_returns_only_active_holds(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    until = (utcnow() + timedelta(days=3)).isoformat()
    _hold(admin, repo_id, name="typescript", below="7", reason="ESLint", expires_at=until)
    gone = _hold(admin, repo_id, name="jsdom", reason="Vitest").json()
    _expire(gone["id"])
    config = admin.c.get("/api/v1/ci/config", headers=_ci(tok)).json()
    [hold] = config["dependency_holds"]
    assert hold["ecosystem"] == "npm" and hold["name"] == "typescript" and hold["below"] == "7"
    assert hold["reason"] == "ESLint" and hold["expires_at"]
    listed = admin.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()
    assert {h["name"]: h["active"] for h in listed} == {"jsdom": False, "typescript": True}


# --- the dependency check -------------------------------------------------------------------------------------
def test_held_packages_raise_no_event(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    _hold(admin, repo_id, name="typescript", below="7", reason="ESLint's TS plugin refuses TS 7")
    held = [_pkg("typescript", latest="7.0.1", current="6.0.3")]
    out = _report(admin, tok, [_pkg("left-pad")], held)
    assert out["outdated"] == 1 and out["held"] == 1 and len(out["events"]) == 1
    event = _problem(admin)
    assert event is not None
    assert event["details"]["total"] == 1 and event["details"]["held_total"] == 1
    assert [p["name"] for p in event["details"]["packages"]] == ["left-pad"]
    [h] = event["details"]["held"]
    assert h["name"] == "typescript" and h["below"] == "7" and h["reason"].startswith("ESLint")
    assert "## Held back" in event["prompt"] and "`typescript` (npm): 6.0.3 → 7.0.1" in event["prompt"]

    # the same again, and a new upstream release of the held package: nothing new
    assert _report(admin, tok, [_pkg("left-pad")], held)["events"] == []
    assert (
        _report(admin, tok, [_pkg("left-pad")], [_pkg("typescript", latest="7.0.2", current="6.0.3")])["events"] == []
    )
    # a new outdated package raises one
    out = _report(admin, tok, [_pkg("left-pad"), _pkg("is-even")], held)
    assert len(out["events"]) == 1

    db = db_session()
    try:
        row = db.query(DependencyHold).one()
        assert row.current == "6.0.3" and row.latest == "7.0.1" and row.checked_at is not None
    finally:
        db.close()


def test_only_held_packages_resolve_the_problem(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    out = _report(admin, tok, [_pkg("typescript", latest="7.0.1")])
    assert len(out["events"]) == 1
    _hold(admin, repo_id, name="typescript", reason="ESLint")
    out = _report(admin, tok, [], [_pkg("typescript", latest="7.0.1")])
    assert out == {"outdated": 0, "held": 1, "events": []}
    event = _problem(admin)
    assert event is not None and event["state"] == "fixed"
    problem = admin.get(f"/api/v1/problems/{event['problem_id']}").json()
    assert problem["state"] == "fixed"
    hold = admin.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()[0]
    assert hold["latest"] == "7.0.1" and hold["checked_at"]


def test_older_cli_reports_are_split_by_the_server(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """An older CLI sends every outdated package in `packages` and no `held`."""
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    _hold(admin, repo_id, name="react", reason="waits for the router")  # no ceiling: every version
    _hold(admin, repo_id, name="typescript", below="7", reason="ESLint")
    _hold(admin, repo_id, name="jsdom", below="31", reason="Vitest")
    out = _report(
        admin,
        tok,
        [
            _pkg("react", latest="20.0.0"),
            _pkg("typescript", latest="7.0.0", current="6.0.3"),  # latest >= below: held
            _pkg("jsdom", latest="30.2.1", current="30.0.0"),  # under the ceiling: outdated
        ],
    )
    assert out["outdated"] == 1 and out["held"] == 2 and len(out["events"]) == 1
    event = _problem(admin)
    assert event is not None
    assert [p["name"] for p in event["details"]["packages"]] == ["jsdom"]
    assert sorted(p["name"] for p in event["details"]["held"]) == ["react", "typescript"]


def test_held_without_active_hold_and_expired_holds_count_as_outdated(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    hold = _hold(admin, repo_id, name="jsdom", below="31", reason="Vitest reads a renamed jsdom internal").json()
    _expire(hold["id"])
    out = _report(
        admin,
        tok,
        [_pkg("jsdom", latest="31.1.0", current="30.0.0")],
        [_pkg("orphan", latest="3.0.0")],  # held by the CLI, but the server knows no hold
    )
    assert out["outdated"] == 2 and out["held"] == 0 and len(out["events"]) == 1
    event = _problem(admin)
    assert event is not None
    by_name = {p["name"]: p for p in event["details"]["packages"]}
    assert set(by_name) == {"jsdom", "orphan"} and "hold_expired" not in by_name["orphan"]
    expired = by_name["jsdom"]["hold_expired"]
    assert expired["reason"].startswith("Vitest") and expired["below"] == "31" and expired["expired_at"]
    assert "Its hold expired on" in event["prompt"] and "Check whether the blocker is gone" in event["prompt"]
    row = admin.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()[0]
    assert row["active"] is False and row["latest"] == "31.1.0" and row["current"] == "30.0.0"


def test_package_in_both_lists_with_a_ceiling(admin: Api, repo_with_token: dict[str, Any]) -> None:
    """The new CLI: a newer release under the ceiling is outdated, the one at or above it held."""
    repo_id, tok = repo_with_token["repo"]["id"], repo_with_token["token"]
    _hold(admin, repo_id, name="typescript", below="7", reason="ESLint")
    out = _report(
        admin,
        tok,
        [_pkg("typescript", latest="6.1.0", current="6.0.3")],
        [_pkg("typescript", latest="7.0.1", current="6.0.3")],
    )
    assert out["outdated"] == 1 and out["held"] == 1
    event = _problem(admin)
    assert event is not None
    assert event["details"]["packages"][0]["latest"] == "6.1.0" and event["details"]["held"][0]["latest"] == "7.0.1"
    row = admin.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()[0]
    assert row["latest"] == "7.0.1"
    # the hold removed meanwhile: outdated once, with the newest release
    admin.delete(f"/api/v1/dependency-holds/{row['id']}")
    out = _report(
        admin,
        tok,
        [_pkg("typescript", latest="6.1.0", current="6.0.3")],
        [_pkg("typescript", latest="7.0.1", current="6.0.3")],
    )
    assert out["outdated"] == 1 and out["held"] == 0
    event = _problem(admin)
    assert event is not None and event["details"]["packages"][0]["latest"] == "7.0.1"


# --- prompts --------------------------------------------------------------------------------------------------
TARGET = prompts.Target(event_id="60146821-aaaa-bbbb-cccc-000000000000", project="shop", repository="team/shop")


def test_prompt_lists_held_packages_and_expired_holds() -> None:
    details = {
        "packages": [
            {
                **_pkg("jsdom", latest="31.1.0", current="30.0.0"),
                "hold_expired": {
                    "reason": "Vitest reads a renamed jsdom internal",
                    "below": "31",
                    "expired_at": "2026-12-01T23:59:59+00:00",
                },
            }
        ],
        "total": 1,
        "held": [
            {
                **_pkg("typescript", latest="7.0.1", current="6.0.3"),
                "below": "7",
                "reason": "ESLint's TS plugin refuses TS 7",
                "expires_at": "2027-03-01T23:59:59+00:00",
            },
            {**_pkg("react", latest="20.0.0"), "below": None, "reason": "waits for the router", "expires_at": None},
        ],
        "held_total": 2,
    }
    texts = prompts.build("dependencies_outdated", TARGET, details)
    p = texts.prompt
    assert texts.summary == "1 outdated dependency in team/shop (2 held back)"
    assert "## Held back" in p and "Leave them as they are" in p
    assert (
        "- `typescript` (npm): 6.0.3 → 7.0.1 in `package.json`, held below 7: ESLint's TS plugin refuses TS 7 "
        "(until 2027-03-01)" in p
    )
    assert "- `react` (npm): 1.0.0 → 20.0.0 in `package.json`, every newer version held: waits for the router" in p
    assert (
        "- `jsdom` (npm): 30.0.0 → **31.1.0** in `package.json`. Its hold expired on 2026-12-01: Vitest reads a "
        "renamed jsdom internal (held below 31). Check whether the blocker is gone" in p
    )
    assert '`leuchtfeuer deps hold <ecosystem>:<name> --below <first version that breaks> --reason "…"' in p
    assert "[--until YYYY-MM-DD]" in p and "maintainer role" in p and "change description" in p
    assert "listed as held, not outdated" in p
    assert "with the reason in the change description." not in p
    # the held section comes before "Done when"
    assert p.index("## Held back") < p.index("## Done when")


def test_prompt_without_holds_has_no_held_section() -> None:
    texts = prompts.build("dependencies_outdated", TARGET, {"packages": [_pkg("left-pad")], "total": 1})
    assert "## Held back" not in texts.prompt and "held back" not in texts.summary
    assert "leuchtfeuer deps hold" in texts.prompt


def test_prompt_masks_the_hold_reason() -> None:
    fake = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # built at runtime, an obvious fake
    details = {
        "packages": [_pkg("left-pad")],
        "total": 1,
        "held": [{**_pkg("typescript", latest="7.0.1"), "below": "7", "reason": f"token {fake}", "expires_at": None}],
        "held_total": 1,
    }
    assert fake not in prompts.build("dependencies_outdated", TARGET, details).prompt


# --- web ------------------------------------------------------------------------------------------------------
def test_repository_page_shows_and_manages_holds(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id, pid = repo_with_token["repo"]["id"], repo_with_token["project"]["id"]
    make_user(admin, "mia", projects={pid: "maintainer"})
    make_user(admin, "viv", projects={pid: "viewer"})
    b = browser_login("mia", USER_PASSWORD)
    r = _form(
        b,
        f"/repositories/{repo_id}/dependency-holds",
        {
            "ecosystem": "npm",
            "name": "typescript",
            "below": "7",
            "reason": "ESLint refuses TS 7",
            "until": "2099-01-31",
        },
    )
    assert r.status_code == 303 and r.headers["location"].endswith("#holds")
    assert "held back" in _flash(r)
    page = b.get(f"/repositories/{repo_id}").text
    assert 'id="holds"' in page and "typescript" in page and "ESLint refuses TS 7" in page
    assert "below <code>7</code>" in page and "Hold back" in page
    hold = admin.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json()[0]
    assert hold["expires_at"].startswith("2099-01-31")

    bad = _form(
        b,
        f"/repositories/{repo_id}/dependency-holds",
        {"ecosystem": "npm", "name": "x", "reason": "r", "until": "31.01.2099"},
    )
    assert "not a date" in _flash(bad)
    bad = _form(
        b, f"/repositories/{repo_id}/dependency-holds", {"ecosystem": "npm", "name": "x", "reason": "r", "below": ">=7"}
    )
    assert _flash(bad).startswith("error:")

    viewer = browser_login("viv", USER_PASSWORD)
    vpage = viewer.get(f"/repositories/{repo_id}").text
    assert "typescript" in vpage and "Hold back" not in vpage and "/remove" not in vpage
    assert _form(viewer, f"/repositories/{repo_id}/dependency-holds/{hold['id']}/remove").status_code == 403

    r = _form(b, f"/repositories/{repo_id}/dependency-holds/{hold['id']}/remove")
    assert r.status_code == 303 and "removed" in _flash(r)
    assert admin.get(f"/api/v1/repositories/{repo_id}/dependency-holds").json() == []
    assert "No dependency is held back." in b.get(f"/repositories/{repo_id}").text
