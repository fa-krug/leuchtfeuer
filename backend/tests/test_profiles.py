"""Measurement profiles: validation of the global profile and project overrides, overrides that store only their
differences from the global profile, and the KPI snapshots that follow a profile change."""

from __future__ import annotations

import copy
import uuid
from typing import Any

import pytest

from app.core.errors import ApiError
from app.models import KpiState
from app.services import kpistate, profiles
from tests.conftest import Api, add_repository, db_session
from tests.sarif_factory import upload
from tests.test_scans import SHA1, baseline_runs, post_scan


def _refused(fn: Any, *args: Any) -> str:
    with pytest.raises(ApiError) as err:
        fn(*args)
    assert err.value.status_code == 422 and err.value.code == "invalid_profile"
    return str(err.value.detail)


# --- gates ----------------------------------------------------------------------------------------
def test_gate_fields_cover_every_gate_type_and_the_default_gates() -> None:
    from app.services.gates import GATE_TYPES

    assert set(profiles.GATE_FIELDS) == set(GATE_TYPES)
    for gate in profiles.default_profile()["gates"]:
        allowed = profiles.COMMON_GATE_FIELDS + profiles.GATE_FIELDS[gate["type"]]
        assert set(gate) <= set(allowed), gate["id"]
    current = profiles.default_profile()["gates"]
    assert profiles.checked_gates(current, copy.deepcopy(current)) == current


def test_checked_gates_keep_the_type_and_the_type_s_fields() -> None:
    current = profiles.default_profile()["gates"]
    # A known gate may leave out its type and change its parameters.
    assert profiles.checked_gates(current, [{"id": "coverage_overall", "min": 70}]) == [
        {"id": "coverage_overall", "min": 70}
    ]
    # A new gate needs a type.
    new = {"id": "few_skipped", "name": "At most 3 skipped tests", "type": "skipped_tests", "max_count": 3}
    assert profiles.checked_gates(current, [new]) == [new]
    assert "needs a type" in _refused(profiles.checked_gates, current, [{"id": "few_skipped", "max_count": 3}])

    cases = {
        "its type cannot change": [{"id": "coverage_overall", "type": "coverage_delta"}],
        "unknown gate type nope": [{"id": "x", "type": "nope"}],
        "max_drop is not a field of a coverage_overall gate": [{"id": "coverage_overall", "max_drop": 1}],
        "category is not a field of a release_cve gate": [{"id": "no_fixable_critical_cve", "category": "sca"}],
        "listed twice": [{"id": "no_secrets", "enabled": False}, {"id": "no_secrets", "enabled": True}],
        "every gate needs an id": [{"enabled": False}],
        "invalid severity urgent": [{"id": "no_new_critical_high", "min_severity": "urgent"}],
        "invalid category nope": [{"id": "no_new_critical_high", "category": "nope"}],
        "invalid KPI speed": [{"id": "no_new_critical_high", "kpi": "speed"}],
        "max_count must be a number ≥ 0": [{"id": "no_new_critical_high", "max_count": -1}],
        "max_count must be a whole number": [{"id": "no_new_critical_high", "max_count": 1.5}],
        "min is a percentage": [{"id": "coverage_overall", "min": 120}],
        "enabled must be true or false": [{"id": "no_secrets", "enabled": "yes"}],
        "name must be a non-empty text": [{"id": "no_secrets", "name": " "}],
    }
    for message, sent in cases.items():
        assert message in _refused(profiles.checked_gates, current, sent), message
    assert "gates must be a list" in _refused(profiles.checked_gates, current, {"id": "no_secrets"})
    # Cleared numbers fall back to the gate's default when evaluated.
    assert profiles.checked_gates(current, [{"id": "no_new_critical_high", "max_count": None}])


# --- thresholds -----------------------------------------------------------------------------------
def test_check_thresholds_needs_complete_grades_in_order() -> None:
    good = profiles.default_profile()["thresholds"]
    profiles.check_thresholds(good)
    same_step = copy.deepcopy(good)
    same_step["security"] = {"B": "medium", "C": "medium", "D": "high", "E": "critical"}
    profiles.check_thresholds(same_step)  # two grades may share a severity

    def changed(kpi: str, grades: dict[str, Any]) -> dict[str, Any]:
        out = copy.deepcopy(good)
        out[kpi] = {**out[kpi], **grades}
        return out

    cases = {
        "each grade from B to E needs the same or a worse severity": changed("security", {"B": "high"}),
        "thresholds.reliability.C: invalid severity bad": changed("reliability", {"C": "bad"}),
        "the debt limit must rise from A to D": changed("maintainability", {"A": 30}),
        "the minimum coverage must fall from A to D": changed("coverage", {"D": 90}),
        "thresholds.coverage.A is a percentage": changed("coverage", {"A": 120}),
        "thresholds.maintainability.B must be a number ≥ 0": changed("maintainability", {"B": "ten"}),
        "unknown grade F": changed("coverage", {"F": 10}),
        "unknown KPI speed": {**good, "speed": {}},
        "thresholds.supply_chain must be an object": {**good, "supply_chain": "low"},
    }
    for message, thresholds in cases.items():
        assert message in _refused(profiles.check_thresholds, thresholds), message
    missing = copy.deepcopy(good)
    del missing["coverage"]["B"]
    assert "grade B is missing" in _refused(profiles.check_thresholds, missing)


def test_validate_checks_the_effective_thresholds_of_a_partial_profile() -> None:
    base = profiles.default_profile()
    profiles.validate({"thresholds": {"coverage": {"A": 90}}}, base)
    message = _refused(profiles.validate, {"thresholds": {"coverage": {"A": 60}}}, base)  # B stays at 70
    assert "must fall from A to D" in message
    assert "invalid KPI speed" in _refused(profiles.validate, {"kpi_mapping": {"ruff:X*": "speed"}}, base)
    assert "invalid severity huge" in _refused(
        profiles.validate, {"severity_mapping": {"rules": {"ruff:X*": "huge"}}}, base
    )
    assert "developer_hooks" in _refused(profiles.validate, {"developer_hooks": {"pre_commit_hook": "yes"}}, base)
    assert "only pre_commit_hook and agent_skill" in _refused(
        profiles.validate, {"developer_hooks": {"agent_instructions": True}}, base
    )
    assert "developer_hooks.agent_skill" in _refused(profiles.validate, {"developer_hooks": {"agent_skill": 1}}, base)
    profiles.validate({"developer_hooks": {"agent_skill": False, "pre_commit_hook": True}}, base)
    assert base["developer_hooks"] == {"pre_commit_hook": True, "agent_skill": True}
    assert "must be an object" in _refused(profiles.validate, [], base)


# --- overrides store their differences ------------------------------------------------------------
def test_differences_keep_only_what_the_override_changes() -> None:
    base = profiles.default_profile()
    over = copy.deepcopy(base)
    assert profiles.differences(base, over) == {}
    over["tools"]["biome"]["enabled"] = not base["tools"]["biome"]["enabled"]
    over["thresholds"]["coverage"]["A"] = 90
    next(g for g in over["gates"] if g["id"] == "no_new_critical_high")["max_count"] = 2
    over["gates"].append({"id": "few_skipped", "name": "Few skipped", "type": "skipped_tests", "max_count": 3})
    over["licenses"]["deny"] = ["GPL-3.0"]
    diff = profiles.differences(base, over)
    assert diff == {
        "tools": {"biome": {"enabled": over["tools"]["biome"]["enabled"]}},
        "thresholds": {"coverage": {"A": 90}},
        "gates": [
            {"id": "no_new_critical_high", "max_count": 2},
            {"id": "few_skipped", "name": "Few skipped", "type": "skipped_tests", "max_count": 3},
        ],
        "licenses": {"deny": ["GPL-3.0"]},  # other lists are replaced as a whole
    }
    assert profiles.deep_merge(base, diff) == profiles.deep_merge(base, over)
    # A boolean is not the number it equals.
    assert profiles.differences({"a": 1}, {"a": True}) == {"a": True}


def test_a_project_override_stores_only_its_differences_from_the_global_profile(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    pid = repo_with_token["project"]["id"]
    glob = admin.get("/api/v1/admin/profile").json()["content"]
    next(g for g in glob["gates"] if g["id"] == "coverage_overall")["min"] = 70
    assert admin.put("/api/v1/admin/profile", json={"content": glob}).status_code == 200

    # The project sends the whole effective profile with one change.
    sent = admin.get(f"/api/v1/projects/{pid}/profile").json()["effective"]
    next(g for g in sent["gates"] if g["id"] == "no_new_critical_high")["max_count"] = 3
    r = admin.put(f"/api/v1/projects/{pid}/profile", json={"override": sent})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["override"] == {"gates": [{"id": "no_new_critical_high", "max_count": 3}]}
    assert body["overridden_paths"] == ["gates.no_new_critical_high.max_count"]
    assert body["version"] == "g2.p1"

    # A later change of the global profile reaches the project for everything it does not set itself.
    next(g for g in glob["gates"] if g["id"] == "coverage_overall")["min"] = 75
    next(g for g in glob["gates"] if g["id"] == "no_new_critical_high")["max_count"] = 1
    assert admin.put("/api/v1/admin/profile", json={"content": glob}).status_code == 200
    eff = {g["id"]: g for g in admin.get(f"/api/v1/projects/{pid}/profile").json()["effective"]["gates"]}
    assert eff["coverage_overall"]["min"] == 75 and eff["no_new_critical_high"]["max_count"] == 3

    # Sending back exactly the global profile leaves an empty override.
    same = admin.get("/api/v1/admin/profile").json()["content"]
    body = admin.put(f"/api/v1/projects/{pid}/profile", json={"override": same}).json()
    assert body["override"] == {} and body["version"] == "g3.p0"
    versions = admin.get(f"/api/v1/projects/{pid}/profile/versions").json()
    assert [v["content"] for v in versions] == [{}, {"gates": [{"id": "no_new_critical_high", "max_count": 3}]}]


def test_invalid_profiles_are_refused_with_the_reason(admin: Api, repo_with_token: dict[str, Any]) -> None:
    pid = repo_with_token["project"]["id"]
    content = admin.get("/api/v1/admin/profile").json()["content"]
    content["thresholds"]["coverage"]["D"] = 95
    r = admin.put("/api/v1/admin/profile", json={"content": content})
    assert r.status_code == 422 and "must fall from A to D" in r.json()["detail"]
    r = admin.put(
        f"/api/v1/projects/{pid}/profile",
        json={"override": {"gates": [{"id": "no_secrets", "type": "coverage_overall"}]}},
    )
    assert r.status_code == 422
    assert r.json()["detail"] == "gate no_secrets is of type new_findings; its type cannot change"
    r = admin.put(f"/api/v1/projects/{pid}/profile", json={"override": {"thresholds": {"security": {"E": "low"}}}})
    assert r.status_code == 422 and "worse severity" in r.json()["detail"]
    # Nothing was saved.
    assert admin.get("/api/v1/admin/profile").json()["version"] == 1
    assert admin.get(f"/api/v1/projects/{pid}/profile").json()["version"] == "g1.p0"


# --- the KPI snapshots follow ---------------------------------------------------------------------
def _pending(project_id: str) -> bool:
    with db_session() as db:
        state = db.get(KpiState, uuid.UUID(project_id))
        return state is not None and state.requested > state.covered


def test_a_global_profile_change_refreshes_every_project_s_snapshot(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    first = repo_with_token["project"]["id"]
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=baseline_runs(), stats={"loc": 1000}))
    second = admin.post("/api/v1/projects", json={"name": "second", "owner": "team"}).json()["id"]
    add_repository(admin, second, path="group/second")
    kpistate.refresh_all_pending()
    assert not _pending(first) and not _pending(second)
    assert admin.get(f"/api/v1/projects/{first}").json()["kpis"]["security"]["grade"] == "D"

    # Only a critical finding makes a project worse than A in security now.
    content = admin.get("/api/v1/admin/profile").json()["content"]
    content["thresholds"]["security"] = {"B": "critical", "C": "critical", "D": "critical", "E": "critical"}
    assert admin.put("/api/v1/admin/profile", json={"content": content}).status_code == 200
    assert _pending(first) and _pending(second)
    kpistate.refresh_all_pending()
    assert admin.get(f"/api/v1/projects/{first}").json()["kpis"]["security"]["grade"] == "A"

    # A project's override marks only that project.
    r = admin.put(
        f"/api/v1/projects/{first}/profile",
        json={"override": {"thresholds": {"security": {"B": "low", "C": "medium", "D": "high"}}}},
    )
    assert r.status_code == 200, r.text
    assert _pending(first) and not _pending(second)
    kpistate.refresh_all_pending()
    assert admin.get(f"/api/v1/projects/{first}").json()["kpis"]["security"]["grade"] == "D"
