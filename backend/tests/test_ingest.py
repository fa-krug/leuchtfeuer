"""Ingest details: secrets in messages, restored triage, deterministic baselines, chunked lookups, licenses."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import delete, event, select, update

from app.core.db import utcnow
from app.models import AuditEvent, Finding, FindingOccurrence, Package, Problem, Repository, Scan, TriageDecision
from app.services import ingest, kpis
from tests.conftest import Api, db_session
from tests.sarif_factory import result, run, upload
from tests.test_scans import SHA1, SHA2, SHA3, SHA4, post_scan

SECRET = "AKIAIOSFODNN7EXAMPLE"


def _leak(message: str, markdown: str | None = None) -> dict[str, Any]:
    leak = result(
        "gitleaks",
        "aws-access-token",
        "config.py",
        2,
        message,
        level="error",
        properties={"leuchtfeuer/secretHash": "f" * 64, "Secret": SECRET},
    )
    if markdown is not None:
        leak["message"]["markdown"] = markdown
    return leak


def test_mask_secrets_in_result_masks_the_secret_in_the_message() -> None:
    res = _leak(f"AWS key {SECRET} detected", markdown=f"AWS key `{SECRET}` detected")
    ingest.mask_secrets_in_result(res)
    assert res["message"] == {"text": "AWS key **** detected", "markdown": "AWS key `****` detected"}
    assert res["properties"]["Secret"] == "****"
    # a value too short to be a secret is not searched for (it would mask ordinary words)
    short = result("gitleaks", "generic", "a.py", 1, "key abc found", properties={"Secret": "abc"})
    ingest.mask_secrets_in_result(short)
    assert short["message"]["text"] == "key abc found"


def test_a_secret_in_the_message_is_never_stored(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    leak = _leak(f"AWS key {SECRET} detected", markdown=f"**AWS key** {SECRET}")
    res = post_scan(admin, tok, upload(SHA1, runs=[run("gitleaks", "secrets", [leak])]))
    assert res["status"] == "done"
    with db_session() as db:
        f = db.scalar(select(Finding).where(Finding.rule_id == "aws-access-token"))
        assert f is not None
        assert f.message == "AWS key **** detected"
        occurrence_messages = [o.message for o in db.scalars(select(FindingOccurrence))]
        assert occurrence_messages and all(SECRET not in m for m in occurrence_messages)
    sarif = admin.get(f"/api/v1/scans/{res['scan_id']}/sarif").text
    assert SECRET not in sarif


def _findings(repo_id: str) -> dict[str, Finding]:
    with db_session() as db:
        rows = db.scalars(select(Finding).where(Finding.repository_id == uuid.UUID(repo_id)))
        return {f.rule_id: f for f in rows}


def test_a_reappearing_finding_gets_its_latest_still_valid_triage_back(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    rules = ["fp", "reverted", "risk", "expired", "labelled"]
    runs = [run("opengrep", "sast", [result("opengrep", r, "app/x.py", i + 1, r) for i, r in enumerate(rules)])]
    post_scan(admin, tok, upload(SHA1, runs=runs))
    ids = {r: str(f.id) for r, f in _findings(repo_id).items()}

    def triage(rule: str, **body: Any) -> None:
        r = admin.post("/api/v1/findings/triage", json={"finding_ids": [ids[rule]], **body})
        assert r.status_code == 200, r.text

    triage("fp", status="false_positive", justification="test data")
    # a false positive that was taken back: its latest decision is "open", not the earlier one
    triage("reverted", status="false_positive", justification="looked harmless")
    triage("reverted", status="open")
    risk = {"status": "accepted_risk", "justification": "replaced in Q1", "expires_at": "2099-01-01T00:00:00Z"}
    triage("risk", **risk)
    triage("expired", **risk)
    triage("labelled", **risk)
    triage("labelled", labels_add=["legacy"])  # a labels-only edit decides nothing about the status

    # the code is removed: every finding is fixed
    post_scan(admin, tok, upload(SHA2, runs=[run("opengrep", "sast", [])]))
    assert {f.status for f in _findings(repo_id).values()} == {"fixed"}
    triage("fp", labels_add=["seen"])  # recorded while fixed: not a decision either
    with db_session() as db:
        db.execute(
            update(TriageDecision)
            .where(TriageDecision.finding_id == uuid.UUID(ids["expired"]))
            .values(expires_at=utcnow() - timedelta(days=1))
        )
        db.commit()

    # the code comes back
    post_scan(admin, tok, upload(SHA3, runs=runs))
    rows = _findings(repo_id)
    assert {r: f.status for r, f in rows.items()} == {
        "fp": "false_positive",
        "reverted": "open",
        "risk": "accepted_risk",
        "expired": "open",
        "labelled": "accepted_risk",
    }
    assert rows["risk"].accepted_until is not None and rows["risk"].accepted_until.year == 2099
    assert rows["labelled"].accepted_until is not None
    assert rows["expired"].accepted_until is None and rows["expired"].accepted_by is None
    assert all(f.fixed_at is None and f.fixed_scan_id is None for f in rows.values())


def test_triage_decisions_of_the_same_instant_are_ordered_by_id(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=[run("opengrep", "sast", [result("opengrep", "r", "a.py", 1)])]))
    with db_session() as db:
        f = db.scalar(select(Finding).where(Finding.repository_id == uuid.UUID(repo_id)))
        assert f is not None
        at = utcnow()
        for n, status in ((2, "wont_fix"), (1, "false_positive")):
            db.add(TriageDecision(id=uuid.UUID(int=n), finding_id=f.id, status=status, labels=[], created_at=at))
        f.status = "fixed"
        db.flush()
        ingest.restore_triage(db, f)
        assert f.status == "wont_fix"
        db.rollback()


def test_scans_of_the_same_instant_give_one_baseline(admin: Api, repo_with_token: dict[str, Any]) -> None:
    repo_id = uuid.UUID(repo_with_token["repo"]["id"])
    with db_session() as db:
        repo = db.get(Repository, repo_id)
        assert repo is not None
        at = utcnow()
        for n in (1, 3, 2):
            db.add(
                Scan(
                    id=uuid.UUID(int=n),
                    repository_id=repo_id,
                    commit_sha=SHA1,
                    branch="main",
                    is_default_branch=True,
                    status="done",
                    created_at=at,
                )
            )
        db.flush()
        current = Scan(id=uuid.uuid4(), repository_id=repo_id, commit_sha=SHA2, branch="main")
        baseline = ingest.find_baseline(db, repo, current)
        assert baseline is not None and baseline.id == uuid.UUID(int=3)
        mr = Scan(id=uuid.uuid4(), repository_id=repo_id, commit_sha=SHA2, branch="f", target_branch="main")
        mr.merge_base_sha = SHA1
        baseline = ingest.find_baseline(db, repo, mr)
        assert baseline is not None and baseline.id == uuid.UUID(int=3)
        db.rollback()


def test_fingerprint_lookups_go_in_chunks(
    admin: Api, repo_with_token: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ingest, "CHUNK", 3)
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    results = [result("opengrep", f"r{i}", "app/x.py", i + 1, f"r{i}") for i in range(8)]
    post_scan(admin, tok, upload(SHA1, runs=[run("opengrep", "sast", results)]))
    # the same findings again: all 8 (more than two chunks) are found, none is created twice
    res = post_scan(admin, tok, upload(SHA2, runs=[run("opengrep", "sast", results)]))
    assert res["summary"]["total"] == 8 and res["summary"]["fixed"] == 0
    assert len(_findings(repo_id)) == 8

    with db_session() as db:
        fps = [f.fingerprint for f in db.scalars(select(Finding))] + ["unknown"]
        statements: list[str] = []

        def count(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
            if statement.lstrip().upper().startswith("SELECT") and "findings" in statement:
                statements.append(statement)

        event.listen(db.get_bind(), "before_cursor_execute", count)
        try:
            found = ingest.existing_findings(db, uuid.UUID(repo_id), fps)
        finally:
            event.remove(db.get_bind(), "before_cursor_execute", count)
        assert set(found) == set(fps) - {"unknown"}
        assert len(statements) == 3  # 9 fingerprints in parts of 3
    assert list(ingest.chunks(["a", "b", "c", "d"], 3)) == [["a", "b", "c"], ["d"]]
    assert list(ingest.chunks([])) == []


def test_carried_over_reads_the_gone_findings_in_chunks(
    admin: Api, repo_with_token: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ingest, "CHUNK", 2)
    tok = repo_with_token["token"]

    def keyed(uri: str, i: int) -> dict[str, Any]:
        r = result("opengrep", f"r{i}", uri, i + 1, f"r{i}", region=f"code {i} in {uri}")
        r["partialFingerprints"]["leuchtfeuer/moved"] = f"moved-{i}"
        return r

    post_scan(admin, tok, upload(SHA1, runs=[run("opengrep", "sast", [keyed("old.py", i) for i in range(5)])]))
    moved = [run("opengrep", "sast", [keyed("new.py", i) for i in range(5)])]
    res = post_scan(admin, tok, upload(SHA2, branch="f", target_branch="main", merge_base_sha=SHA1, runs=moved))
    assert res["new_findings"] == []
    assert len(res["summary"]["carried"]) == 5


CYCLONEDX: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {"type": "library", "name": "evil", "version": "1", "licenses": [{"license": {"id": "AGPL-3.0"}}]},
        {
            "type": "library",
            "name": "fine",
            "version": "2",
            "licenses": [{"expression": "MIT"}],
            # the same denied package again, nested: still one violation
            "components": [
                {"type": "library", "name": "evil", "version": "1", "licenses": [{"license": {"id": "AGPL-3.0"}}]}
            ],
        },
    ],
}


def test_license_violations_are_counted_once_in_the_summary(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    res = post_scan(admin, tok, upload(SHA1, runs=[], sbom=CYCLONEDX))
    assert res["summary"]["license_violations"] == 1
    assert post_scan(admin, tok, upload(SHA2, runs=[]))["summary"]["license_violations"] is None
    broken = post_scan(admin, tok, upload(SHA3, runs=[], sbom={"bomFormat": "CycloneDX", "components": "x"}))
    assert broken["status"] == "done" and broken["summary"]["license_violations"] is None
    clean = {**CYCLONEDX, "components": [CYCLONEDX["components"][1] | {"components": []}]}
    assert post_scan(admin, tok, upload(SHA4, runs=[], sbom=clean))["summary"]["license_violations"] == 0


def test_the_supply_chain_kpi_reads_the_license_violations_counted_at_ingest(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    repo_id = uuid.UUID(repo_with_token["repo"]["id"])
    post_scan(admin, repo_with_token["token"], upload(SHA1, runs=[], sbom=CYCLONEDX))
    with db_session() as db:
        repo = db.get(Repository, repo_id)
        assert repo is not None
        sc = kpis.repository_kpis(db, repo)["supply_chain"]
        assert (sc["license_violations"], sc["counts"]["high"]) == (1, 1)
        # The stored count decides, not the package rows read again.
        db.execute(delete(Package).where(Package.scan_id.in_(select(Scan.id).where(Scan.repository_id == repo_id))))
        assert kpis.repository_kpis(db, repo)["supply_chain"]["license_violations"] == 1
    post_scan(admin, repo_with_token["token"], upload(SHA2, runs=[]))
    with db_session() as db:
        repo = db.get(Repository, repo_id)
        assert repo is not None
        assert kpis.repository_kpis(db, repo)["supply_chain"]["license_violations"] == 0  # no SBOM: none


# --- tools the repository no longer uses ----------------------------------------------------------------------
SHELL = [run("shellcheck", "iac", [result("shellcheck", "SC2145", "entrypoint.sh", 17)])]
RUFF = [run("ruff", "lint", [])]


@pytest.mark.parametrize(("why", "reason"), [("no_files", "no_files"), ("disabled", "tool_disabled")])
def test_findings_of_an_inactive_tool_are_closed_with_the_reason(
    admin: Api, repo_with_token: dict[str, Any], why: str, reason: str
) -> None:
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=SHELL))
    res = post_scan(admin, tok, upload(SHA2, runs=RUFF, inactive_tools={"shellcheck": why}))
    f = _findings(repo_id)["SC2145"]
    assert (f.status, f.fixed_reason, f.on_default_branch) == ("fixed", reason, False)
    assert f.fixed_at is not None and str(f.fixed_scan_id) == res["scan_id"]
    # it is not reported as a fix, and the API and the page say why it is closed
    assert res["summary"]["fixed"] == 0 and res["summary"]["closed_inactive"] == {"shellcheck": 1}
    params = {"repository_id": repo_id, "status": "fixed"}
    [item] = admin.get("/api/v1/findings", params=params).json()["items"]
    assert item["fixed_reason"] == reason
    with db_session() as db:
        entry = db.scalar(select(AuditEvent).where(AuditEvent.action == "findings.closed_inactive"))
        assert entry is not None and entry.after["tools"] == {"shellcheck": why}

    # the tool runs again and still finds it: open again, the reason is gone
    post_scan(admin, tok, upload(SHA3, runs=SHELL))
    f = _findings(repo_id)["SC2145"]
    assert (f.status, f.fixed_reason, f.fixed_at, f.on_default_branch) == ("open", None, None, True)


def test_findings_of_a_tool_that_may_still_be_used_stay_open(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=SHELL))
    failed = [run("shellcheck", "iac", [], ok=False)]
    off = {"shellcheck": "disabled"}
    for body in (
        upload(SHA2, runs=RUFF),  # an older CLI says nothing about it
        upload(SHA2, runs=[*RUFF, *failed]),  # it is enabled and failed
        upload(SHA2, runs=[*RUFF, *failed], inactive_tools=off),  # disabled, but imported under its name
        upload(SHA2, branch="feature", runs=RUFF, inactive_tools=off),  # another branch decides nothing
        upload(SHA2, branch="feature", target_branch="main", runs=RUFF, inactive_tools=off),
    ):
        res = post_scan(admin, tok, body)
        assert res["summary"]["closed_inactive"] == {}
        assert _findings(repo_id)["SC2145"].status == "open"


def test_a_tool_outside_the_catalog_is_never_inactive(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=[run("in-house", "import", [result("in-house", "R1", "a.py", 1)])]))
    post_scan(admin, tok, upload(SHA2, runs=RUFF, inactive_tools={"in-house": "disabled"}))
    assert _findings(repo_id)["R1"].status == "open"


def test_disabling_a_tool_keeps_triage_decisions(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok, repo_id = repo_with_token["token"], repo_with_token["repo"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=SHELL))
    body = {"status": "false_positive", "justification": "quoted on purpose"}
    ids = [str(_findings(repo_id)["SC2145"].id)]
    assert admin.post("/api/v1/findings/triage", json={"finding_ids": ids, **body}).status_code == 200
    post_scan(admin, tok, upload(SHA2, runs=RUFF, inactive_tools={"shellcheck": "disabled"}))
    assert _findings(repo_id)["SC2145"].status == "false_positive"
    # without files the code it was about is gone, as when a scan no longer shows it
    post_scan(admin, tok, upload(SHA3, runs=RUFF, inactive_tools={"shellcheck": "no_files"}))
    f = _findings(repo_id)["SC2145"]
    assert (f.status, f.fixed_reason) == ("fixed", "no_files")


def test_an_unknown_inactive_reason_is_refused(admin: Api, repo_with_token: dict[str, Any]) -> None:
    headers = {"Authorization": f"Bearer {repo_with_token['token']}"}
    body = upload(SHA1, runs=RUFF, inactive_tools={"shellcheck": "failed"})
    assert admin.c.post("/api/v1/ci/scans", json=body, headers=headers).status_code == 422


def test_a_problem_closed_with_its_scanner_does_not_claim_a_fix(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok, project = repo_with_token["token"], repo_with_token["project"]["id"]
    post_scan(admin, tok, upload(SHA1, runs=[run("shellcheck", "iac", [])]))
    post_scan(admin, tok, upload(SHA2, runs=SHELL, trigger="schedule"))
    post_scan(admin, tok, upload(SHA3, runs=RUFF, inactive_tools={"shellcheck": "disabled"}))
    with db_session() as db:
        p = db.scalar(select(Problem).where(Problem.project_id == uuid.UUID(project), Problem.type == "findings_new"))
        assert p is not None and p.state == "fixed"
        assert "scanner is disabled, not fixed" in (p.resolution or "")


def test_a_disabled_scanner_is_no_vex_fix(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok, project = repo_with_token["token"], repo_with_token["project"]["id"]
    vuln = [run("grype", "sca", [result("grype", "CVE-2026-0001-openssl", "requirements.txt", 1)])]

    def statuses() -> list[str]:
        return [s["status"] for s in admin.get(f"/api/v1/projects/{project}/vex").json()["statements"]]

    post_scan(admin, tok, upload(SHA1, runs=vuln))
    post_scan(admin, tok, upload(SHA2, runs=RUFF, inactive_tools={"grype": "disabled"}))
    assert "fixed" not in statuses()
    post_scan(admin, tok, upload(SHA3, runs=vuln))
    post_scan(admin, tok, upload(SHA4, runs=[run("grype", "sca", [])]))
    assert statuses() == ["fixed"]
