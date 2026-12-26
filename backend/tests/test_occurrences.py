"""Occurrences of a fixed finding are removed a month after the fix; baselines keep it (services/occurrences.py)."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select, update

from app.core.db import utcnow
from app.models import AuditEvent, Finding, FindingOccurrence
from app.workers.jobs import HANDLERS
from tests.conftest import Api, db_session
from tests.sarif_factory import run, upload
from tests.test_scans import SHA1, SHA2, SHA3, SHA4, baseline_runs, post_scan

EVAL = "python.eval"


def fixed_runs() -> list[dict[str, Any]]:
    """The baseline without the eval finding: opengrep ran and found nothing."""
    return [r for r in baseline_runs() if r["tool"] != "opengrep"] + [run("opengrep", "sast", [])]


def _eval_finding(db: Any) -> Finding:
    f = db.scalar(select(Finding).where(Finding.rule_id == EVAL))
    assert f is not None
    return f


def _occurrences(db: Any, finding: Finding) -> int:
    return db.scalar(select(func.count()).where(FindingOccurrence.finding_id == finding.id)) or 0


def _fixed_days_ago(days: int) -> None:
    with db_session() as db:
        db.execute(update(Finding).where(Finding.rule_id == EVAL).values(fixed_at=utcnow() - timedelta(days=days)))
        db.commit()


def _retention() -> dict[str, Any]:
    with db_session() as db:
        out = HANDLERS["retention"](db, {})
        db.commit()
        assert out is not None
        return out


def test_occurrences_of_a_finding_fixed_a_month_ago_are_removed(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    post_scan(admin, tok, upload(SHA2, runs=fixed_runs()))
    with db_session() as db:
        f = _eval_finding(db)
        assert f.status == "fixed" and _occurrences(db, f) == 1

    _fixed_days_ago(29)
    assert _retention()["fixed_findings_pruned"] == 0, "kept for a month"

    _fixed_days_ago(31)
    out = _retention()
    assert out["fixed_findings_pruned"] == 1 and out["occurrences_deleted"] == 1
    with db_session() as db:
        f = _eval_finding(db)
        assert _occurrences(db, f) == 0
        assert f.occurrences_pruned_from is not None and f.occurrences_pruned_until is not None
        # The open findings keep theirs.
        others = db.scalars(select(Finding).where(Finding.rule_id != EVAL)).all()
        assert others and all(_occurrences(db, o) == 2 for o in others)
        assert db.scalar(select(AuditEvent).where(AuditEvent.action == "retention.occurrences_pruned"))
    assert _retention()["fixed_findings_pruned"] == 0, "pruned once per fix"

    detail = admin.get(f"/api/v1/findings/{f.id}").json()
    assert detail["occurrences"] == [] and detail["occurrences_pruned_until"] is not None


def test_a_branch_from_before_the_fix_does_not_meet_the_pruned_finding_as_new(
    admin: Api, repo_with_token: dict[str, Any]
) -> None:
    tok = repo_with_token["token"]
    onboarded, introduced, fixed = "1" * 40, "2" * 40, "3" * 40
    post_scan(admin, tok, upload(onboarded, runs=fixed_runs()))  # first contact: existing findings are legacy
    post_scan(admin, tok, upload(introduced, runs=baseline_runs()))  # the eval arrives: a real, non-legacy finding
    post_scan(admin, tok, upload(fixed, runs=fixed_runs()))
    with db_session() as db:
        f = _eval_finding(db)
        assert f.status == "fixed" and not f.is_legacy
    _fixed_days_ago(31)
    assert _retention()["fixed_findings_pruned"] == 1

    # A merge request branched before the fix still has the eval: its baseline had it, so it is not new.
    old_branch = upload(
        SHA3, branch="feature/old", target_branch="main", merge_base_sha=introduced, mr_id="7", runs=baseline_runs()
    )
    res = post_scan(admin, tok, old_branch)
    assert res["new_findings"] == [] and res["gate"]["status"] == "passed"

    # Branched after the fix, bringing it back: new.
    new_branch = upload(
        SHA4, branch="feature/new", target_branch="main", merge_base_sha=fixed, mr_id="8", runs=baseline_runs()
    )
    res = post_scan(admin, tok, new_branch)
    assert [f["rule_id"] for f in res["new_findings"]] == [EVAL]


def test_a_finding_fixed_again_is_pruned_again(admin: Api, repo_with_token: dict[str, Any]) -> None:
    tok = repo_with_token["token"]
    post_scan(admin, tok, upload(SHA1, runs=baseline_runs()))
    post_scan(admin, tok, upload(SHA2, runs=fixed_runs()))
    _fixed_days_ago(40)
    assert _retention()["fixed_findings_pruned"] == 1
    with db_session() as db:
        first_until = _eval_finding(db).occurrences_pruned_until

    post_scan(admin, tok, upload(SHA3, runs=baseline_runs()))  # back on the default branch
    post_scan(admin, tok, upload(SHA4, runs=fixed_runs()))  # and fixed again
    with db_session() as db:
        f = _eval_finding(db)
        assert f.status == "fixed" and _occurrences(db, f) == 1
    _fixed_days_ago(31)
    assert _retention()["fixed_findings_pruned"] == 1
    with db_session() as db:
        f = _eval_finding(db)
        assert _occurrences(db, f) == 0
        assert first_until is not None and f.occurrences_pruned_until is not None
        assert f.occurrences_pruned_until > first_until
