"""Does a repository still run the standard Leuchtfeuer pipeline?

A repository's CI file belongs to its team. Catalog updates (new tool versions, images) and new generator
features (caches, retries, shared jobs) therefore reach a repository only when its CI file is regenerated.
The repository's scheduled pipeline uploads its CI file and ``.leuchtfeuer.yml``; this check regenerates the
Leuchtfeuer jobs for the scans the repository runs (the team's settings on those jobs are kept, see
``pipelines.keep_job_settings``) and compares the jobs one by one.

What counts as a difference, per Leuchtfeuer job (test jobs belong to the team and are not compared, except that
a generated one must write JUnit reports):

* ``missing``: a job the scans need is not in the file; ``unexpected``: a Leuchtfeuer job no scan needs
  (e.g. a scan turned off by hand);
* ``image``: the job runs another image than the catalog pins;
* ``version``: a tool's catalog version or the line that records the version it ran (as generated) is missing;
* ``settings``: anything but the script differs (caches, artifacts, needs, actions, ...);
* ``script``: the upload job's script differs (it downloads the CLI and enforces the gate), or a Leuchtfeuer test
  job lacks the JUnit options a regeneration adds (``testjobs.add_junit``; the rest of the job stays the team's);
* ``adapted``: a scanner job's script differs while its image, pinned versions and version lines are as
  the catalog says. Teams adapt scanner commands to the repository (directories, monorepos), so this alone
  does not make the pipeline diverge.

State: ``current`` (no difference), ``adapted`` (only adapted scripts), ``outdated`` (any other
difference), ``missing`` (no Leuchtfeuer jobs in the CI file), ``unknown`` (the scans could not be determined, or
the CI file can't be read: not YAML, not a mapping). The result is stored on the repository, together with the
diff that brings the file back to the standard, and :func:`check_key` names the standard it was compared with:
it changes with the catalog, the generator (``pipelines.GENERATOR_VERSION``), the comparison and this
installation's mirrors, so a stored result with another key is due for a new check.

The DAST job belongs to the standard when ``.leuchtfeuer.yml`` names a ``dast.target``. On GitHub the
workflow's ``concurrency`` is compared too (job ``concurrency``, kind ``settings``): one as an older generator
wrote it lets a push cancel the scheduled run (``pipelines.GITHUB_CONCURRENCY``); one the team wrote stays.
"""

from __future__ import annotations

import copy
import difflib
import json
import re
from functools import lru_cache
from typing import Any

from sqlalchemy.orm import Session

from app.core.canonical import canonical_hash
from app.core.catalog import catalog_version, load_catalog
from app.core.db import utcnow
from app.models import Repository
from app.services import pipelines, profiles, repoconfig, testjobs

# Bump when the comparison itself changes, so every repository is checked again after the upgrade.
CHECK_VERSION = 3
STATES = ("current", "adapted", "outdated", "missing", "unknown")
DIVERGED = frozenset({"outdated", "missing"})
KINDS = ("missing", "unexpected", "image", "version", "settings", "script", "adapted")
MAX_DIFFERENCES = 50
_RUN_IMAGE = re.compile(r"--entrypoint sh (\S+)")


@lru_cache(maxsize=8)
def check_key(options: pipelines.PipelineOptions) -> str:
    """The fingerprint of today's standard pipeline on this installation: the catalog, the generator's version,
    the comparison's version and what the generator makes of every tool (DAST job included) with its options."""
    tools = [t["id"] for t in load_catalog()["tools"]]
    return canonical_hash(
        {
            "check": CHECK_VERSION,
            "generator": pipelines.GENERATOR_VERSION,
            "catalog": catalog_version(),
            "gitlab": pipelines.render_gitlab(tools, None, options, dast=True),
            "github": pipelines.render_github(tools, "main", None, options, dast=True),
        }
    )[:16]


def standard() -> str:
    """The key of this server's standard pipeline (:func:`check_key` with the configured options)."""
    return check_key(pipelines.PipelineOptions.from_settings())


def due(check: dict[str, Any] | None) -> bool:
    """A stored result that was compared with another standard (or none yet)."""
    return not check or (check or {}).get("standard") != standard()


def diverged(check: dict[str, Any] | None) -> bool:
    return bool(check) and (check or {}).get("state") in DIVERGED


# --- comparison --------------------------------------------------------------------------------------
def _ours(kind: str, doc: dict[str, Any] | None) -> dict[str, Any]:
    """The Leuchtfeuer jobs of a CI file (without the test jobs, which belong to the team once merged)."""
    if doc is None:
        return {}
    jobs = doc.get("jobs") if kind == "github" else doc
    if not isinstance(jobs, dict):
        return {}
    return {
        str(name): job
        for name, job in jobs.items()
        if pipelines.is_leuchtfeuer_job(kind, name) and not pipelines.is_test_job(kind, name)
    }


def _images(kind: str, job: Any) -> list[str]:
    if not isinstance(job, dict):
        return []
    if kind == "gitlab":
        image = job.get("image")
        name = image.get("name") if isinstance(image, dict) else image
        return [name] if isinstance(name, str) else []
    out: list[str] = []
    container = job.get("container")
    if isinstance(container, dict) and isinstance(container.get("image"), str):
        out.append(container["image"])
    elif isinstance(container, str):
        out.append(container)
    for step in job.get("steps") or []:
        if isinstance(step, dict) and isinstance(step.get("run"), str):
            out += _RUN_IMAGE.findall(step["run"])
    return out


def _normalized(kind: str, job: Any, *, without_script: bool = False) -> Any:
    """A job as it is compared: ``needs`` sorted and without test jobs (their order is the wiring's)."""
    if not isinstance(job, dict):
        return job
    job = copy.deepcopy(job)
    needs = job.get("needs")
    if isinstance(needs, str):
        needs = [needs]
    if isinstance(needs, list):
        kept = [n for n in needs if not pipelines.is_test_job(kind, pipelines._need_name(n))]
        job["needs"] = sorted(kept, key=lambda n: str(pipelines._need_name(n)))
    if without_script:
        if kind == "gitlab":
            job.pop("script", None)
        else:
            for step in job.get("steps") or []:
                if isinstance(step, dict) and isinstance(step.get("env"), dict):
                    step["env"].pop("LF_SCRIPT", None)
    return job


def _tools_of(kind: str, name: str, tools: list[str]) -> list[dict[str, Any]]:
    """The selected tools whose step runs in the generated job ``name``."""
    return [t for t in pipelines.step_tools(tools) if pipelines.tool_job(kind, t["id"]) == name]


def _text(job: Any) -> str:
    return json.dumps(job, sort_keys=True, ensure_ascii=False)


def _diff(job: str, kind: str, tools: list[str] | None = None, expected: str = "", actual: str = "") -> dict[str, Any]:
    return {"job": job, "kind": kind, "tools": tools or [], "expected": expected[:200], "actual": actual[:200]}


def _expected_text(
    kind: str, actual_ci: str | None, tools: list[str], default_branch: str, *, dast: bool = False, key: str = ""
) -> str:
    """The CI file with the standard Leuchtfeuer jobs, as an update of the scans would write it
    (``pipelines.CiFileError`` when the file can't be merged into)."""
    if kind == "github":
        text = pipelines.render_github(tools, default_branch, actual_ci, dast=dast, schedule_key=key)
    else:
        text = pipelines.render_gitlab(tools, actual_ci, dast=dast)
    # The generated test jobs write JUnit reports; the upload job needs (on GitHub downloads the reports of) them.
    text, _ = testjobs.upgrade_test_jobs(kind, text)
    return testjobs.wire(kind, text, list(testjobs.test_jobs_of(kind, actual_ci or "")))


def compare(
    kind: str,
    actual_ci: str | None,
    tools: list[str],
    default_branch: str = "main",
    *,
    dast: bool = False,
    key: str = "",
) -> dict[str, Any]:
    """Compare the Leuchtfeuer jobs of a CI file with the standard ones for ``tools``.

    Returns ``{"state", "differences"}`` (see the module docstring).
    """
    try:
        pipelines.existing_doc(actual_ci)
        expected_ci = _expected_text(kind, actual_ci, tools, default_branch, dast=dast, key=key)
    except pipelines.CiFileError as exc:
        return {"state": "unknown", "differences": [], "error": str(exc)}
    actual = _ours(kind, pipelines.load(actual_ci))
    if not actual:
        return {"state": "missing", "differences": []}
    expected_doc = pipelines.load(expected_ci)
    expected = _ours(kind, expected_doc)
    diffs: list[dict[str, Any]] = []
    if kind == "github":
        want, have = (expected_doc or {}).get("concurrency"), (pipelines.load(actual_ci) or {}).get("concurrency")
        if want != have:
            diffs.append(_diff("concurrency", "settings", expected=_text(want), actual=_text(have)))
    for name in testjobs.upgrade_test_jobs(kind, actual_ci or "")[1]:
        diffs.append(_diff(name, "script", expected="JUnit reports", actual="coverage only"))
    for name in expected:
        if name not in actual:
            diffs.append(_diff(name, "missing", [t["id"] for t in _tools_of(kind, name, tools)]))
    for name in actual:
        if name not in expected:
            diffs.append(_diff(name, "unexpected"))
    for name, want in expected.items():
        have = actual.get(name)
        if have is None or _normalized(kind, have) == _normalized(kind, want):
            continue
        job_diffs: list[dict[str, Any]] = []
        want_images, have_images = _images(kind, want), _images(kind, have)
        if want_images != have_images:
            job_diffs.append(_diff(name, "image", expected=", ".join(want_images), actual=", ".join(have_images)))
        text = _text(have)
        for tool in _tools_of(kind, name, tools):
            pinned = tool.get("version_policy") == "project" or tool["version"] in text
            # the line as generated: an older one may record the wrong output (it is no adaptation to the repository)
            recorded = json.dumps(pipelines.version_line(tool), ensure_ascii=False)[1:-1] in text
            if not (pinned and recorded):
                old_line = f"{tool['id']}.version" in text
                job_diffs.append(
                    _diff(
                        name,
                        "version",
                        [tool["id"]],
                        expected=tool["version"],
                        actual="" if recorded else "an older version line" if old_line else "no version line",
                    )
                )
        if not job_diffs:
            a, b = _normalized(kind, have, without_script=True), _normalized(kind, want, without_script=True)
            if a != b:
                keys = (
                    sorted(str(k) for k in {*a, *b} if a.get(k) != b.get(k))
                    if isinstance(a, dict) and isinstance(b, dict)
                    else []
                )
                job_diffs.append(_diff(name, "settings", expected=", ".join(keys)))
            elif name == pipelines.UPLOAD_JOB:
                job_diffs.append(_diff(name, "script"))
            else:
                job_diffs.append(_diff(name, "adapted", [t["id"] for t in _tools_of(kind, name, tools)]))
        diffs += job_diffs
    if not diffs:
        state = "current"
    elif all(d["kind"] == "adapted" for d in diffs):
        state = "adapted"
    else:
        state = "outdated"
    return {"state": state, "differences": diffs[:MAX_DIFFERENCES]}


def _script(kind: str, job: Any) -> Any:
    """The commands of a job (GitLab ``script``, GitHub the ``LF_SCRIPT`` of its steps)."""
    if not isinstance(job, dict):
        return None
    if kind == "gitlab":
        return job.get("script")
    return [
        s["env"].get("LF_SCRIPT")
        for s in job.get("steps") or []
        if isinstance(s, dict) and isinstance(s.get("env"), dict)
    ]


def _all_jobs(kind: str, doc: dict[str, Any]) -> dict[str, Any]:
    jobs = doc.get("jobs") if kind == "github" else doc
    return jobs if isinstance(jobs, dict) else {}


def propose(
    kind: str,
    actual_ci: str | None,
    tools: list[str],
    default_branch: str = "main",
    *,
    dast: bool = False,
    key: str = "",
) -> dict[str, Any]:
    """The CI file that brings the Leuchtfeuer jobs back to the standard, and what it changes.

    Returns the comparison (``state``, ``differences``) plus ``text`` (the new CI file; None when nothing
    needs to change), ``kept`` (jobs whose only difference is commands adapted to the repository: they
    stay as they are), ``carried`` (jobs regenerated for other settings, e.g. caches, that keep their
    adapted commands) and ``replaced`` (jobs that are regenerated although their commands were adapted:
    the reviewer must carry such adaptations over).
    """
    result = compare(kind, actual_ci, tools, default_branch, dast=dast, key=key)
    kept = [d["job"] for d in result["differences"] if d["kind"] == "adapted"]
    out: dict[str, Any] = {**result, "text": None, "kept": kept, "carried": [], "replaced": []}
    if result["state"] in ("current", "adapted", "unknown"):
        return out
    expected_text = _expected_text(kind, actual_ci, tools, default_branch, dast=dast, key=key)
    doc = pipelines.load(expected_text)
    old = pipelines.load(actual_ci) or {}
    if doc is None:
        return out
    new_jobs, old_jobs = _all_jobs(kind, doc), _all_jobs(kind, old)
    for name in kept:
        if name in old_jobs:
            new_jobs[name] = copy.deepcopy(old_jobs[name])
    kinds: dict[str, set[str]] = {}
    for d in result["differences"]:
        kinds.setdefault(d["job"], set()).add(d["kind"])
    # Only settings differ (caches, artifacts, …) but the commands are adapted: keep the commands, with the
    # template's cache setup they lack, so regenerating does not undo the adaptation.
    carried = sorted(
        n
        for n, k in kinds.items()
        if k == {"settings"}
        and n != pipelines.UPLOAD_JOB
        and n in old_jobs
        and n in new_jobs
        and _script(kind, old_jobs[n]) != _script(kind, new_jobs[n])
        and _carry_script(kind, new_jobs[n], old_jobs[n], pipelines.cache_lines(_tools_of(kind, n, tools)))
    )
    changed = {n for n, k in kinds.items() if k & {"image", "version", "settings"}} - set(carried)
    out["carried"] = carried
    out["replaced"] = sorted(
        n
        for n in changed
        if n in old_jobs and n in new_jobs and _script(kind, old_jobs[n]) != _script(kind, new_jobs[n])
    )
    text = pipelines.write(kind, doc, actual_ci) if kept or carried else expected_text
    out["text"] = None if text == actual_ci else text
    return out


def _with_lines(lines: list[str], extra: list[str]) -> list[str]:
    """``lines`` with the ``extra`` lines it lacks, after a leading ``mkdir`` (where the template has them)."""
    missing = [line for line in extra if line not in lines]
    at = 1 if lines and str(lines[0]).startswith("mkdir") else 0
    return [*lines[:at], *missing, *lines[at:]]


def _carry_script(kind: str, new_job: Any, old_job: Any, extra: list[str]) -> bool:
    """Put the team's commands into a regenerated job (plus the template lines ``extra`` they lack).

    False, and nothing changed, when the commands are not in the expected shape.
    """
    if not isinstance(new_job, dict) or not isinstance(old_job, dict):
        return False
    if kind == "gitlab":
        script = old_job.get("script")
        if not isinstance(script, list):
            return False
        new_job["script"] = _with_lines(list(script), extra)
        return True

    def run_steps(job: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            s
            for s in job.get("steps") or []
            if isinstance(s, dict) and isinstance(s.get("env"), dict) and isinstance(s["env"].get("LF_SCRIPT"), str)
        ]

    old_steps, new_steps = run_steps(old_job), run_steps(new_job)
    if len(old_steps) != 1 or len(new_steps) != 1:
        return False
    new_steps[0]["env"]["LF_SCRIPT"] = "\n".join(_with_lines(old_steps[0]["env"]["LF_SCRIPT"].split("\n"), extra))
    return True


def unified_diff(path: str, old: str | None, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            (old or "").splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"a/{path}" if old is not None else "/dev/null",
            tofile=f"b/{path}",
        )
    )


# --- the check ---------------------------------------------------------------------------------------
def selected_tools(db: Session, repo: Repository, config_text: str | None) -> list[str] | None:
    """The scans the repository runs: its .leuchtfeuer.yml with the server's profile for its languages."""
    doc = repoconfig.parse_config(config_text)
    if doc is None:
        return None
    profile, _ = profiles.effective(db, repo.project_id)
    return repoconfig.tools_in_config(doc, profile, repoconfig.stack_of(repo.languages or {}))


def check_upload(
    db: Session,
    repo: Repository,
    *,
    system: str,
    ci_text: str | None,
    config_text: str | None,
    ci_path: str | None = None,
) -> dict[str, Any]:
    """Compare an uploaded CI file with the standard and store the result on the repository.

    Returns the stored result plus ``diff`` (empty when nothing needs to change), ``kept``, ``carried`` and
    ``replaced`` (what a regeneration keeps from the team's jobs).
    """
    path = ci_path or repoconfig.ci_file_path(system)
    result: dict[str, Any] = {
        "state": "unknown",
        "checked_at": utcnow().isoformat(),
        "standard": standard(),
        "catalog_version": catalog_version(),
        "ci_path": path,
        "differences": [],
        "error": "",
    }
    out: dict[str, Any] = {"diff": "", "kept": [], "carried": [], "replaced": []}
    tools = selected_tools(db, repo, config_text)
    if tools is None:
        result["error"] = "No valid .leuchtfeuer.yml was uploaded, so the scans the repository runs are unknown."
    else:
        dast = repoconfig.dast_target(repoconfig.parse_config(config_text)) is not None
        proposal = propose(system, ci_text, tools, repo.default_branch, dast=dast, key=str(repo.id))
        result.update({"state": proposal["state"], "differences": proposal["differences"]})
        result["error"] = proposal.get("error", "")
        out.update({"kept": proposal["kept"], "carried": proposal["carried"], "replaced": proposal["replaced"]})
        if proposal["text"] is not None:
            out["diff"] = unified_diff(path, ci_text, proposal["text"])
    repo.pipeline_check = result
    return {**result, **out}
