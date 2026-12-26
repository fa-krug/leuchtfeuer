"""Why a pipeline with the Leuchtfeuer jobs failed, and the changes to the CI files that fix it.

A red pipeline is not the same as a broken Leuchtfeuer setup: the team's own jobs may fail, or tests that
already failed before. The diagnosis therefore looks at the failed *jobs*, gives each a role and names its cause.

Which failed jobs count (:func:`failed_jobs`): the jobs the generator owns always, also when they are allowed to
fail (the scan jobs are, so a broken scan does not block the team's pipeline, but it is still Leuchtfeuer's
setup that fails); any other job unless it may fail, ``allow_failure`` (GitLab) or ``continue-on-error``
(GitHub), as the CI system reported it, else as the CI file says (:func:`may_fail`).

Roles (:func:`role_of`): ``scan`` (``leuchtfeuer:<key>`` / ``lf-<key>``), ``upload`` (the job ``leuchtfeuer``,
which also runs ``leuchtfeuer daily`` on the scheduled run), ``dast`` (the scheduled DAST job), ``report`` (the
job that runs ``leuchtfeuer report-failure``), ``test`` (``leuchtfeuer:test:…`` / ``lf-test-…``, the team's once
committed) and ``own``.

Causes:

* ``leuchtfeuer``: a job Leuchtfeuer generated fails (a scan job, the DAST or the failure job, a daily check, a
  test job copied with coverage options or created). Scans and test jobs get a fix: the scan is turned off (in a
  job several scanners share, only those its log names as failed), the copied test job is replaced by the team's
  original again, a created test job is removed. A scan job that failed for a reason of the runner (its image,
  memory, disk, the job's timeout) gets none: turning the scan off would not help.
* ``upload``: the ``leuchtfeuer`` job failed before a scan arrived (variables, server, network), or after it for
  a known reason; the log and ``leuchtfeuer doctor`` tell why, a change to the CI file cannot fix it.
* ``gate``: the ``leuchtfeuer`` job uploaded the scan and then failed the quality gate, as designed.
* ``tests``: the tests themselves fail; they (or the original job a Leuchtfeuer copy was made from)
  failed before as well.
* ``own``: a job of the team that Leuchtfeuer did not generate.

Known causes (:func:`known_cause`): the end of a failed job's log is matched against a fixed list of messages
(those of the ``leuchtfeuer`` CLI and the generated scripts, and the CI systems' own for image pulls, memory,
disk, timeouts and runners); a match sharpens the detail. Logs are only matched, never quoted in a diagnosis.

The failure job failing raises no report of its own (:func:`actionable`): a broken report must not report itself
again and again. Everything here works on job names, CI files and log tails; nothing runs code from the
repository.
"""

from __future__ import annotations

import copy
import functools
import re
from collections.abc import Callable
from typing import Any, Final

import yaml

from app.core import yamlsafe
from app.core.catalog import load_catalog, tools_by_id
from app.services import pipelines
from app.services.testjobs import GITLAB_RESERVED

FAILED: Final = frozenset({"failed", "failure", "timed_out", "startup_failure"})
PASSED: Final = frozenset({"success", "passed"})
# Causes Leuchtfeuer's jobs are responsible for.
OURS: Final = frozenset({"leuchtfeuer", "upload"})
FIX_KINDS: Final = ("disable_scan", "restore_test", "remove_test")
#: Roles of the jobs the generator owns: their failures count even when the job may fail.
GENERATED: Final = frozenset({"scan", "upload", "dast", "report"})
#: How much of the end of a job's log is matched against the known causes.
LOG_BYTES: Final = 64 * 1024

# A job (a GitLab job, a GitHub Actions job of a workflow run) is a dict: ``name`` as the CI system shows it,
# ``status`` (GitLab job status or GitHub conclusion; missing: failed), ``url``, ``allow_failure`` (missing or
# None: unknown, then the CI file decides) and ``log_tail`` (the end of its log).
BeforeLookup = Callable[[str | None], tuple[str, list[dict[str, Any]]] | None]
LogLookup = Callable[[dict[str, Any]], str | None]
# The last line of a shared scan job (pipelines.step_script): the ids of the scans that failed.
_FAILED_STEPS = re.compile(r"Failed steps:((?: [A-Za-z0-9_.-]+)+) \(the other reports were written\)")


# --- known causes in a job's log ---------------------------------------------------------------------------
_CONNECTION = (
    r"connection refused|no such host|i/o timeout|network is unreachable|connection reset by peer|"
    r"TLS handshake|x509: |certificate signed by unknown authority|Could not resolve host|bad address|"
    # the CLI's own wording for an HTTP request that got no answer in time ("cannot reach … (no answer within …)")
    r"Client\.Timeout exceeded|cannot reach \S+ \(no answer within"
)
_SERVER_JOBS = ("upload", "report")
_KNOWN: Final[tuple[tuple[str, tuple[str, ...] | None, str, str], ...]] = (
    # (code, the roles it applies to (None: every role), pattern, what it means). The first match wins: the
    # messages of a role come before the runner's reasons.
    ("gate", ("upload",), r"the quality gate failed", "the quality gate failed: see the scan"),
    (
        "variables",
        ("upload", "report", "dast"),
        r"LEUCHTFEUER_URL and LEUCHTFEUER_TOKEN\b.*must be set|no server URL|no token: ",
        "LEUCHTFEUER_URL or LEUCHTFEUER_TOKEN is not set for this job (GitLab: protected variables reach only "
        "protected branches and tags; GitHub: secrets do not reach pull requests from forks)",
    ),
    (
        "cli_download",
        _SERVER_JOBS,
        r"Cannot download the Leuchtfeuer CLI",
        "the job could not download the CLI from the server: check LEUCHTFEUER_URL and that the server is up",
    ),
    (
        "cli_checksum",
        _SERVER_JOBS,
        r"does not match the server's SHA256SUMS",
        "the downloaded CLI does not match the server's SHA256SUMS (an error page of a proxy, or a cut download)",
    ),
    (
        "token_rejected",
        _SERVER_JOBS,
        r"\bHTTP 401\b",
        "the server rejected LEUCHTFEUER_TOKEN (revoked, expired or of another server): set a new CI token of "
        "this repository",
    ),
    (
        "token_refused",
        _SERVER_JOBS,
        r"\bHTTP 403\b",
        "the server refused the request with this token (a token of another repository, or one that may not "
        "upload): use this repository's CI token",
    ),
    (
        "server_error",
        _SERVER_JOBS,
        r"\bHTTP 5\d\d\b",
        "the server answered with an error: retry the job; the server's log says why",
    ),
    (
        "server_timeout",
        ("upload",),
        r"timed out waiting for the scan result|did not finish within",
        "the server did not finish the scan in time (`wait.timeout_seconds` in `.leuchtfeuer.yml`): retry the "
        "job, or raise the timeout",
    ),
    (
        "server_unreachable",
        _SERVER_JOBS,
        _CONNECTION,
        "the runner cannot reach the Leuchtfeuer server (LEUCHTFEUER_URL, DNS, a proxy or firewall, its certificate)",
    ),
    (
        "daily",
        ("upload",),
        r"\d+ daily check\(s\) failed",
        "a daily check of the scheduled run failed (`leuchtfeuer daily`: the lines marked ✗ in the log say which)",
    ),
    (
        "dast_target",
        ("dast",),
        r"no target: set dast\.target|dast\.target \S+ is not a URL",
        "`.leuchtfeuer.yml` names no valid `dast.target`: set it to the staging target's URL (without one the "
        "pipeline needs no DAST job)",
    ),
    (
        "dast_identity",
        ("dast",),
        r"dast\.identities\[[^\]]*\]\.\w+: .*(?:is not set|must be a CI variable)",
        "a test user's credentials are missing: the LF_DAST_* CI variables that `dast.identities` in "
        "`.leuchtfeuer.yml` names must be set for the scheduled pipeline",
    ),
    (
        "dast_login",
        ("dast",),
        r"identity login failed|login failed",
        "a test user's login at the staging target failed (credentials, the login form, a second factor): check "
        "`dast.identities` in `.leuchtfeuer.yml` and the LF_DAST_* variables",
    ),
    (
        "dast_token",
        ("dast",),
        r"upload: HTTP 40[13]\b",
        "the server refused the results: LEUCHTFEUER_TOKEN of the scheduled pipeline is not a valid CI token of "
        "this repository",
    ),
    (
        "dast_server",
        ("dast",),
        rf"upload: .*(?:{_CONNECTION})",
        "the runner cannot reach the Leuchtfeuer server to upload the results (LEUCHTFEUER_URL, DNS, a proxy or "
        "firewall)",
    ),
    (
        "dast_unreachable",
        ("dast",),
        rf"{_CONNECTION}|context deadline exceeded",
        "the runner cannot reach the staging target `dast.target` (down, DNS, a firewall, its certificate)",
    ),
    (
        "jobs_unknown",
        None,
        r"The failed jobs are unknown: give report-failure",
        "`leuchtfeuer report-failure` could not list the pipeline's failed jobs: on GitLab give it "
        "LEUCHTFEUER_GITLAB_TOKEN (read_api), on GitHub the workflow needs the permission `actions: read`",
    ),
    (
        "image_pull",
        None,
        r"pull access denied|manifest unknown|toomanyrequests|ErrImagePull|ImagePullBackOff|failed to pull image|"
        r"Error response from daemon: .*(?:not found|unauthorized)",
        "the job's image could not be pulled (a registry's rate limit, a missing tag, a registry the runner "
        "cannot reach): retry the job, or pull the images through a mirror",
    ),
    (
        "out_of_memory",
        None,
        r"OOMKilled|out of memory|exit code 137\b|(?:^|\s)Killed\s*$",
        "the job ran out of memory on the runner",
    ),
    ("disk_full", None, r"No space left on device", "the runner ran out of disk space"),
    (
        "timeout",
        None,
        r"execution took longer than|exceeded the maximum execution time|job's timeout",
        "the job ran into its timeout (`timeout` on GitLab, `timeout-minutes` on GitHub)",
    ),
    (
        "runner",
        None,
        r"runner_system_failure|received a shutdown signal|lost communication with the server",
        "the runner failed (it shut down or lost its connection): retry the job",
    ),
)
KNOWN_CAUSES: Final = tuple(
    (code, roles, re.compile(pattern, re.IGNORECASE | re.MULTILINE), text) for code, roles, pattern, text in _KNOWN
)
#: Known causes that are the runner's, not the job's: a scan that failed for one of them is not turned off.
RUNNER_CAUSES: Final = frozenset({"image_pull", "out_of_memory", "disk_full", "timeout", "runner"})


def known_cause(role: str, log: str | None, status: str = "") -> tuple[str, str] | None:
    """The first known cause the end of a job's log shows for a job of ``role``: (code, what it means). A job the
    CI system reports as ``timed_out`` ran into its timeout."""
    tail = (log or "")[-LOG_BYTES:]
    for code, roles, pattern, text in KNOWN_CAUSES:
        if (roles is None or role in roles) and pattern.search(tail):
            return code, text
    if status == "timed_out":
        return next((code, text) for code, _, _, text in KNOWN_CAUSES if code == "timeout")
    return None


# --- which job of the CI file a provider's job is ----------------------------------------------------------
def _matches(display: str, name: str) -> bool:
    """A provider's job name for a CI job: the same, or with a matrix or parallel suffix."""
    if not name:
        return False
    if display == name:
        return True
    rest = display[len(name) :] if display.startswith(name) else None
    return rest is not None and (
        rest.startswith(" (") or rest.startswith(": [") or re.fullmatch(r" \d+/\d+", rest) is not None
    )


def _jobs(kind: str, doc: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(doc, dict):
        return {}
    if kind == "github":
        jobs = doc.get("jobs")
        return {str(k): v for k, v in jobs.items() if isinstance(v, dict)} if isinstance(jobs, dict) else {}
    return {
        str(k): v
        for k, v in doc.items()
        if isinstance(v, dict) and not str(k).startswith(".") and str(k) not in GITLAB_RESERVED
    }


@functools.lru_cache(maxsize=8)
def _file_jobs(kind: str, ci_text: str | None) -> dict[str, Any]:
    """The CI file's jobs, parsed once per file (callers only read them)."""
    return _jobs(kind, pipelines.load(ci_text))


def display_name(kind: str, key: str, job: dict[str, Any]) -> str:
    if kind == "github" and isinstance(job.get("name"), str) and job["name"].strip():
        return job["name"]
    return key


def job_key(kind: str, display: str, ci_text: str | None) -> str:
    """The CI file's job behind a provider's job name ("" if the file does not have it)."""
    jobs = _file_jobs(kind, ci_text)
    found = [(len(name), key) for key, job in jobs.items() if _matches(display, name := display_name(kind, key, job))]
    return max(found)[1] if found else ""


def role_of(kind: str, key: str) -> str:
    """scan | upload | dast | report | test | own (see the module docstring)."""
    if not key:
        return "own"
    if key == pipelines.UPLOAD_JOB:
        return "upload"
    if pipelines.is_test_job(kind, key):
        return "test"
    if key == pipelines.job_name(kind, pipelines.DAST_KEY):
        return "dast"
    if key == pipelines.job_name(kind, pipelines.FAILURE_KEY):
        return "report"
    if pipelines.is_leuchtfeuer_job(kind, key):
        return "scan"
    return "own"


def tool_of(kind: str, key: str) -> str:
    return key[3:] if kind == "github" else key.split(":", 1)[-1]


def tools_of(kind: str, key: str, ci_text: str | None) -> list[str]:
    """The scanners a Leuchtfeuer scan job runs: its tool, or for a job shared by the tools of one image
    (``lf-node``, ``leuchtfeuer:python``) those whose report its script writes."""
    name = tool_of(kind, key)
    catalog = load_catalog()["tools"]
    if any(t["id"] == name for t in catalog):
        return [name]
    group = [t["id"] for t in catalog if pipelines.job_key(t) == name]
    job = _file_jobs(kind, ci_text).get(key)
    if job is None:
        return group
    text = yaml.safe_dump(job, width=10_000)
    return [t for t in group if f"$LF_REPORTS/{t}." in text] or group


def failed_steps(log: str | None, tools: list[str]) -> list[str]:
    """The scans of a shared job its log names as failed (only ids of that job's tools), in job order."""
    found = _FAILED_STEPS.findall(log or "")
    if not found:
        return []
    named = set(found[-1].split())
    return [t for t in tools if t in named]


def may_fail(kind: str, key: str, ci_text: str | None) -> bool:
    """The CI file lets the job fail without failing the pipeline: ``allow_failure: true`` or ``allow_failure:
    {exit_codes: …}`` (GitLab), ``continue-on-error: true`` (GitHub; an expression counts as not allowed)."""
    job = _file_jobs(kind, ci_text).get(key) if key else None
    if not isinstance(job, dict):
        return False
    if kind == "github":
        return job.get("continue-on-error") is True
    value = job.get("allow_failure")
    return value is True or isinstance(value, dict)


def _name(job: dict[str, Any]) -> str:
    return str(job.get("name") or "")


def _status(job: dict[str, Any]) -> str:
    return str(job.get("status") or "failed")


def _result(jobs: list[dict[str, Any]], name: str) -> str:
    """passed | failed | "" (not in that pipeline) for the jobs of one CI job."""
    found = [j for j in jobs if _matches(_name(j), name)]
    if any(_status(j) in FAILED and not j.get("allow_failure") for j in found):
        return "failed"
    if found and all(_status(j) in PASSED for j in found):
        return "passed"
    return ""


def failed_jobs(kind: str, jobs: list[dict[str, Any]], ci_text: str | None) -> list[dict[str, Any]]:
    """The failed jobs that count: the generator's always (also when they may fail), any other job unless it may
    fail (``allow_failure`` as the CI system reported it, else the CI file: :func:`may_fail`)."""
    out = []
    for j in jobs:
        if _status(j) not in FAILED:
            continue
        key = job_key(kind, _name(j), ci_text)
        if role_of(kind, key) in GENERATED:
            out.append(j)
            continue
        allowed = j.get("allow_failure")
        if allowed is None:
            allowed = may_fail(kind, key, ci_text)
        if not allowed:
            out.append(j)
    return out


# --- diagnosis -----------------------------------------------------------------------------------------------
def diagnose(
    kind: str,
    jobs: list[dict[str, Any]],
    *,
    ci_text: str | None,
    scan_received: bool,
    ci_path: str = "",
    tests: list[dict[str, Any]] | None = None,
    workflows: dict[str, str] | None = None,
    before: BeforeLookup | None = None,
    logs: LogLookup | None = None,
) -> list[dict[str, Any]]:
    """One entry per failed job that counts (:func:`failed_jobs`): what it is, why it failed and the fix (if
    Leuchtfeuer can make one). An entry has ``name``, ``url``, ``job``, ``role``, ``cause``, ``detail``, ``fix``
    and ``before``, plus ``known`` (the code of a known cause in its log) and what its fix needs.

    ``tests`` are the outcomes of the generated test jobs (``testjobs.Plan.outcomes``), ``workflows`` the team's
    other GitHub workflows as they were before the Leuchtfeuer jobs were added, ``before(workflow)`` the pipeline
    of the default branch before that (GitHub: of that workflow file) as ``(url, jobs)``; without them nothing is
    compared. ``logs(job)`` reads a job's log (None: not readable; default: its ``log_tail``).
    """
    tests = tests or []
    workflows = workflows or {}
    read_log: LogLookup = logs or (lambda job: job.get("log_tail"))
    catalog = tools_by_id()
    cache: dict[str | None, tuple[str, list[dict[str, Any]]] | None] = {}

    def earlier(workflow: str | None, name: str) -> tuple[str, str]:
        if before is None:
            return "", ""
        if workflow not in cache:
            cache[workflow] = before(workflow)
        found = cache[workflow]
        return ("", "") if found is None else (_result(found[1], name), found[0])

    def names(tools: list[str]) -> str:
        return ", ".join((catalog.get(t) or {}).get("name", t) for t in tools)

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for j in failed_jobs(kind, jobs, ci_text):
        display = _name(j)
        key = job_key(kind, display, ci_text)
        if key and key in seen:  # matrix or parallel jobs: one entry per CI job
            continue
        seen.add(key or display)
        role = role_of(kind, key)
        entry: dict[str, Any] = {
            "name": display,
            "url": str(j.get("url") or ""),
            "job": key,
            "role": role,
            "before": "",
            "fix": "",
        }
        log = read_log(j)
        known = known_cause(role, log, _status(j))
        code, text = known or ("", "")
        if code:
            entry["known"] = code
        workflow = ci_path if kind == "github" else None
        if role == "scan":
            tools = tools_of(kind, key, ci_text) or [tool_of(kind, key)]
            if code in RUNNER_CAUSES:
                if code == "out_of_memory" and len(tools) > 1:
                    text += "; the CI variable LF_PARALLEL=1 runs the job's scans one after another"
                entry.update(
                    cause="leuchtfeuer",
                    detail=f"the job of the {names(tools)} scan{'s' if len(tools) > 1 else ''} failed for a reason "
                    f"of the runner, not of the scans: {text}",
                )
            elif len(tools) > 1:
                # A shared job: which of its scans failed is only in the job's log.
                failed = failed_steps(log, tools)
                if failed:
                    entry.update(
                        tools=failed,
                        cause="leuchtfeuer",
                        fix="disable_scan",
                        detail=(
                            f"{names(failed)} failed in this repository (the job's log names the failed scans); "
                            "the fix turns them off until they work here, the other scans of the job keep running"
                        ),
                    )
                else:
                    entry.update(
                        cause="leuchtfeuer",
                        detail=(
                            f"a scan in this shared job fails ({names(tools)}); the end of its log names the failed "
                            "ones (Failed steps: …): turn those off in `.leuchtfeuer.yml`"
                        ),
                    )
            else:
                entry.update(
                    tool=tools[0],
                    cause="leuchtfeuer",
                    fix="disable_scan",
                    detail=f"the {names(tools)} scan fails in this repository; the fix turns it off until it works "
                    "here",
                )
        elif role == "upload":
            if code == "gate" or (scan_received and not code):
                entry.update(cause="gate", detail="the scan was uploaded, then the quality gate failed: see the scan")
            elif code == "daily" and scan_received:
                entry.update(cause="leuchtfeuer", detail=f"the scan was uploaded and checked, then {text}")
            elif code and code != "daily":
                prefix = "the scan was uploaded, then the job failed" if scan_received else "the upload job failed"
                entry.update(cause="upload", detail=f"{prefix}: {text}; `leuchtfeuer doctor` checks the setup")
            else:
                entry.update(
                    cause="upload",
                    detail=(
                        "the upload job failed before a scan arrived: its log says why; run `leuchtfeuer doctor` with "
                        "the same variables"
                    ),
                )
        elif role == "dast":
            entry.update(
                cause="leuchtfeuer",
                detail="the scheduled dynamic test of the staging target failed: "
                + (
                    text
                    or "its log says why (the target `dast.target` in `.leuchtfeuer.yml` not reachable, a test user's "
                    "login, the upload of the results)"
                ),
            )
        elif role == "report":
            entry.update(
                cause="leuchtfeuer",
                detail="the job that reports a failed pipeline to Leuchtfeuer failed itself: "
                + (
                    text
                    or "its log says why; `leuchtfeuer doctor` checks LEUCHTFEUER_URL, LEUCHTFEUER_TOKEN and the "
                    "connection"
                )
                + "; it raises no report of its own",
            )
        elif code == "jobs_unknown":
            entry.update(cause="leuchtfeuer", detail=text)
        elif role == "test":
            outcome = next((o for o in tests if o.get("target") == key and o.get("action") != "used"), None)
            action = (outcome or {}).get("action")
            if action == "copied":
                original, file = _original(kind, outcome or {})
                if kind == "github":
                    wf_job = _jobs(kind, pipelines.load(workflows.get(file))).get(original) or {}
                    result, url = earlier(file, display_name(kind, original, wf_job))
                else:
                    result, url = earlier(None, original)
                entry.update(original=original, file=file, before=result)
                if result == "failed":
                    entry.update(
                        cause="tests", detail=f"the tests fail: your job {original} failed before as well ({url})."
                    )
                else:
                    earlier_run = "passed before" if result == "passed" else "ran before without coverage"
                    detail = (
                        f"the copy of your job {original} with coverage and JUnit options fails, while the original "
                        f"{earlier_run}; the fix brings back your original job"
                    )
                    entry.update(cause="leuchtfeuer", fix="restore_test", detail=detail)
            elif action == "created":
                entry.update(
                    cause="leuchtfeuer",
                    fix="remove_test",
                    detail=(
                        "the test job Leuchtfeuer created fails (it may lack services or setup the tests need); the "
                        "fix removes it"
                    ),
                )
            elif action == "modified":
                entry.update(
                    cause="leuchtfeuer",
                    detail="Leuchtfeuer added coverage options to this job (rewire); remove them if they break it",
                )
            else:  # a Leuchtfeuer test job from an earlier setup: the team's tests now
                result, url = earlier(workflow, _base_name(display) if kind == "github" else key)
                detail = (
                    "the tests in this job fail; the job was in the pipeline before this change and failed there as "
                    f"well ({url})"
                    if result == "failed"
                    else "the tests in this job fail; the job was in the pipeline before this change"
                )
                entry.update(before=result, cause="tests", detail=detail)
        else:
            modified = next((o for o in tests if o.get("action") == "modified" and o.get("target") == key), None)
            name = display if kind == "github" else (key or display)
            result, url = earlier(workflow, _base_name(name))
            entry["before"] = result
            if modified:
                entry.update(
                    cause="leuchtfeuer",
                    detail=(
                        "Leuchtfeuer added coverage options to this job of yours (rewire); remove them if they break it"
                    ),
                )
            else:
                detail = (
                    f"your own job; Leuchtfeuer did not change it, and it failed before as well ({url})"
                    if result == "failed"
                    else "your own job; Leuchtfeuer did not change it"
                )
                entry.update(cause="own", detail=detail)
        if code and role in ("test", "own") and code != "jobs_unknown":
            entry["detail"] = f"{entry['detail']}; {text}"
        out.append(entry)
    return out


def _base_name(name: str) -> str:
    m = re.match(r"^(.*?)(?: \(.*\)|: \[.*\]| \d+/\d+)$", name)
    return m.group(1) if m else name


def _original(kind: str, outcome: dict[str, Any]) -> tuple[str, str]:
    """The team's job a Leuchtfeuer test job was copied from, and (GitHub) its workflow file."""
    if kind == "github":
        label = str(outcome.get("job") or "")
        return (label.split(": ", 1)[1] if ": " in label else label), str(outcome.get("file") or "")
    return str(outcome.get("job") or ""), ""


def actionable(diagnosis: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The entries a ``pipeline_failed`` report is raised for: not a failed quality gate (``gate_failed`` covers
    it), not the failure job itself (it would report its own failure again and again)."""
    return [d for d in diagnosis if d.get("cause") != "gate" and d.get("role") != "report"]


CAUSE_TEXTS: Final[dict[str, str]] = {
    "leuchtfeuer": "a job Leuchtfeuer generated fails here",
    "upload": "the upload to Leuchtfeuer failed",
    "gate": "the quality gate failed on the uploaded scan",
    "tests": "the tests themselves fail",
    "own": "a job of the team fails",
}
FIX_TEXTS: Final[dict[str, str]] = {
    "disable_scan": "turn the scan off in `.leuchtfeuer.yml` and take it out of its job",
    "restore_test": "remove Leuchtfeuer's copy of the test job and bring back the original",
    "remove_test": "remove the test job Leuchtfeuer created",
}


def describe(diagnosis: list[dict[str, Any]]) -> str:
    """The diagnosis as plain text, one line per job: its cause, the detail and the fix."""
    lines = []
    for d in diagnosis:
        cause = str(d.get("cause") or "own")
        line = f"- {d.get('name') or d.get('job') or '?'}: {CAUSE_TEXTS.get(cause, cause)}"
        if d.get("detail"):
            line += f": {d['detail']}"
        if d.get("fix") in FIX_TEXTS:
            line += f". Fix: {FIX_TEXTS[d['fix']]}"
        lines.append(line)
    return "\n".join(lines)


def fixes_of(diagnosis: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The fixes Leuchtfeuer can make for a diagnosis (one per job)."""
    out = []
    for d in diagnosis:
        if d.get("fix") in FIX_KINDS:
            fix = {"kind": d["fix"], "job": d["job"], "detail": d.get("detail", "")}
            for key in ("tool", "tools", "original", "file"):
                if d.get(key):
                    fix[key] = d[key]
            out.append(fix)
    return out


def fix_keys(fix: dict[str, Any]) -> set[str]:
    """What a fix changes: per job, and per scan for a scan (a shared job can lose one scan after another)."""
    if fix.get("kind") == "disable_scan":
        return {f"{fix.get('job')}:{t}" for t in fix.get("tools") or [fix.get("tool") or ""]}
    return {str(fix.get("job") or "")}


def new_fixes(fixes: list[dict[str, Any]], done: set[str]) -> list[dict[str, Any]]:
    """The fixes not made in an earlier round: a job that fails again after its fix is not fixed twice."""
    return [f for f in fixes if not fix_keys(f) <= done]


# --- the fix -------------------------------------------------------------------------------------------------
def _needs_list(job: dict[str, Any], ref: str = "needs") -> list[Any] | None:
    items = job.get(ref)
    if isinstance(items, str):
        return [items]
    return list(items) if isinstance(items, list) else None


def _drop_need(jobs: dict[str, Any], name: str) -> None:
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        for ref in ("needs", "dependencies"):
            items = _needs_list(job, ref)
            if items is not None and any(pipelines.need_name(i) == name for i in items):
                job[ref] = [i for i in items if pipelines.need_name(i) != name]


def _gitlab_restore(doc: dict[str, Any], target: str, original: str) -> bool:
    pattern = re.compile(rf"\.{re.escape(original)}(?:-(\d+))?")
    # Hidden under the first free name (testjobs._unique): with a team's `.<job>` already there, ours is the
    # highest numbered one.
    hidden_keys = [
        (int(m.group(1) or 1), k) for k in doc if isinstance(k, str) and (m := pattern.fullmatch(k)) is not None
    ]
    hidden = max(hidden_keys)[1] if hidden_keys else None
    if hidden is None or original in doc:
        return False
    rebuilt: dict[str, Any] = {}
    for key, value in doc.items():
        if key == target:
            continue
        rebuilt[original if key == hidden else key] = value
    for key, job in rebuilt.items():
        if not isinstance(job, dict) or key == original:
            continue
        for ref in ("needs", "dependencies"):
            items = _needs_list(job, ref)
            if items is None:
                continue
            if key == pipelines.UPLOAD_JOB:  # the upload job only needed the copy for its reports
                job[ref] = [i for i in items if pipelines.need_name(i) != target]
                continue
            job[ref] = [
                original
                if i == target
                else ({**i, "job": original} if isinstance(i, dict) and i.get("job") == target else i)
                for i in items
            ]
        ext = job.get("extends")
        if ext == hidden:
            job["extends"] = original
        elif isinstance(ext, list):
            job["extends"] = [original if e == hidden else e for e in ext]
    doc.clear()
    doc.update(rebuilt)
    return True


_DISABLED = re.compile(
    r"^(?P<indent>\s*)if: \$\{\{ false \}\}  # Leuchtfeuer: runs as (?P<target>\S+) in leuchtfeuer\.yml"
    r"(?: \(was: (?P<was>.*)\))?\s*$"
)


def enable_github_job(text: str, original: str, target: str) -> str | None:
    """Undo the generated `if: ${{ false }}` on a team's workflow job; None if it is not disabled that way."""
    before = pipelines.load(text)
    if before is None or not isinstance((before.get("jobs") or {}).get(original), dict):
        return None
    lines = text.split("\n")
    out: list[str] = []
    changed = False
    for line in lines:
        m = _DISABLED.match(line)
        if m and m.group("target") == target and not changed:
            changed = True
            if m.group("was") is not None:
                out.append(f"{m.group('indent')}if: {m.group('was')}")
            continue
        out.append(line)
    candidate = "\n".join(out)
    after = pipelines.load(candidate) if changed else None
    if after is not None:
        expected = copy.deepcopy(before)
        job = expected["jobs"][original]
        if after["jobs"][original].get("if") is None:
            job.pop("if", None)
        else:
            job["if"] = after["jobs"][original]["if"]
        if after == expected:
            return candidate
    job = before["jobs"][original]
    if not _is_false(job.get("if")):
        return None
    doc = copy.deepcopy(before)  # unusual layout: rewrite the file (comments are lost)
    doc["jobs"][original].pop("if", None)
    return pipelines.dump(doc)


def _is_false(cond: Any) -> bool:
    return cond is False or (
        isinstance(cond, str) and re.fullmatch(r"\s*(?:\$\{\{\s*)?false(?:\s*\}\})?\s*", cond) is not None
    )


def disable_tool(config_text: str, tool: str) -> str:
    """`.leuchtfeuer.yml` with ``tools.<tool>.enabled: false``; the rest of the file stays as written."""
    lines = config_text.rstrip("\n").split("\n")
    start = next((i for i, line in enumerate(lines) if re.match(r"tools\s*:\s*(#.*)?$", line)), None)
    if start is None:
        at = next((i + 1 for i, line in enumerate(lines) if re.match(r"version\s*:", line)), 0)
        lines[at:at] = ["tools:", f"  {tool}:", "    enabled: false"]
        return "\n".join(lines) + "\n"
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or lines[end][:1] in {" ", "\t"}):
        end += 1
    key = re.compile(rf"^(\s+)[\"']?{re.escape(tool)}[\"']?\s*:\s*(#.*)?$")
    for i in range(start + 1, end):
        m = key.match(lines[i])
        if not m:
            continue
        indent = len(m.group(1))
        for k in range(i + 1, end):
            line = lines[k]
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                break
            e = re.match(r"^(\s+)enabled\s*:\s*\S+(\s*#.*)?$", line)
            if e:
                lines[k] = f"{e.group(1)}enabled: false{e.group(2) or ''}"
                return "\n".join(lines) + "\n"
        lines.insert(i + 1, " " * (indent + 2) + "enabled: false")
        return "\n".join(lines) + "\n"
    lines.insert(start + 1, f"  {tool}:")
    lines.insert(start + 2, "    enabled: false")
    return "\n".join(lines) + "\n"


def tool_enabled(config_text: str | None, tool: str) -> bool | None:
    try:
        doc = yamlsafe.load(config_text or "")
    except yaml.YAMLError:
        return None
    tools = doc.get("tools") if isinstance(doc, dict) else None
    cfg = tools.get(tool) if isinstance(tools, dict) else None
    return cfg.get("enabled") if isinstance(cfg, dict) else None


def _keep_scans(kind: str, job: Any, tools: list[str]) -> bool:
    """Rewrite a shared scan job's script so it runs only ``tools``; False if the job is not laid out as
    Leuchtfeuer generates it (then the whole job goes)."""
    group = pipelines.step_tools(tools)
    if not isinstance(job, dict) or not group:
        return False
    if kind == "gitlab":
        if not isinstance(job.get("script"), list):
            return False
        job["script"] = pipelines.step_script(group)
        return True
    step = next(
        (s for s in job.get("steps") or [] if isinstance(s, dict) and "LF_SCRIPT" in (s.get("env") or {})), None
    )
    if step is None:
        return False
    step["env"]["LF_SCRIPT"] = pipelines._block(pipelines.step_script(group))
    step["name"] = ", ".join(f"{t['name']} {t['version']}" for t in group)
    job["name"] = "Leuchtfeuer: " + ", ".join(t["name"] for t in group)
    return True


def apply_fixes(
    kind: str, files: dict[str, str | None], fixes: list[dict[str, Any]], *, ci_path: str, config_path: str
) -> tuple[dict[str, str], list[str]]:
    """The changed files for ``fixes`` (from the ``files`` of the branch they go to) and what could not be done."""
    out: dict[str, str] = {}
    problems: list[str] = []
    doc = pipelines.load(files.get(ci_path))
    if doc is None:
        return {}, [f"{ci_path} could not be read"]
    before = copy.deepcopy(doc)
    jobs = doc.get("jobs") if kind == "github" else doc
    if not isinstance(jobs, dict):
        return {}, [f"{ci_path} has no jobs"]
    config = files.get(config_path)
    for fix in fixes:
        name = fix.get("job") or ""
        if fix["kind"] == "disable_scan":
            off = list(fix.get("tools") or [fix.get("tool") or tool_of(kind, name)])
            if name in jobs:
                rest = [t for t in tools_of(kind, name, files.get(ci_path)) if t not in off]
                if not (rest and _keep_scans(kind, jobs[name], rest)):
                    del jobs[name]
                    _drop_need(jobs, name)
            for tool in off:
                if config is not None and tool_enabled(config, tool) is not False:
                    config = disable_tool(config, tool)
        elif fix["kind"] == "remove_test":
            if name in jobs:
                del jobs[name]
                _drop_need(jobs, name)
        elif fix["kind"] == "restore_test":
            original = fix.get("original") or ""
            if kind == "gitlab":
                if not _gitlab_restore(jobs, name, original):
                    problems.append(f"the hidden original of {name} (.{original}) was not found; restore it yourself")
                continue
            path = fix.get("file") or ""
            text = files.get(path)
            if text is None:
                problems.append(f"{path} could not be read; re-enable {original} there yourself")
                continue
            enabled = enable_github_job(out.get(path, text), original, name)
            if enabled is None:
                problems.append(f"{original} in {path} is not disabled by Leuchtfeuer; check it yourself")
                continue
            out[path] = enabled
            if name in jobs:
                del jobs[name]
                _drop_need(jobs, name)
    if kind == "github" and not any(pipelines.is_test_job(kind, k) for k in jobs):
        upload = jobs.get(pipelines.UPLOAD_JOB)
        if isinstance(upload, dict) and isinstance(upload.get("steps"), list):
            pattern = f"{pipelines.GITHUB_TEST_PREFIX}*"
            upload["steps"] = [
                s
                for s in upload["steps"]
                if not (isinstance(s, dict) and (s.get("with") or {}).get("pattern") == pattern)
            ]
    if doc != before:
        header = pipelines.GITHUB_HEADER if kind == "github" else pipelines.GITLAB_HEADER
        out[ci_path] = header + pipelines.dump(doc)
    if config is not None and config != files.get(config_path):
        out[config_path] = config
    return out, problems
