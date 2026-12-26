"""Ready-to-use CI pipelines built from the tool catalog's step templates.

Tools run in their public images (``tools[].ci`` in the catalog); tools that share an image share one job
(``ci.job``, e.g. all Node tools in ``node``): their installs run one after another, then their scans in
parallel. Every step leaves a raw report in ``.leuchtfeuer/reports`` plus the version it ran
(``<tool>.version``). The upload job downloads the CLI from this server (checked against its ``SHA256SUMS``),
runs Gitleaks itself (so raw secrets never leave that job), imports the reports, checks every tool's version
against the catalog, normalizes and uploads them and enforces the quality gate:
``leuchtfeuer run --trigger <push|merge_request|schedule>``.

The daily run (GitHub ``on: schedule`` with a minute per repository, or a manual run, GitLab a pipeline schedule:
``$CI_PIPELINE_SOURCE == "schedule"`` or the schedule's variable ``LEUCHTFEUER_TRIGGER=schedule``) also runs
``leuchtfeuer daily`` after ``run`` (the Grype step then writes the repository's matches as Grype JSON to
``<reports>/daily/grype.json``), and, when ``.leuchtfeuer.yml`` names a ``dast.target``, a DAST job in the
Leuchtfeuer DAST image (``leuchtfeuer dast run``). A last job runs ``leuchtfeuer report-failure`` when the
pipeline failed (GitHub ``if: failure()``, GitLab ``when: on_failure`` in ``.post``).

Ownership: the generator owns and regenerates only the upload job and ``<prefix><catalog step key or tool id>``
plus the DAST and failure jobs (:func:`is_leuchtfeuer_job`). Test jobs (``leuchtfeuer:test:…`` /
``lf-test-…``) and any other job under the reserved prefix (:func:`is_reserved_name`) are the team's;
:func:`foreign_changes` reports a candidate that drops or changes a team job or top-level key. Settings a team
put on the generated jobs (runners, rules, timeouts) are kept (:func:`keep_job_settings`).

Layout: a merged file keeps the text of every unchanged top-level key with its comments and line ends
(:func:`write`); only what changed is written anew (within a changed mapping, only the changed keys), and the
result must parse to exactly the generated document (else the whole document is dumped). GitLab's
``!reference [...]`` survives (:class:`Reference`). An existing file that is not a YAML mapping raises
:class:`CiFileError` instead of being replaced.

Gating (GitLab): the stage ``leuchtfeuer`` goes before the earliest deploy stage (``deploy``, ``release`` …:
:func:`deploy_stages`), so a failed gate stops the deploy on the default branch; a job of such a stage that
uses ``needs`` also needs the upload job (optional, so pipelines without it still start).

Mirrors (:class:`PipelineOptions`, settings ``LEUCHTFEUER_IMAGE_MIRROR`` / ``LEUCHTFEUER_DOWNLOAD_MIRROR``):
every image is pulled through the image mirror; the download mirror replaces ``https://github.com`` in the
steps' release downloads, whose sha256 checks stay.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Final

import yaml

from app import __version__
from app.core import yamlsafe
from app.core.catalog import load_catalog, tools_by_id

GENERATOR_VERSION: Final = "5"
"""Raise it whenever the generated files change in a way a repository should get (part of the standard check's
key). 2: trigger, daily checks, DAST job, failure report, image and download mirrors, checked CLI download.
3: a manual run of the GitHub workflow (workflow_dispatch) runs like the scheduled one. 4: only pull and merge
request runs are cancelled by newer ones (GitHub concurrency, GitLab rules:interruptible); ESLint and tsc run in
each Node project of a monorepo. 5: Leuchtfeuer test jobs write JUnit reports (``testjobs.add_junit``)."""
UPLOAD_JOB: Final = "leuchtfeuer"
#: The name GitHub shows for the upload job (GitLab shows its key).
UPLOAD_JOB_NAME: Final = "Leuchtfeuer: upload and quality gate"
STAGE: Final = "leuchtfeuer"
GITLAB_PREFIX: Final = "leuchtfeuer:"
GITHUB_PREFIX: Final = "lf-"
# Test jobs the generator adds or copies so coverage reaches the upload job (services/testjobs.py). They belong
# to the team once committed: regenerating the Leuchtfeuer jobs keeps them as they are.
GITLAB_TEST_PREFIX: Final = "leuchtfeuer:test:"
GITHUB_TEST_PREFIX: Final = "lf-test-"
DAST_KEY: Final = "dast"
FAILURE_KEY: Final = "report-failure"
#: The image of the scheduled DAST job (ZAP, Nuclei, Chromium and the CLI as entrypoint, user 1000), at the
#: server's version.
DAST_IMAGE: Final = "ghcr.io/fa-krug/leuchtfeuer/dast"
CLI_BIN: Final = ".leuchtfeuer/bin/leuchtfeuer"
# The CLI build for the runner's architecture; a trailing slash in LEUCHTFEUER_URL is tolerated. The case
# patterns open with "(" so shells that mis-parse a lone ")" inside "$( )" (bash 3.2) read it too.
CLI_URL: Final = (
    'lf_arch="$(case "$(uname -m)" in (aarch64|arm64) echo arm64;; (*) echo amd64;; esac)";'
    ' lf_cli="${LEUCHTFEUER_URL%/}/api/v1/downloads/cli/linux/$lf_arch"'
)
# Retried for about 100 s, so a pipeline that runs while the server is redeployed (the reverse proxy
# answers 404/502 until the new container is healthy) still gets the CLI. busybox wget has no retry flag.
CLI_DOWNLOAD: Final = (
    "for i in 1 2 3 4 5; do"
    f' wget -q -O {CLI_BIN} "$lf_cli" && break;'
    ' if [ "$i" = 5 ]; then echo "Cannot download the Leuchtfeuer CLI from $lf_cli. Check LEUCHTFEUER_URL'
    ' and that the server is up (GET ${LEUCHTFEUER_URL%/}/api/v1/downloads lists what it serves)." >&2;'
    " exit 1; fi;"
    ' echo "CLI download failed, retrying in $((i * 10)) s" >&2; sleep $((i * 10));'
    " done"
)
# The download must match the server's checksum list (an error page or a truncated file never runs).
CLI_VERIFY: Final = (
    'lf_sum="$(wget -q -O - "${LEUCHTFEUER_URL%/}/api/v1/downloads/cli/SHA256SUMS"'
    ' | awk -v e="linux-$lf_arch/leuchtfeuer" \'$2 == e { print $1 }\')";'
    f' if [ -z "$lf_sum" ] || ! echo "$lf_sum  {CLI_BIN}" | sha256sum -c - >/dev/null; then'
    ' echo "The downloaded CLI does not match the server\'s SHA256SUMS" >&2; exit 1; fi'
)
# What started the pipeline: GitHub sets LEUCHTFEUER_TRIGGER in the workflow's env, a GitLab pipeline schedule
# may set it as a variable; otherwise GitLab's pipeline source decides.
TRIGGER: Final = (
    'LEUCHTFEUER_TRIGGER="${LEUCHTFEUER_TRIGGER:-$(case "${CI_PIPELINE_SOURCE:-}" in'
    ' (schedule) echo schedule;; (merge_request_event) echo merge_request;; (*) echo push;; esac)}";'
    " export LEUCHTFEUER_TRIGGER"
)
SCHEDULED: Final = '[ "${LEUCHTFEUER_TRIGGER:-}" = schedule ] || [ "${CI_PIPELINE_SOURCE:-}" = schedule ]'
#: Lines a tool's step adds on the daily run (after its scan): Grype's matches for `leuchtfeuer daily`.
DAILY_LINES: Final = {
    "grype": (
        f'if {SCHEDULED}; then mkdir -p "$LF_REPORTS/daily" &&'
        " /grype dir:. -o json --file \"$LF_REPORTS/daily/grype.json\" --exclude './.leuchtfeuer/**'; fi"
    ),
}
# Shared jobs: a scan's output goes to LOGS/<tool>.log (printed when all are done), a failed tool leaves
# LOGS/<tool>.failed. Not in the reports directory, whose <tool>.* files the CLI imports.
LOGS: Final = ".leuchtfeuer/logs"
# Scans that run at the same time in a shared job: LF_PARALLEL, else the runner's CPUs, at most 4 (memory).
PARALLEL: Final = (
    'lf_par="${LF_PARALLEL:-$(nproc 2>/dev/null || echo 2)}";'
    ' [ -n "${LF_PARALLEL:-}" ] || [ "$lf_par" -le 4 ] || lf_par=4'
)
# Tool caches of the scan jobs (npm, pip, Go, golangci-lint, the Grype DB, the Opengrep binary): one directory
# per job, kept between pipelines (GitLab `cache:`, GitHub `actions/cache`), so a run does not download or
# compile its tools again. Inside the checkout, because GitLab only caches paths there; every scanner skips
# `.leuchtfeuer`. The catalog says which variables point where (`ci.cache`: variable -> subdirectory).
CACHE_DIR: Final = ".leuchtfeuer/cache"
# Leading script lines that install a tool or the project's dependencies (the Node steps: in every Node project
# of the repository, `lf_ok=0; for lf_d in … npm ci …`). In a shared job they run one after another before the
# scans: parallel installs into one node_modules or site-packages would race.
SETUP: Final = re.compile(
    r"^\s*(pip3? install|npm (ci|install)|go install|if \[ -f package-lock\.json \]|lf_ok=0; for lf_d in .*npm ci)"
)

# Settings a team may change on the Leuchtfeuer jobs (runners, rules, timeouts, placement). They are kept
# when the jobs are regenerated; scripts and images are not, because they carry the pinned versions and
# the report paths the CLI expects.
GITLAB_KEEP: Final = (
    "stage", "tags", "rules", "only", "except", "when", "timeout", "retry", "interruptible",
    "resource_group", "environment", "allow_failure",
)  # fmt: skip
GITHUB_KEEP: Final = (
    "runs-on", "if", "timeout-minutes", "environment", "continue-on-error", "concurrency", "permissions",
)  # fmt: skip
GITHUB_HEADER: Final = (
    "# Generated by Leuchtfeuer: the tools run in their public images (one job per image); the job\n"
    "# 'leuchtfeuer' runs the rest, uploads the reports and enforces the quality gate. The daily schedule\n"
    "# also checks vulnerabilities, outdated dependencies and (with dast.target) the staging target.\n"
    "# Needs the secret LEUCHTFEUER_TOKEN and the variable LEUCHTFEUER_URL.\n"
)
GITLAB_HEADER: Final = (
    "# Leuchtfeuer jobs added by `leuchtfeuer init`: the tools run in their public images (one job per image);\n"
    "# the job 'leuchtfeuer' runs the rest, uploads the reports and enforces the quality gate. A pipeline\n"
    "# schedule runs the daily checks. Needs the CI/CD variables LEUCHTFEUER_URL and LEUCHTFEUER_TOKEN (masked).\n"
)
# Only merge request pipelines may be interrupted: a newer pipeline of the merge request cancels them
# (auto-cancel, rules:interruptible needs GitLab 16.10). Scheduled and default-branch pipelines always finish,
# so a push never cuts off the daily checks or the gate of the default branch.
GITLAB_RULES: Final = [
    {"if": "$CI_PIPELINE_SOURCE == 'merge_request_event'", "interruptible": True},
    {"if": "$CI_PIPELINE_SOURCE == 'schedule'", "interruptible": False},
    {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH", "interruptible": False},
]
GITLAB_SCHEDULE_RULES: Final = [
    {"if": "$CI_PIPELINE_SOURCE == 'schedule' || $LEUCHTFEUER_TRIGGER == 'schedule'", "interruptible": False},
]
# What generators before version 4 put on the jobs (job-level `interruptible: true`, rules without it). A
# regenerated job does not keep these as the team's settings, so the rules above replace them.
_FORMER_GITLAB: Final = {
    "interruptible": [True],
    "rules": [
        [{"if": rule["if"]} for rule in GITLAB_RULES],
        [{"if": rule["if"]} for rule in GITLAB_SCHEDULE_RULES],
    ],
}
# A manual run (workflow_dispatch) runs like the scheduled one, so the daily checks can be tried at any time.
GITHUB_TRIGGER: Final = (
    "${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && 'schedule'"
    " || github.event_name == 'pull_request' && 'merge_request' || 'push' }}"
)
GITHUB_SCHEDULED: Final = "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
# A newer run of a pull request cancels the running one. Every other run (push to the default branch,
# schedule, manual run) has a group of its own, so it is neither cancelled nor replaced while it waits: the
# daily checks and the default branch's gate always finish.
GITHUB_CONCURRENCY: Final = {
    "group": (
        "leuchtfeuer-${{ github.event_name }}-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}"
    ),
    "cancel-in-progress": "${{ github.event_name == 'pull_request' }}",
}
# The concurrency of workflows generated before version 4 (any run cancelled the running one of its ref). An
# existing workflow with one of these gets GITHUB_CONCURRENCY; one the team changed keeps its own.
_FORMER_GITHUB_CONCURRENCY: Final = (
    {"group": "leuchtfeuer-${{ github.ref }}", "cancel-in-progress": True},
    {"group": "leuchtfeuer-${{ github.event_name }}-${{ github.ref }}", "cancel-in-progress": True},
)
# Stages a failed gate should stop (the stage `leuchtfeuer` goes before the earliest of them).
_DEPLOY_STAGE: Final = re.compile(r"^(deploy|release|production|publish)", re.IGNORECASE)


# --- options: image and download mirrors ---------------------------------------------------------------
#: The release downloads of the catalog's steps (Opengrep's binary: it has no official image).
GITHUB_DOWNLOADS: Final = "https://github.com/"
_DOCKER_HUB: Final = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})


@dataclass(frozen=True)
class PipelineOptions:
    """How this installation's pipelines get their images and run-time downloads."""

    image_mirror: str = ""
    """A registry prefix every image is pulled through (empty: the public registries; checked by the settings,
    it ends up unquoted in shell lines)."""
    download_mirror: str = ""
    """An https URL prefix that replaces ``https://github.com`` in the steps' release downloads."""

    @classmethod
    def from_settings(cls) -> PipelineOptions:
        """This installation's options: the instance settings ``image_mirror`` and ``download_mirror``."""
        from app.services import instance_settings

        settings = instance_settings.current()
        return cls(image_mirror=settings.image_mirror, download_mirror=settings.download_mirror)


DEFAULT_OPTIONS: Final = PipelineOptions()


def _opts(options: PipelineOptions | None) -> PipelineOptions:
    return options if options is not None else PipelineOptions.from_settings()


def mirror_image(image: str, mirror: str) -> str:
    """`image` pulled through `mirror`: Docker Hub images become ``<mirror>/<namespace>/<name>`` (official images
    ``library/<name>``), others keep their registry host as the first path segment
    (``<mirror>/ghcr.io/astral-sh/ruff:<tag>``). Tags and digests stay."""
    mirror = mirror.strip().rstrip("/")
    if not mirror or image.startswith(mirror + "/"):
        return image
    first, sep, rest = image.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, path = first.lower(), rest
    else:
        registry, path = "docker.io", image
    if registry in _DOCKER_HUB:
        if "/" not in path:
            path = f"library/{path}"
        return f"{mirror}/{path}"
    return f"{mirror}/{registry}/{path}"


def mirror_download(line: str, mirror: str) -> str:
    """`line` with its GitHub release downloads (``https://github.com/<owner>/<repo>/…``) taken from `mirror`
    instead (``<mirror>/<owner>/<repo>/…``); unchanged without a mirror."""
    mirror = mirror.strip().rstrip("/")
    if not mirror:
        return line
    return line.replace(GITHUB_DOWNLOADS, mirror + "/")


def tool_script(tool: dict[str, Any], options: PipelineOptions = DEFAULT_OPTIONS) -> list[str]:
    """A tool's catalog script (release downloads through the download mirror) plus its daily lines."""
    lines = [mirror_download(line, options.download_mirror) for line in tool["ci"]["script"]]
    if tool["id"] in DAILY_LINES:
        lines.append(DAILY_LINES[tool["id"]])
    return lines


def image_of(tool: dict[str, Any], options: PipelineOptions = DEFAULT_OPTIONS) -> str:
    return mirror_image(str(tool["ci"]["image"]), options.image_mirror)


def upload_image(options: PipelineOptions = DEFAULT_OPTIONS) -> str:
    return mirror_image(
        str(pipeline_settings().get("upload_image", "ghcr.io/gitleaks/gitleaks:v8.30.1")), options.image_mirror
    )


def dast_image(options: PipelineOptions = DEFAULT_OPTIONS) -> str:
    """The DAST image at this server's version (the CLI in it matches the server)."""
    return mirror_image(f"{DAST_IMAGE}:{__version__}", options.image_mirror)


# --- the catalog's steps -------------------------------------------------------------------------------
def pipeline_settings() -> dict[str, Any]:
    return dict(load_catalog().get("pipeline") or {})


def reports_dir() -> str:
    return str(pipeline_settings().get("reports_dir", ".leuchtfeuer/reports"))


def _action_pins() -> dict[str, tuple[str, str]]:
    """Catalog `pipeline.github_actions`: name -> (`uses` value pinned by commit, version tag)."""
    pins = pipeline_settings().get("github_actions") or {}
    return {name: (pin.partition(" # ")[0], pin.partition(" # ")[2]) for name, pin in pins.items()}


def action(name: str) -> str:
    """The `uses:` of a GitHub Action the generated workflows run, pinned by commit SHA. A floating tag such
    as `@v4` reads to Grype as version 4.0.0 and matches every advisory of that major version."""
    return _action_pins()[name][0]


def _annotate_actions(text: str) -> str:
    """Add the version tag as a comment after every pinned action (YAML dumping drops comments)."""
    for uses, version in _action_pins().values():
        text = re.sub(rf"^(\s*-?\s*uses: {re.escape(uses)})(\r?)$", rf"\1 # {version}\2", text, flags=re.MULTILINE)
    return text


def step_tools(tools: list[str]) -> list[dict[str, Any]]:
    """Catalog tools that run as a pipeline step in their own image, in catalog order."""
    selected = set(tools)
    return [t for t in load_catalog()["tools"] if t["id"] in selected and (t.get("ci") or {}).get("image")]


def job_key(tool: dict[str, Any]) -> str:
    """The step job a tool runs in: its catalog group (``ci.job``) or its own id."""
    return (tool.get("ci") or {}).get("job") or tool["id"]


def step_jobs(tools: list[str]) -> list[tuple[str, list[dict[str, Any]]]]:
    """The step jobs of the selected tools: (job key, tools in catalog order), in catalog order."""
    jobs: dict[str, list[dict[str, Any]]] = {}
    for t in step_tools(tools):
        jobs.setdefault(job_key(t), []).append(t)
    return list(jobs.items())


def job_name(kind: str, key: str) -> str:
    return f"{GITHUB_PREFIX}{key}" if kind == "github" else f"{GITLAB_PREFIX}{key}"


def tool_job(kind: str, tool_id: str) -> str:
    """The generated job a tool runs in (the upload job for gitleaks)."""
    meta = tools_by_id().get(tool_id) or {}
    if not (meta.get("ci") or {}).get("image"):
        return UPLOAD_JOB
    return job_name(kind, job_key(meta))


def _job_keys() -> set[str]:
    """Every generated job key, including the per-tool names of pipelines generated before grouping."""
    tools = load_catalog()["tools"]
    return {t["id"] for t in tools} | {job_key(t) for t in tools} | {DAST_KEY, FAILURE_KEY}


def version_line(tool: dict[str, Any]) -> str:
    """Records the version a step ran; the CLI compares it with the catalog (missing output: unknown). The command
    is grouped: a redirect after ``a && b`` takes only the output of ``b`` (Grype's version command is followed by
    its DB status, whose schema version the CLI then read as Grype's)."""
    return f'{{ {tool["ci"]["version"]}; }} > "$LF_REPORTS/{tool["id"]}.version" 2>&1 || true'


def split_setup(tool: dict[str, Any], options: PipelineOptions = DEFAULT_OPTIONS) -> tuple[list[str], list[str]]:
    """A step's leading install lines and the scan lines after them (at least one)."""
    script = tool_script(tool, options)
    n = 0
    while n < len(script) - 1 and SETUP.match(script[n]):
        n += 1
    return script[:n], script[n:]


def _chain(lines: list[str]) -> str:
    """Lines that stop at the first failure without ending the job: ``sh -e`` ignores the exit status of
    the commands in an AND-OR list, so a failure is only recorded."""
    return " && ".join("{ " + line + "\n}" for line in lines)


def step_script(tools: list[dict[str, Any]], options: PipelineOptions = DEFAULT_OPTIONS) -> list[str]:
    """The script of a step job. One tool: its lines as they are. Several tools (a shared image): first the
    installs, one after another (an install several tools share, like the project's npm dependencies, only
    once), then the scans in parallel (``lf_par`` at a time), each with its output in its own log, printed
    when all are done. A failed tool does not stop the others; the job fails at the end if any did."""
    env = cache_lines(tools)
    if len(tools) == 1:
        t = tools[0]
        return ['mkdir -p "$LF_REPORTS"', *env, *tool_script(t, options), version_line(t)]
    setups = {t["id"]: split_setup(t, options)[0] for t in tools}
    shared: list[str] = []
    for t in tools:
        for line in setups[t["id"]]:
            if line not in shared and sum(line in lines for lines in setups.values()) > 1:
                shared.append(line)
    out = [f'mkdir -p "$LF_REPORTS" {LOGS}', *env]
    for line in shared:
        users = [t for t in tools if line in setups[t["id"]]]
        marks = "; ".join(f": > {LOGS}/{t['id']}.failed" for t in users)
        out.append(f"# Install for {', '.join(t['name'] for t in users)}\n{_chain([line])} || {{ {marks}; }}")
    for t in tools:
        own = [line for line in setups[t["id"]] if line not in shared]
        if own:
            out.append(f"# Install for {t['name']}\n{_chain(own)} || : > {LOGS}/{t['id']}.failed")
    out.append(f"{PARALLEL}; lf_n=0")
    for t in tools:
        f = f"{LOGS}/{t['id']}"
        out.append(
            f"# {t['name']} {t['version']}\n"
            f"if [ ! -f {f}.failed ]; then\n"
            f"( {_chain(split_setup(t, options)[1])} || : > {f}.failed\n{version_line(t)} ) > {f}.log 2>&1 &\n"
            'lf_n=$((lf_n + 1)); [ "$lf_n" -lt "$lf_par" ] || { wait; lf_n=0; }\n'
            "fi"
        )
    ids = " ".join(t["id"] for t in tools)
    out.append(
        f'wait; lf_failed=""; for lf_t in {ids}; do\n'
        f'  if [ -f {LOGS}/$lf_t.log ]; then echo "== $lf_t"; cat {LOGS}/$lf_t.log; fi\n'
        f'  if [ -f {LOGS}/$lf_t.failed ]; then lf_failed="$lf_failed $lf_t"; fi\n'
        "done\n"
        'if [ -n "$lf_failed" ]; then echo "Failed steps:$lf_failed (the other reports were written)" >&2; exit 1; fi'
    )
    return out


def cache_env(tools: list[dict[str, Any]]) -> dict[str, str]:
    """The cache variables of a job's tools (``ci.cache``) and their subdirectories of CACHE_DIR."""
    env: dict[str, str] = {}
    for t in tools:
        env.update((t.get("ci") or {}).get("cache") or {})
    return env


def cache_lines(tools: list[dict[str, Any]]) -> list[str]:
    """Script lines that point the tools' caches into CACHE_DIR (absolute paths: Go requires them)."""
    env = cache_env(tools)
    if not env:
        return []
    exports = " ".join(f'{k}="$PWD/{CACHE_DIR}/{v}"' for k, v in env.items())
    if "GOMODCACHE" in env:
        # Go writes its module cache read-only, which a shell runner's `git clean` cannot remove.
        exports += ' GOFLAGS="${GOFLAGS:+$GOFLAGS }-modcacherw"'
    return [f"mkdir -p {CACHE_DIR} && export {exports}"]


def cache_key(key: str, tools: list[dict[str, Any]]) -> str:
    """The cache key of a step job: a new tool version or image starts a new cache instead of growing the
    old one."""
    parts = [[t["id"], t.get("version"), t["ci"].get("image"), t["ci"].get("cache")] for t in tools]
    digest = hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:12]
    # '@' before the digest: joined with '-', a key with a random-looking digest reads as an API key to
    # Gitleaks (generic-api-key), which fails the quality gate of the change that adds the pipeline.
    return f"leuchtfeuer-{key}@{digest}"


def cli_script() -> list[str]:
    """Download the CLI for the runner's architecture from the server and check it."""
    return [CLI_URL, CLI_DOWNLOAD, CLI_VERIFY, f"chmod 0755 {CLI_BIN}"]


def upload_script() -> list[str]:
    """The upload job: the CLI's run (upload and gate), on the daily run also its daily checks; the job fails
    when either failed, but the daily checks run after a failed gate as well."""
    reports = reports_dir()
    url, download, verify, chmod = cli_script()
    return [
        'git config --global --add safe.directory "$PWD"',
        f"mkdir -p .leuchtfeuer/bin {reports}",
        url,
        download,
        verify,
        chmod,
        TRIGGER,
        f'lf_rc=0; {CLI_BIN} run --reports-dir {reports} --trigger "$LEUCHTFEUER_TRIGGER" || lf_rc=$?',
        f'if [ "$LEUCHTFEUER_TRIGGER" = schedule ]; then {CLI_BIN} daily --reports-dir {reports} || lf_rc=$?; fi',
        'exit "$lf_rc"',
    ]


def failure_script() -> list[str]:
    """The failure job: names and log tails of the failed jobs and the CI file to the server."""
    return [
        'git config --global --add safe.directory "$PWD"',
        "mkdir -p .leuchtfeuer/bin",
        *cli_script(),
        TRIGGER,
        f"{CLI_BIN} report-failure",
    ]


def _block(lines: list[str]) -> str:
    return "\n".join(lines)


def schedule_cron(key: str) -> str:
    """The daily schedule of a repository: a minute and an hour (02:00 to 05:59 UTC) derived from `key` (the
    repository's id), so the repositories of a server don't all start at once."""
    n = int(hashlib.sha256(key.encode()).hexdigest()[:8], 16)
    return f"{n % 60} {2 + (n // 60) % 4} * * *"


# --- YAML ------------------------------------------------------------------------------------------------
class CiFileError(ValueError):
    """An existing CI file the generator can't merge into (not YAML, not a mapping, too large): it refuses
    instead of replacing the team's file. ``str()`` says why."""


class Reference(list[Any]):
    """GitLab's ``!reference [job, key]`` (a tagged sequence), kept through load and dump."""


class _Loader(yamlsafe.BASE_LOADER):  # type: ignore[misc,valid-type]
    """The safe loader plus GitLab's one custom tag, ``!reference``."""


def _reference(loader: Any, node: yaml.Node) -> Reference:
    if not isinstance(node, yaml.SequenceNode):
        raise yaml.constructor.ConstructorError(None, None, "!reference needs a list", node.start_mark)
    return Reference(loader.construct_sequence(node, deep=True))


_Loader.add_constructor("!reference", _reference)


class _Dumper(yaml.SafeDumper):
    """Readable YAML: no anchors/aliases, multi-line strings as literal blocks, ``!reference [...]`` as written."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def _str(dumper: yaml.SafeDumper, value: str) -> yaml.ScalarNode:
    style = "|" if "\n" in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


def _represent_reference(dumper: yaml.SafeDumper, value: Reference) -> yaml.SequenceNode:
    return dumper.represent_sequence("!reference", list(value), flow_style=True)


_Dumper.add_representer(str, _str)
_Dumper.add_representer(Reference, _represent_reference)


def dump(doc: dict[str, Any]) -> str:
    return _annotate_actions(yaml.dump(doc, Dumper=_Dumper, sort_keys=False, width=1000, allow_unicode=True))


def _parse(text: str) -> Any:
    """A CI file with GitLab's ``!reference`` (``yaml.YAMLError`` when it is no YAML or over the size limits)."""
    doc = yamlsafe.load(text, loader=_Loader)
    if isinstance(doc, dict) and True in doc:  # PyYAML reads GitHub's bare `on:` as the boolean True
        doc = {("on" if k is True else k): v for k, v in doc.items()}
    return doc


def load(text: str | None) -> dict[str, Any] | None:
    """A CI file as a mapping, or None if missing or not a mapping."""
    if not text:
        return None
    try:
        doc = _parse(text)
    except yaml.YAMLError:
        return None
    return doc if isinstance(doc, dict) else None


def existing_doc(text: str | None) -> dict[str, Any] | None:
    """The team's CI file as a mapping (``None`` when empty or only comments); :class:`CiFileError` when it
    can't be merged into: not YAML (GitLab's ``!reference`` is fine), too large, not a mapping."""
    if text is None or not text.strip():
        return None
    try:
        doc = _parse(text)
    except yaml.YAMLError as exc:
        detail = " ".join(str(exc).split())[:300]
        raise CiFileError(f"The existing CI file is not valid YAML: {detail}") from None
    if doc is None:
        return None
    if not isinstance(doc, dict):
        raise CiFileError("The existing CI file is not a YAML mapping.")
    return doc


# --- which jobs are whose --------------------------------------------------------------------------------
def is_leuchtfeuer_job(kind: str, name: Any) -> bool:
    """A job the generator owns (regenerated on every run): the upload job and ``<prefix><key>`` for a catalog
    step key or tool id, the DAST and the failure job. Test jobs and other names with the prefix are the team's."""
    if not isinstance(name, str):
        return False
    prefix = GITHUB_PREFIX if kind == "github" else GITLAB_PREFIX
    return name == UPLOAD_JOB or (name.startswith(prefix) and name[len(prefix) :] in _job_keys())


def is_reserved_name(kind: str, name: Any) -> bool:
    """A job name with the generator's prefix: ours, our test job copies, or a team job that should not use it."""
    if not isinstance(name, str):
        return False
    prefix = GITHUB_PREFIX if kind == "github" else GITLAB_PREFIX
    return name == UPLOAD_JOB or name.startswith(prefix)


def is_upload_job(name: Any) -> bool:
    """A provider's job name for Leuchtfeuer's final job (upload and quality gate), on GitHub or GitLab."""
    return name in {UPLOAD_JOB, UPLOAD_JOB_NAME}


def is_test_job(kind: str, name: Any) -> bool:
    prefix = GITHUB_TEST_PREFIX if kind == "github" else GITLAB_TEST_PREFIX
    return isinstance(name, str) and name.startswith(prefix)


def _jobs(kind: str, doc: dict[str, Any]) -> dict[str, Any]:
    if kind == "github":
        jobs = doc.get("jobs")
        return jobs if isinstance(jobs, dict) else {}
    return {k: v for k, v in doc.items() if is_leuchtfeuer_job(kind, k)}  # GitLab: only ours matter here


def need_name(item: Any) -> str | None:
    if isinstance(item, str):
        return item
    if isinstance(item, dict) and isinstance(item.get("job"), str):
        return item["job"]
    return None


_need_name = need_name


def keep_job_settings(kind: str, new_jobs: dict[str, Any], old_jobs: dict[str, Any], all_jobs: set[str]) -> None:
    """Carry the team's settings from the previous Leuchtfeuer jobs over to the regenerated ones.

    Kept: the keys in GITLAB_KEEP / GITHUB_KEEP (on GitLab not the values older generators wrote, see
    ``_FORMER_GITLAB``), extra variables (`variables` / `env`, generated values win), and `needs` on the team's
    own jobs that still exist (e.g. a test job whose reports are uploaded).
    A grouped step job without a previous job of its name takes the settings of its tools' former
    per-tool jobs (from older generated pipelines), the first one found.
    """
    keep = GITHUB_KEEP if kind == "github" else GITLAB_KEEP
    former = _former_jobs(kind)
    for name, job in new_jobs.items():
        old = old_jobs.get(name)
        if old is None:
            old = next((old_jobs[n] for n in former.get(name, []) if n in old_jobs), None)
        if not is_leuchtfeuer_job(kind, name) or not isinstance(old, dict) or not isinstance(job, dict):
            continue
        for key in keep:
            if key in old and not (kind == "gitlab" and old[key] in _FORMER_GITLAB.get(key, ())):
                job[key] = copy.deepcopy(old[key])
        for key in ("variables", "env"):
            if isinstance(old.get(key), dict):
                job[key] = {**old[key], **(job.get(key) if isinstance(job.get(key), dict) else {})}
        old_needs = old.get("needs")
        old_needs = [old_needs] if isinstance(old_needs, str) else old_needs
        if isinstance(old_needs, list):
            extra = [
                copy.deepcopy(n)
                for n in old_needs
                if (nm := need_name(n)) and not is_leuchtfeuer_job(kind, nm) and nm in all_jobs
            ]
            if extra:
                needs = job.get("needs")
                needs = [needs] if isinstance(needs, str) else list(needs or [])
                have = {need_name(n) for n in needs}
                job["needs"] = needs + [n for n in extra if need_name(n) not in have]


def _former_jobs(kind: str) -> dict[str, list[str]]:
    """Grouped step job → the per-tool job names its tools had before grouping."""
    groups: dict[str, list[str]] = {}
    for t in load_catalog()["tools"]:
        key = job_key(t)
        if key != t["id"]:
            groups.setdefault(job_name(kind, key), []).append(job_name(kind, t["id"]))
    return groups


def _team_view(job: Any) -> Any:
    """A team job without the upload job in its `needs` (the generator adds it to deploy jobs)."""
    if not isinstance(job, dict) or "needs" not in job:
        return job
    needs = job["needs"]
    needs = [needs] if isinstance(needs, str) else needs
    if not isinstance(needs, list):
        return job
    kept = [n for n in needs if not is_upload_job(need_name(n))]
    out = {**job, "needs": kept}
    if not kept and len(kept) != len(needs):
        out.pop("needs")
    return out


CANDIDATE_UNREADABLE: Final = "(the new CI file is not a valid YAML mapping)"


def foreign_changes(kind: str, candidate: str, existing: str | None) -> list[str]:
    """Jobs (and, on GitLab, other top-level keys) of the team that a candidate CI file dropped or changed (the
    upload job in a team job's `needs` doesn't count). Team jobs with a reserved name (e.g. a test job copy)
    count like any other. A candidate that is no YAML mapping gives ``[CANDIDATE_UNREADABLE]``; an unreadable
    `existing` raises :class:`CiFileError`."""
    old = existing_doc(existing)
    if old is None:
        return []
    new = load(candidate)
    if new is None:
        return [CANDIDATE_UNREADABLE]
    if kind == "github":
        old_jobs, new_jobs = _jobs(kind, old), _jobs(kind, new)
        return sorted(
            str(k)
            for k, v in old_jobs.items()
            if not is_leuchtfeuer_job(kind, k) and _team_view(new_jobs.get(k)) != _team_view(v)
        )
    return sorted(
        str(k)
        for k, v in old.items()
        if k != "stages" and not is_leuchtfeuer_job(kind, k) and _team_view(new.get(k)) != _team_view(v)
    )


def keep_user_settings(kind: str, candidate: str, existing: str | None) -> str:
    """Re-apply the team's settings of the Leuchtfeuer jobs to a candidate file (e.g. one a team edited)."""
    old, new = load(existing), load(candidate)
    if old is None or new is None:
        return candidate
    before = copy.deepcopy(new)
    new_jobs = _jobs(kind, new)
    names = set(map(str, new_jobs if kind == "github" else new))  # GitLab jobs are top-level keys
    keep_job_settings(kind, new_jobs, _jobs(kind, old), names)
    if new == before:
        return candidate
    return write(kind, new, candidate)


# --- GitHub Actions --------------------------------------------------------------------------------------
def render_github(
    tools: list[str],
    default_branch: str,
    existing: str | None = None,
    options: PipelineOptions | None = None,
    *,
    dast: bool = False,
    schedule_key: str = "",
) -> str:
    """The Leuchtfeuer workflow; an existing one keeps its triggers (plus the daily schedule and the manual run
    it lacks), its settings (a concurrency as older generators wrote it becomes the current one) and the team's
    own jobs. :class:`CiFileError` when it can't be read."""
    generated = _github_doc(tools, default_branch, _opts(options), dast=dast, schedule_key=schedule_key)
    old = existing_doc(existing)
    if old is None or not isinstance(old.get("jobs"), dict):
        return write("github", generated, None)
    doc: dict[str, Any] = {**generated, **{k: v for k, v in old.items() if k != "jobs"}}
    if isinstance(old.get("on"), dict):
        doc["on"] = {**old["on"], **{k: v for k, v in generated["on"].items() if k not in old["on"]}}
    if isinstance(old.get("permissions"), dict):
        doc["permissions"] = {**generated["permissions"], **old["permissions"]}
    if old.get("concurrency") in _FORMER_GITHUB_CONCURRENCY:
        doc["concurrency"] = generated["concurrency"]
    gen_env, old_env = generated["env"], old.get("env") if isinstance(old.get("env"), dict) else {}
    doc["env"] = {
        **gen_env,
        **old_env,
        "LF_REPORTS": gen_env["LF_REPORTS"],
        "LEUCHTFEUER_TRIGGER": gen_env["LEUCHTFEUER_TRIGGER"],
    }
    old_jobs = old["jobs"]
    jobs = {k: v for k, v in old_jobs.items() if not is_leuchtfeuer_job("github", k)}
    jobs.update(generated["jobs"])
    keep_job_settings("github", jobs, old_jobs, set(map(str, jobs)))
    doc["jobs"] = jobs
    return write("github", doc, existing)


def _github_doc(
    tools: list[str], default_branch: str, options: PipelineOptions, *, dast: bool, schedule_key: str
) -> dict[str, Any]:
    reports = reports_dir()
    checkout = {"uses": action("checkout"), "with": {"persist-credentials": False}}
    jobs: dict[str, Any] = {}
    for key, group in step_jobs(tools):
        names = ", ".join(t["name"] for t in group)
        cached = bool(cache_env(group))
        ckey = cache_key(key, group)
        restore = {
            "uses": action("cache_restore"),
            "with": {"path": CACHE_DIR, "key": f"{ckey}-${{{{ github.run_id }}}}", "restore-keys": f"{ckey}-"},
        }
        # Saved by default-branch runs only (a new entry per run, so the Grype DB stays current); pull
        # requests read the default branch's caches but cannot write them for others anyway.
        save = {
            "uses": action("cache_save"),
            "if": "always() && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
            "with": {"path": CACHE_DIR, "key": f"{ckey}-${{{{ github.run_id }}}}"},
        }
        jobs[job_name("github", key)] = {
            "name": f"Leuchtfeuer: {names}",
            "runs-on": "ubuntu-latest",
            "timeout-minutes": 30,
            "steps": [
                checkout,
                *([restore] if cached else []),
                {
                    "name": ", ".join(f"{t['name']} {t['version']}" for t in group),
                    # Same absolute path inside the container, so report paths match the upload job.
                    "run": (
                        'docker run --rm -v "$PWD:$PWD" -w "$PWD" --user 0 '
                        "-e LF_REPORTS -e LEUCHTFEUER_URL -e LEUCHTFEUER_TRIGGER "
                        f'--entrypoint sh {image_of(group[0], options)} -ec "$LF_SCRIPT"'
                    ),
                    "env": {"LF_SCRIPT": _block(step_script(group, options))},
                },
                *([save] if cached else []),
                {
                    "uses": action("upload_artifact"),
                    "if": "always()",
                    "with": {
                        "name": f"lf-report-{key}",
                        "path": reports,
                        "if-no-files-found": "warn",
                        "retention-days": 7,
                    },
                },
            ],
        }
    step_job_ids = list(jobs)
    jobs[UPLOAD_JOB] = {
        "name": UPLOAD_JOB_NAME,
        "runs-on": "ubuntu-latest",
        "needs": step_job_ids,
        "if": "always()",
        "timeout-minutes": 20,
        # gitleaks image: gitleaks for the secret scan, git for merge base and changed lines.
        "container": {"image": upload_image(options)},
        "steps": [
            {"uses": action("checkout"), "with": {"fetch-depth": 0, "persist-credentials": False}},
            {
                "uses": action("download_artifact"),
                "with": {"pattern": "lf-report-*", "path": reports, "merge-multiple": True},
            },
            {"name": "Upload to Leuchtfeuer and check the quality gate", "run": _block(upload_script())},
            {
                "uses": action("upload_artifact"),
                "if": "always()",
                "with": {
                    "name": "leuchtfeuer",
                    "path": ".leuchtfeuer/*.sarif\n.leuchtfeuer/*.json\n.leuchtfeuer/*.txt",
                    "if-no-files-found": "ignore",
                },
            },
        ],
    }
    if not step_job_ids:
        del jobs[UPLOAD_JOB]["needs"]
    watched = [UPLOAD_JOB]
    if dast:
        name = job_name("github", DAST_KEY)
        watched.append(name)
        jobs[name] = {
            "name": "Leuchtfeuer: dynamic test of the staging target",
            "if": GITHUB_SCHEDULED,
            "runs-on": "ubuntu-latest",
            "timeout-minutes": 60,
            "steps": [
                checkout,
                {
                    "name": "DAST (ZAP, Nuclei, authentication checks)",
                    # The image runs as its user zap (1000) with the CLI as entrypoint. Credentials of the
                    # target's test users reach it as LF_DAST_* variables of this job.
                    "run": (
                        'docker run --rm -v "$PWD:$PWD" -w "$PWD" --user 1000 '
                        "-e LEUCHTFEUER_URL -e LEUCHTFEUER_TOKEN -e LEUCHTFEUER_TRIGGER "
                        "-e GITHUB_ACTIONS -e GITHUB_SHA -e GITHUB_REF_NAME -e GITHUB_REPOSITORY "
                        "-e GITHUB_SERVER_URL -e GITHUB_RUN_ID "
                        "$(env | sed -n 's/^\\(LF_DAST_[A-Za-z0-9_]*\\)=.*/-e \\1/p') "
                        f"{dast_image(options)} dast run"
                    ),
                },
            ],
        }
    jobs[job_name("github", FAILURE_KEY)] = {
        "name": "Leuchtfeuer: report the failed pipeline",
        "needs": watched,
        "if": "failure()",
        "runs-on": "ubuntu-latest",
        "timeout-minutes": 10,
        "container": {"image": upload_image(options)},
        "steps": [
            checkout,
            {
                "name": "Report the failed jobs to Leuchtfeuer",
                "run": _block(failure_script()),
                # The Actions API (job names and logs) with this run's token: `actions: read`.
                "env": {"GITHUB_TOKEN": "${{ github.token }}"},
            },
        ],
    }
    return {
        "name": "Leuchtfeuer",
        "on": {
            "push": {"branches": [default_branch]},
            "pull_request": {},
            "schedule": [{"cron": schedule_cron(schedule_key)}],
            "workflow_dispatch": {},
        },
        "permissions": {"contents": "read", "actions": "read"},
        "concurrency": copy.deepcopy(GITHUB_CONCURRENCY),
        "env": {
            "LEUCHTFEUER_URL": "${{ vars.LEUCHTFEUER_URL || secrets.LEUCHTFEUER_URL }}",
            "LEUCHTFEUER_TOKEN": "${{ secrets.LEUCHTFEUER_TOKEN }}",
            "LEUCHTFEUER_TRIGGER": GITHUB_TRIGGER,
            "LF_REPORTS": reports,
        },
        "jobs": jobs,
    }


# --- GitLab CI -------------------------------------------------------------------------------------------
def gitlab_jobs(tools: list[str], options: PipelineOptions | None = None, *, dast: bool = False) -> dict[str, Any]:
    options = _opts(options)
    reports = reports_dir()
    jobs: dict[str, Any] = {}
    for key, group in step_jobs(tools):
        job: dict[str, Any] = {
            "stage": STAGE,
            "image": {"name": image_of(group[0], options), "entrypoint": [""]},
            "needs": [],
            "variables": {"LF_REPORTS": reports},
            "script": step_script(group, options),
            "artifacts": {"when": "always", "expire_in": "1 week", "paths": [reports]},
            "rules": copy.deepcopy(GITLAB_RULES),
            "allow_failure": True,
        }
        if cache_env(group):
            job["cache"] = {"key": cache_key(key, group), "paths": [f"{CACHE_DIR}/"], "when": "always"}
        jobs[job_name("gitlab", key)] = job
    step_names = list(jobs)
    jobs[UPLOAD_JOB] = {
        "stage": STAGE,
        "image": {"name": upload_image(options), "entrypoint": [""]},
        "needs": [{"job": name, "artifacts": True, "optional": True} for name in step_names],
        "variables": {"GIT_DEPTH": "0"},
        "script": upload_script(),
        "artifacts": {
            "when": "always",
            "expire_in": "30 days",
            "paths": [".leuchtfeuer/*.sarif", ".leuchtfeuer/*.json", ".leuchtfeuer/*.txt"],
            "reports": {"codequality": ".leuchtfeuer/gl-code-quality-report.json"},
        },
        "rules": copy.deepcopy(GITLAB_RULES),
    }
    if dast:
        # The image runs as its user zap (1000) with the CLI as entrypoint, which GitLab must not call.
        jobs[job_name("gitlab", DAST_KEY)] = {
            "stage": STAGE,
            "image": {"name": dast_image(options), "entrypoint": [""]},
            "needs": [],
            "script": ["leuchtfeuer dast run"],
            "timeout": "1h",
            "rules": copy.deepcopy(GITLAB_SCHEDULE_RULES),
        }
    jobs[job_name("gitlab", FAILURE_KEY)] = {
        # `.post` runs after every stage; `on_failure` only when a job that may not fail failed.
        "stage": ".post",
        "image": {"name": upload_image(options), "entrypoint": [""]},
        "dependencies": [],
        "script": failure_script(),
        "rules": [{"if": rule["if"], "when": "on_failure"} for rule in GITLAB_RULES],
    }
    return jobs


GITLAB_KEYWORDS: Final = frozenset(
    {"stages", "variables", "default", "include", "workflow", "image", "services",
     "before_script", "after_script", "cache", "spec", "pages"}
)  # fmt: skip


def _gitlab_team_jobs(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(name): job
        for name, job in doc.items()
        if isinstance(job, dict)
        and str(name) not in GITLAB_KEYWORDS
        and not str(name).startswith(".")
        and not is_leuchtfeuer_job("gitlab", name)
    }


def deploy_stages(stages: list[Any]) -> set[str]:
    """The stages a failed gate should stop: ``deploy``, ``release``, ``production``, ``publish`` and stages
    whose names start with them."""
    return {str(s) for s in stages if isinstance(s, str) and _DEPLOY_STAGE.match(s)}


def place_stage(stages: list[Any], before: set[str] | None = None) -> None:
    """Put the stage ``leuchtfeuer`` before the earliest of `before` (the deploy stages), else at the end: a
    failed gate then stops the deploy jobs of the later stages. A ``leuchtfeuer`` already placed later moves."""
    at = min((i for i, stage in enumerate(stages) if stage in (before or set())), default=None)
    if STAGE in stages:
        if at is None or stages.index(STAGE) <= at:
            return
        stages.remove(STAGE)  # it was after `at`, so `at` still points at the same stage
    if at is None:
        stages.append(STAGE)
    else:
        stages.insert(at, STAGE)


def _gate_deploy_jobs(doc: dict[str, Any], deploying: set[str]) -> None:
    """Team jobs of a deploy stage that use `needs` (which skips the stage order) also need the upload job
    (optional: pipelines without it, e.g. tags, still start)."""
    for job in _gitlab_team_jobs(doc).values():
        needs = job.get("needs")
        if str(job.get("stage") or "test") not in deploying or not isinstance(needs, list):
            continue
        if UPLOAD_JOB not in {need_name(n) for n in needs}:
            job["needs"] = [*needs, {"job": UPLOAD_JOB, "artifacts": False, "optional": True}]


def render_gitlab(
    tools: list[str], existing: str | None, options: PipelineOptions | None = None, *, dast: bool = False
) -> str:
    """Add the Leuchtfeuer stage and jobs to an existing .gitlab-ci.yml (or create one); :class:`CiFileError`
    when the existing file can't be merged into (it is never replaced)."""
    doc = copy.deepcopy(existing_doc(existing)) or {}
    stages = doc.get("stages")
    if not isinstance(stages, list):
        # GitLab's default stages; keep jobs of an existing file working.
        stages = doc["stages"] = ["build", "test", "deploy"] if doc else []
    deploying = deploy_stages(stages)
    place_stage(stages, deploying)
    ours = [k for k in doc if is_leuchtfeuer_job("gitlab", k)]
    old_jobs = {k: doc.pop(k) for k in ours}
    new_jobs = gitlab_jobs(tools, options, dast=dast)
    _gate_deploy_jobs(doc, deploying)
    keep_job_settings("gitlab", new_jobs, old_jobs, {str(k) for k in doc} | set(new_jobs))
    doc.update(new_jobs)
    return write("gitlab", doc, existing)


def catalog_steps() -> list[dict[str, Any]]:
    """Step templates of the catalog's tools."""
    tools = tools_by_id()
    return [{"id": i, "name": t["name"], **(t.get("ci") or {})} for i, t in tools.items() if t.get("ci")]


# --- writing a merged file -------------------------------------------------------------------------------
#
# `write` keeps the text of each unchanged key and replaces only what changed; the result must parse to exactly
# the document, else the whole document is dumped.

_KEY_LINE: Final = re.compile(
    r"""^(?P<key>"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"{\[?\-|>!&*%@`][^#]*?)\s*:(?:\s|$)"""
)
_MISSING: Final = object()


@dataclass
class _Entry:
    key: str
    lead: list[str]
    """Comments and blank lines before the key."""
    lines: list[str]
    """The key's line and its body."""


def _width(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _quiet(line: str, indent: int) -> bool:
    """A blank line or a comment no deeper than `indent`."""
    return not line.strip() or (line.lstrip().startswith("#") and _width(line) <= indent)


def _key_of(text: str) -> str | None:
    if text[:1] in {'"', "'"}:
        try:
            value = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
        return value if isinstance(value, str) else None
    return text


def _entries(lines: list[str], indent: int) -> tuple[list[str], list[_Entry], list[str]] | None:
    """The preamble, the entries of the mapping at `indent` and the trailing lines, or None when the layout is
    not plain block style."""
    starts: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("\t") or _width(line) < indent:
            return None
        if _width(line) == indent and re.match(r"-(\s|$)", line[indent:]):
            if not starts:  # a sequence item at the key's indentation belongs to the key above
                return None
            continue
        if _width(line) == indent:
            m = _KEY_LINE.match(line[indent:])
            key = _key_of(m["key"].rstrip()) if m else None
            if key is None:
                return None
            starts.append((i, key))
    if not starts or len({k for _, k in starts}) != len(starts):
        return None
    ends: list[int] = []
    for n, (i, _) in enumerate(starts):
        stop = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        while stop > i + 1 and _quiet(lines[stop - 1], indent):
            stop -= 1
        ends.append(stop)
    preamble = lines[: starts[0][0]]
    entries = []
    for n, (i, key) in enumerate(starts):
        lead = lines[ends[n - 1] : i] if n else []
        entries.append(_Entry(key, lead, lines[i : ends[n]]))
    return preamble, entries, lines[ends[-1] :]


def _dump_entry(key: Any, value: Any, indent: int) -> list[str]:
    text = dump({key: value}).rstrip("\n")
    return [(" " * indent + line) if line else line for line in text.split("\n")]


def _parses_to(lines: list[str], indent: int, key: Any, value: Any) -> bool:
    body = "\n".join(line[indent:] if line[:indent].strip() == "" else line for line in lines)
    loaded = load(body + "\n")
    return loaded is not None and loaded == load(dump({key: value}))


def _patch(lines: list[str], indent: int, key: Any, old: Any, new: Any) -> list[str] | None:
    """An entry whose mapping value changed in a few keys: only those keys' lines are written anew (e.g. a deploy
    job's `needs`, one job of a workflow's `jobs`); its other lines and comments stay."""
    if not isinstance(old, dict) or not isinstance(new, dict) or len(lines) < 2:
        return None
    body = lines[1:]
    widths = [_width(x) for x in body if x.strip() and not x.lstrip().startswith("#")]
    if not widths:
        return None
    inner = widths[0]
    parsed = _entries(body, inner)
    if parsed is None:
        return None
    preamble, entries, trailing = parsed
    by_key = {e.key: e for e in entries}
    if set(by_key) != {str(k) for k in old}:
        return None
    out = [lines[0], *preamble]
    for name, value in new.items():
        entry = by_key.get(str(name))
        if entry is None:
            out += _dump_entry(name, value, inner)
        elif old.get(name, _MISSING) == value:
            out += entry.lead + entry.lines
        elif len(entry.lines) == 1 and _scalars(value):  # `needs: build` → `needs: [build, x]`
            out += [*entry.lead, " " * inner + _flow(name, value)]
        else:
            out += entry.lead + _dump_entry(name, value, inner)
    out += trailing
    return out if _parses_to(out, indent, key, new) else None


def _scalars(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str | int | float | bool) for v in value)


def _flow(key: Any, value: Any) -> str:
    text = yaml.dump({key: value}, Dumper=_Dumper, default_flow_style=None, sort_keys=False, width=1000)
    return text.rstrip("\n")


def _splice(
    lines: list[str], indent: int, old: dict[str, Any], new: dict[str, Any]
) -> tuple[list[str], list[_Entry]] | None:
    """The lines of mapping `new` laid out like `lines` (mapping `old` at `indent`), and the entries written
    anew (for the header)."""
    parsed = _entries(lines, indent)
    if parsed is None:
        return None
    preamble, entries, trailing = parsed
    by_key = {e.key: e for e in entries}
    if set(by_key) != {str(k) for k in old}:
        return None
    out = list(preamble)
    added: list[_Entry] = []
    for key, value in new.items():
        entry = by_key.get(str(key))
        if entry is not None and old.get(key, _MISSING) == value:
            out += entry.lead + entry.lines
            continue
        if entry is not None:
            body = _patch(entry.lines, indent, key, old[key], value) or _dump_entry(key, value, indent)
            out += entry.lead + body
            continue
        if out and out[-1].strip():
            out.append("")
        fresh = _Entry(str(key), [], _dump_entry(key, value, indent))
        added.append(fresh)
        out += fresh.lines
    out += trailing
    return out, added


def _with_header(lines: list[str], header: str, first: list[str] | None) -> list[str]:
    """`header` (comment lines) before the line `first[0]` when the text lacks it."""
    if first is None or header.strip().split("\n")[0].strip() in "\n".join(lines):
        return lines
    at = next((i for i, line in enumerate(lines) if line == first[0]), None)
    if at is None:
        return lines
    return [*lines[:at], *header.rstrip("\n").split("\n"), *lines[at:]]


def write(kind: str, doc: dict[str, Any], existing: str | None) -> str:
    """The text of a generated CI file `doc`, laid out like `existing` where it is unchanged (its top-level
    keys; within a changed mapping its unchanged keys).

    GitLab: the header comment goes before the first generated job when the file lacks it (a team's file), at
    the top of a fresh file. Falls back to a full dump when the layout is unusual or the spliced text would not
    parse to exactly `doc`. A file with CRLF line ends keeps them."""
    crlf = existing is not None and "\r\n" in existing
    text = _write(kind, doc, existing.replace("\r\n", "\n") if existing is not None else None)
    return text.replace("\n", "\r\n") if crlf else text


def _write(kind: str, doc: dict[str, Any], existing: str | None) -> str:
    header = GITHUB_HEADER if kind == "github" else GITLAB_HEADER
    fresh = header + dump(doc)
    old = load(existing)
    if existing is None or old is None:
        return fresh
    lines = existing.rstrip("\n").split("\n")
    spliced = _splice(lines, 0, old, doc)
    if spliced is None:
        return fresh
    out, added = spliced
    if kind == "gitlab":
        first = next((e.lines for e in added if is_leuchtfeuer_job(kind, e.key) and not is_test_job(kind, e.key)), None)
        out = _with_header(out, header, first)
    text = _annotate_actions("\n".join(out) + "\n")
    return text if load(text) == load(dump(doc)) else fresh
