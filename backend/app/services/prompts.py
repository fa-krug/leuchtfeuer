"""The texts of every event: a one-line ``summary``, a full Markdown ``prompt`` that someone (or their coding agent)
can act on without asking back, and a short ``handoff`` that points to it.

One function per event type, plain string templates in English. Each prompt says what is wrong, where (files,
lines, packages, jobs), the evidence, what done looks like and how to verify it with the ``leuchtfeuer`` CLI.
Everything that comes from outside (finding messages, log lines, stack traces) passes :func:`masking.mask`, and
findings' secrets arrive masked already, so no prompt carries a secret value.
"""

from __future__ import annotations

import posixpath
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.core.masking import head, mask

#: Findings, packages, jobs or differences listed in one prompt at most (the rest is counted).
MAX_ITEMS = 50
#: Characters of one free-text field (message, rule help, snippet) in a prompt.
TEXT = 1_500
#: Characters of a job log tail, stack trace or diff in a prompt.
BLOCK = 12_000


#: Characters of an id that prompts show; the CLI resolves such a prefix (``id_prefix``) to the full id.
SHORT_ID = 8


def short_id(value: Any) -> str:
    """The first :data:`SHORT_ID` characters of an id (``leuchtfeuer prompt 60146821``)."""
    return str(value or "")[:SHORT_ID]


@dataclass(frozen=True)
class Target:
    """Where an event belongs: its id (``leuchtfeuer prompt <id>``), project, repository and ref."""

    event_id: str
    project: str
    repository: str | None = None
    provider: str | None = None
    web_url: str | None = None
    branch: str | None = None
    commit: str | None = None

    @property
    def short_id(self) -> str:
        return short_id(self.event_id)


@dataclass(frozen=True)
class Texts:
    summary: str
    prompt: str
    handoff: str


# --- helpers -------------------------------------------------------------------------------------------------
def _clean(text: Any, limit: int = TEXT) -> str:
    return head(mask(str(text or "")).strip(), limit)


def _line(text: Any, limit: int = 300) -> str:
    """One line: whitespace collapsed, cut at ``limit``."""
    one = " ".join(mask(str(text or "")).split())
    return one if len(one) <= limit else one[: limit - 1] + "…"


def _short(sha: str | None) -> str:
    return (sha or "")[:12]


def _fence(text: str, lang: str = "") -> str:
    """A fenced block that its content cannot close."""
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{lang}\n{text.rstrip()}\n{fence}"


def _context(t: Target) -> str:
    parts = [f"Project **{t.project}**"]
    if t.repository:
        repo = f"repository `{t.repository}`"
        if t.provider:
            repo += f" ({t.provider}"
            repo += f", {t.web_url})" if t.web_url else ")"
        parts.append(repo)
    if t.branch:
        parts.append(f"branch `{t.branch}`")
    if t.commit:
        parts.append(f"commit `{_short(t.commit)}`")
    return ", ".join(parts) + "."


def _document(title: str, t: Target, sections: list[tuple[str, str]]) -> str:
    out = [f"# {title}", "", _context(t), ""]
    for heading, body in sections:
        if body.strip():
            out += [f"## {heading}", "", body.strip(), ""]
    out.append(f"_Event {t.short_id} · `leuchtfeuer prompt {t.short_id}` prints this again._")
    return "\n".join(out) + "\n"


def _handoff(t: Target, summary: str, where: str) -> str:
    lines = [summary]
    if where:
        lines.append(f"Where: {where}")
    lines.append(f"Run `leuchtfeuer prompt {t.short_id}` in the repository for the details.")
    return "\n".join(lines)


def _where_repo(t: Target) -> str:
    if not t.repository:
        return ""
    return f"`{t.repository}`" + (f" on `{t.branch}`" if t.branch else "")


def _findings_command(t: Target, *, new: bool = False) -> str:
    """The `leuchtfeuer findings` call that lists the findings of the event's repository and branch."""
    parts = ["leuchtfeuer findings", f'--project "{t.project}"']
    if t.repository:
        parts.append(f'--repo "{t.repository}"')
    if t.branch:
        parts.append(f'--branch "{t.branch}"')
    if new:
        parts.append("--new")
    return " ".join(parts)


def _more(total: int, shown: int, what: str, command: str = "leuchtfeuer findings") -> str:
    return f"\n\n…and {total - shown} more {what} (`{command}` lists them all)." if total > shown else ""


def _place(f: dict[str, Any]) -> str:
    if f.get("route"):
        return f"route `{f['route']}`"
    file = f.get("file") or "?"
    start, end = f.get("start_line"), f.get("end_line")
    if start and end and end != start:
        return f"`{file}:{start}-{end}`"
    return f"`{file}:{start}`" if start else f"`{file}`"


def _finding(f: dict[str, Any], index: int) -> str:
    """One finding as a numbered block: rule, place, message, rule help, flagged code."""
    title = f"{index}. **{f.get('tool')}:{f.get('rule_id')}** ({f.get('severity')}, {f.get('category')}) at {_place(f)}"
    lines = [title]
    if f.get("id"):
        lines.append(f"   - Finding id: `{short_id(f['id'])}`")
    if f.get("rule_name"):
        lines.append(f"   - Rule: {_line(f['rule_name'])}")
    lines.append(f"   - Message: {_line(f.get('message'), TEXT)}")
    if f.get("parameter"):
        lines.append(f"   - Parameter: `{_line(f['parameter'], 100)}`")
    if f.get("handler"):
        lines.append(f"   - Handler in the code (mapped from the route; check it): `{_line(f['handler'], 300)}`")
    if f.get("help"):
        lines.append(f"   - How to fix: {_line(f['help'], TEXT)}")
    if f.get("help_uri"):
        lines.append(f"   - More: {f['help_uri']}")
    if f.get("cwe"):
        lines.append(f"   - CWE: {', '.join(map(str, f['cwe'][:5]))}")
    if f.get("snippet"):
        code = "\n".join("   " + row for row in _clean(f["snippet"], 600).splitlines())
        lines.append("   - Flagged code:\n" + _fence(code))
    for key, label in (("accepted_by", "Accepted by"), ("accepted_until", "Accepted until")):
        if f.get(key):
            lines.append(f"   - {label}: {f[key]}")
    if f.get("justification"):
        lines.append(f"   - Justification given then: {_line(f['justification'], 500)}")
    return "\n".join(lines)


def _findings(findings: list[dict[str, Any]], total: int | None = None, command: str = "leuchtfeuer findings") -> str:
    shown = findings[:MAX_ITEMS]
    body = "\n".join(_finding(f, i) for i, f in enumerate(shown, start=1))
    return body + _more(total if total is not None else len(findings), len(shown), "findings", command)


def _files(findings: list[dict[str, Any]], limit: int = 3) -> str:
    places = list(dict.fromkeys(f.get("route") or f.get("file") or "?" for f in findings))
    shown = ", ".join(f"`{p}`" for p in places[:limit])
    return shown + (f" and {len(places) - limit} more" if len(places) > limit else "")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


VERIFY_SCAN = (
    "Run `leuchtfeuer run --no-upload` in the repository: it runs the enabled scanners locally and lists what "
    "they find, without uploading. Then push and let the pipeline run: its scan must no longer report the "
    "findings above."
)
TRIAGE = (
    "A finding that is no real problem is triaged with a reason, never silenced without one: "
    '`leuchtfeuer triage <finding-id> --false-positive --reason "…"` (or `--wont-fix`), or, for a risk someone '
    'may accept for a while, `leuchtfeuer triage <finding-id> --accept-risk --until YYYY-MM-DD --reason "…"`.'
)


# --- one function per event type ------------------------------------------------------------------------------
def gate_failed(t: Target, d: dict[str, Any]) -> Texts:
    findings = d.get("findings") or []
    total = int(d.get("findings_total", len(findings)))
    gates = d.get("gates") or []
    summary = _line(
        f"Quality gate failed on {t.branch or 'a branch'} of {t.repository or t.project}: "
        + (_plural(total, "new finding") if total else "; ".join(g.get("message", "") for g in gates[:2]))
    )
    gate_lines = "\n".join(f"- **{_line(g.get('name'))}**: {_line(g.get('message'))}" for g in gates)
    what = (
        "The quality gate of this branch failed. Leuchtfeuer judges only what is new compared with the baseline "
        "(the target branch, or the default branch), so everything below was introduced by this branch.\n\n"
        f"Failed gates:\n{gate_lines or '- (none recorded)'}"
    )
    if d.get("pipeline_url"):
        what += f"\n\nPipeline: {d['pipeline_url']}"
    command = _findings_command(t, new=True)
    evidence = (
        _findings(findings, total, command) + f"\n\n`{command}` lists them with their ids."
        if findings
        else "No findings: the gates above failed on tests or coverage."
    )
    done = (
        "- The new findings are fixed in the code, or each one that is no real problem is triaged.\n"
        "- Failing tests pass and coverage gates are met, where they failed.\n"
        "- The next pipeline of this branch passes the gate."
    )
    verify = VERIFY_SCAN + f' `leuchtfeuer status --project "{t.project}"` shows the gate of the latest scan.'
    prompt = _document(
        "Fix the failed quality gate",
        t,
        [("What is wrong", what), ("Findings", evidence), ("Done when", done), ("Triage", TRIAGE), ("Verify", verify)],
    )
    where = _where_repo(t) + (f": {_files(findings)}" if findings else "")
    return Texts(summary, prompt, _handoff(t, summary, where))


def findings_new(t: Target, d: dict[str, Any]) -> Texts:
    findings = d.get("findings") or []
    total = int(d.get("findings_total", len(findings)))
    summary = _line(f"{_plural(total, 'new finding')} on the default branch of {t.repository or t.project}")
    what = (
        "The scheduled scan of the default branch found problems that the previous scan did not report: new "
        "scanner rules, new advisories, or code that reached the branch without a gate."
    )
    done = (
        "- Each finding is fixed in the code, or triaged with a reason when it is no real problem.\n"
        "- The next scan of the default branch no longer reports them."
    )
    prompt = _document(
        "Fix new findings on the default branch",
        t,
        [
            ("What is wrong", what),
            ("Findings", _findings(findings, total, _findings_command(t, new=True))),
            ("Done when", done),
            ("Triage", TRIAGE),
            ("Verify", VERIFY_SCAN),
        ],
    )
    return Texts(summary, prompt, _handoff(t, summary, _where_repo(t) + f": {_files(findings)}"))


def cve_new(t: Target, d: dict[str, Any]) -> Texts:
    pkg = d.get("package") or {}
    vulns = d.get("vulnerabilities") or []
    target = d.get("target") or {}
    name = pkg.get("name", "?")
    versions = ", ".join(pkg.get("versions") or []) or "?"
    ids = ", ".join(v.get("id", "?") for v in vulns[:3]) + (f" and {len(vulns) - 3} more" if len(vulns) > 3 else "")
    summary = _line(f"{ids} in {name} {versions} ({target.get('label') or t.repository or t.project})")
    fixed = [v["fixed_version"] for v in vulns if v.get("fixed_version")]
    rows = []
    for v in vulns[:MAX_ITEMS]:
        row = f"- **{v.get('id')}** ({v.get('severity')})"
        if v.get("kev"):
            row += ", known to be exploited"
        if v.get("epss") is not None:
            row += f", EPSS {float(v['epss']):.3f}"
        row += f": fixed in {v['fixed_version']}" if v.get("fixed_version") else ": no fixed version known yet"
        if v.get("aliases"):
            row += f" (also {', '.join(v['aliases'][:3])})"
        if v.get("description"):
            row += f"\n  {_line(v['description'], 500)}"
        rows.append(row)
    where_text = (
        f"The container image `{target.get('ref')}`" + (f" ({target['digest']})" if target.get("digest") else "")
        if target.get("kind") == "image"
        else "The dependencies of the repository (its source SBOM)"
    )
    what = (
        f"{where_text} contains the package `{name}` ({pkg.get('type') or 'unknown type'}) in version {versions}, "
        f"which has known vulnerabilities." + (f" Package URL: `{pkg['purl']}`." if pkg.get("purl") else "")
    )
    fix = (
        f"Upgrade `{name}` to {', '.join(dict.fromkeys(fixed))} or later"
        if fixed
        else f"No fixed version of `{name}` is known yet: remove or replace it, or document why it is not affected"
    )
    fix += ". If it comes in through another package or the base image, upgrade that one (or the base image) instead."
    done = (
        f"- {fix}\n"
        "- The next vulnerability check no longer matches these vulnerabilities, or each one that does not affect "
        "the application is marked `not_affected` with a justification (VEX)."
    )
    verify = (
        "Rebuild, then run `leuchtfeuer sbom <image>` (images) or `leuchtfeuer run --no-upload` (source SBOM) and "
        "check that the new SBOM lists a fixed version. Push: the next scheduled pipeline (`leuchtfeuer daily`) checks "
        "the vulnerabilities again and closes this event when they are gone."
    )
    prompt = _document(
        f"Fix vulnerable package {name}",
        t,
        [("What is wrong", what), ("Vulnerabilities", "\n".join(rows)), ("Done when", done), ("Verify", verify)],
    )
    where = (target.get("label") or _where_repo(t)) + (f", package `{name}`")
    return Texts(summary, prompt, _handoff(t, summary, where))


#: The ecosystems of the dependency check -> the ``leuchtfeuer deps update --ecosystem`` that upgrades them.
DEPS_UPDATE_ECOSYSTEMS = {"npm": "npm", "pypi": "uv", "go": "go"}


def _deps_update_commands(packages: list[dict[str, Any]]) -> list[str]:
    """One ``leuchtfeuer deps update`` per ecosystem, with the directories of the manifests that pin the packages."""
    dirs: dict[str, set[str]] = {}
    for p in packages:
        ecosystem = DEPS_UPDATE_ECOSYSTEMS.get(str(p.get("ecosystem") or ""))
        if ecosystem is None:
            continue
        manifest = str(p.get("manifest") or "")
        dirs.setdefault(ecosystem, set()).add(posixpath.dirname(manifest) or ".")
    out = []
    for ecosystem in sorted(dirs):
        found = sorted(dirs[ecosystem])
        flags = "".join(f" --dir {shlex.quote(d)}" for d in found[:10])
        out.append(f"leuchtfeuer deps update --ecosystem {ecosystem}{flags}")
    return out


#: The command that records a dependency hold (needs the maintainer role in the project).
DEPS_HOLD = (
    '`leuchtfeuer deps hold <ecosystem>:<name> --below <first version that breaks> --reason "…" [--until YYYY-MM-DD]`'
)


def _day(value: Any) -> str:
    """The date of an ISO timestamp (``2027-03-01T23:59:59+00:00`` → ``2027-03-01``)."""
    return _line(value)[:10]


def _package(p: dict[str, Any], latest: str) -> str:
    row = f"- `{_line(p.get('name'))}` ({_line(p.get('ecosystem'))}): {_line(p.get('current')) or '?'} → {latest}"
    return row + (f" in `{_line(p['manifest'])}`" if p.get("manifest") else "")


def _outdated_row(p: dict[str, Any]) -> str:
    row = _package(p, f"**{_line(p.get('latest'))}**")
    expired = p.get("hold_expired")
    if isinstance(expired, dict):
        row += f". Its hold expired on {_day(expired.get('expired_at'))}: {_line(expired.get('reason'), 500)}"
        if expired.get("below"):
            row += f" (held below {_line(expired['below'])})"
        row += ". Check whether the blocker is gone; if not, record the hold again."
    return row


def _held_row(p: dict[str, Any]) -> str:
    ceiling = f"held below {_line(p['below'])}" if p.get("below") else "every newer version held"
    row = _package(p, _line(p.get("latest"))) + f", {ceiling}: {_line(p.get('reason'), 500)}"
    return row + (f" (until {_day(p['expires_at'])})" if p.get("expires_at") else "")


def dependencies_outdated(t: Target, d: dict[str, Any]) -> Texts:
    packages = d.get("packages") or []
    total = int(d.get("total", len(packages)))
    held = d.get("held") or []
    held_total = int(d.get("held_total", len(held)))
    summary = _line(
        f"{_plural(total, 'outdated dependency')} in {t.repository or t.project}"
        + (f" ({held_total} held back)" if held_total else "")
    )
    rows = [_outdated_row(p) for p in packages[:MAX_ITEMS]]
    more = f"\n…and {total - len(rows)} more." if total > len(rows) else ""
    held_rows = [_held_row(p) for p in held[:MAX_ITEMS]]
    held_more = f"\n…and {held_total - len(held_rows)} more." if held_total > len(held_rows) else ""
    held_text = (
        "A maintainer recorded why these cannot be upgraded yet (a dependency hold). Leave them as they are.\n\n"
        + "\n".join(held_rows)
        + held_more
        if held_rows
        else ""
    )
    manifests = sorted({p.get("manifest") for p in packages if p.get("manifest")})
    images = [p for p in packages if p.get("ecosystem") == "docker"]
    what = (
        "The scheduled dependency check found newer versions of these dependencies. Outdated dependencies collect "
        "known vulnerabilities and make later upgrades harder."
    ) + (
        " Entries with ecosystem `docker` are base images of a Dockerfile's `FROM` line with a newer tag of the same"
        " line (same major and minor version, same variant such as `-slim` or `-alpine`)."
        if images
        else ""
    )
    done = (
        "- Each dependency is upgraded to the version shown (or the newest one that works), the lock files are "
        "updated, and the build and tests pass.\n"
        + (
            "- Each base image (`docker`) has the new tag in its Dockerfile's `FROM` line, in every stage that uses "
            "it: `FROM python:3.12.7-slim AS build` becomes `FROM python:3.12.9-slim AS build`. A digest pinned "
            "next to the tag (`@sha256:…`) is replaced by the new tag's digest or dropped, never kept with the new "
            "tag. Nothing else in the Dockerfile changes.\n"
            if images
            else ""
        )
        + f"- A dependency that cannot be upgraded yet gets a hold with the reason: {DEPS_HOLD} (ecosystem `npm`, "
        "`pypi`, `go` or `docker`). It needs the maintainer role in the project; without it, give the reason in the "
        "change description so a maintainer can add the hold. Held packages are listed as held, not outdated.\n"
        "- The next dependency check no longer lists them as outdated."
    )
    commands = _deps_update_commands(packages)
    verify_images = (
        "For base images, edit the `FROM` lines by hand: the merge request's pipeline builds the image, which "
        "verifies that the tag exists and the build still works. "
        if images
        else ""
    )
    verify = (
        verify_images
        + (
            f"Run {' and '.join(f'`{c}`' for c in commands)} in the repository to upgrade them with the project's own "
            "package manager (it updates the lock files and leaves held packages alone; `--allow-major` also takes new "
            "major versions), then run the tests. "
            if commands
            else ""
            if len(images) == len(packages)
            else "Upgrade them with the project's own package manager (and its lock files), then run the tests. "
        )
        + "Push: the next scheduled pipeline (`leuchtfeuer daily`) checks the dependencies again and closes this event."
    )
    prompt = _document(
        "Upgrade outdated dependencies",
        t,
        [
            ("What is wrong", what),
            ("Dependencies", "\n".join(rows) + more),
            ("Held back", held_text),
            ("Done when", done),
            ("Verify", verify),
        ],
    )
    where = _where_repo(t) + (f": {', '.join(f'`{m}`' for m in manifests[:3])}" if manifests else "")
    return Texts(summary, prompt, _handoff(t, summary, where))


_CAUSES = {
    "leuchtfeuer": "a job Leuchtfeuer generated fails here",
    "upload": "the Leuchtfeuer job could not finish (CLI download, configuration, connection or server)",
    "gate": "the quality gate failed (see the scan)",
    "tests": "the tests fail",
    "own": "a job of the team fails",
}


def pipeline_failed(t: Target, d: dict[str, Any]) -> Texts:
    jobs = d.get("jobs") or []
    names = ", ".join(j.get("name", "?") for j in jobs[:3]) + (f" and {len(jobs) - 3} more" if len(jobs) > 3 else "")
    summary = _line(f"Pipeline failed on {t.branch or 'a branch'} of {t.repository or t.project}: {names}")
    blocks = []
    for j in jobs[:10]:
        lines = [f"### Job `{j.get('name')}`"]
        if j.get("url"):
            lines.append(f"Job: {j['url']}")
        cause = j.get("cause") or ""
        lines.append(
            f"Diagnosis: {_CAUSES.get(cause, 'unknown cause')}" + (f": {j['detail']}" if j.get("detail") else "")
        )
        if j.get("fix") == "disable_scan":
            tools = ", ".join(j.get("tools") or [j.get("tool") or "?"])
            lines.append(f"Suggested change: turn off the scan ({tools}) in `.leuchtfeuer.yml` until it works here.")
        elif j.get("fix") == "restore_test":
            lines.append(f"Suggested change: bring back the original job `{j.get('original')}` instead of the copy.")
        elif j.get("fix") == "remove_test":
            lines.append("Suggested change: remove the test job Leuchtfeuer created.")
        if j.get("log_tail"):
            lines.append("End of the job log (credentials masked):\n" + _fence(_clean(j["log_tail"], BLOCK)))
        blocks.append("\n".join(lines))
    what = "A CI pipeline of this repository failed." + (
        f" Pipeline: {d['pipeline_url']}" if d.get("pipeline_url") else ""
    )
    if d.get("ci_path"):
        what += f" CI file: `{d['ci_path']}`."
    done = (
        "- The cause of each failed job is fixed (code, tests or CI file), without turning off checks that work.\n"
        "- The next pipeline of this branch succeeds."
    )
    verify = (
        "Reproduce the failing command locally where possible; for a Leuchtfeuer job, `leuchtfeuer run --no-upload` "
        "runs the same scans locally and `leuchtfeuer doctor` checks the Leuchtfeuer variables and the connection to "
        "the server. Push and let the pipeline run: it must pass."
    )
    prompt = _document(
        "Fix the failed pipeline",
        t,
        [("What is wrong", what), ("Failed jobs", "\n\n".join(blocks)), ("Done when", done), ("Verify", verify)],
    )
    return Texts(summary, prompt, _handoff(t, summary, _where_repo(t) + f", jobs {names}"))


def pipeline_standard(t: Target, d: dict[str, Any]) -> Texts:
    diffs = d.get("differences") or []
    path = d.get("ci_path") or "the CI file"
    state = d.get("state")
    summary = _line(
        f"CI file of {t.repository or t.project} "
        + (
            "has no Leuchtfeuer jobs"
            if state == "missing"
            else f"differs from the standard ({_plural(len(diffs), 'difference')})"
        )
    )
    rows = [
        f"- `{x.get('job')}`: {x.get('kind')}"
        + (f" ({', '.join(x.get('tools') or [])})" if x.get("tools") else "")
        + (f", expected {_line(x.get('expected'), 200)}" if x.get("expected") else "")
        + (f", found {_line(x.get('actual'), 200)}" if x.get("actual") else "")
        for x in diffs[:MAX_ITEMS]
    ]
    what = (
        f"The Leuchtfeuer jobs in `{path}` no longer match what Leuchtfeuer generates for the scans this repository "
        "runs: pinned images or tool versions are old, jobs are missing or settings differ. Scanner commands adapted "
        "to the repository are fine and not listed."
    )
    if state == "missing":
        what = f"`{path}` has no Leuchtfeuer jobs: the repository's pipeline does not scan it any more."
    evidence = "\n".join(rows) or "-"
    if d.get("diff"):
        evidence += "\n\nThis diff brings the file back to the standard (the team's own jobs are kept):\n" + _fence(
            head(str(d["diff"]), BLOCK), "diff"
        )
    done = (
        f"- `{path}` has the standard Leuchtfeuer jobs again (apply the diff, or regenerate the file with "
        "`leuchtfeuer init`), keeping the team's own jobs.\n"
        "- The next scheduled pipeline reports the CI file as current."
    )
    verify = (
        "Run `leuchtfeuer doctor` in the repository and push; the next scheduled pipeline checks the file again and "
        "closes this event when it is current."
    )
    prompt = _document(
        "Bring the CI file back to the standard",
        t,
        [("What is wrong", what), ("Differences", evidence), ("Done when", done), ("Verify", verify)],
    )
    return Texts(summary, prompt, _handoff(t, summary, _where_repo(t) + f": `{path}`"))


def dast_findings(t: Target, d: dict[str, Any]) -> Texts:
    findings = d.get("findings") or []
    total = int(d.get("findings_total", len(findings)))
    target = d.get("target_url") or "the staging target"
    summary = _line(f"{_plural(total, 'new finding')} on {target} ({t.repository or t.project})")
    what = (
        f"The scheduled dynamic test of the running application at {target} found these problems. Each one is a "
        "route of the application; where Leuchtfeuer could map it, the handler in the code is named."
    )
    done = (
        "- Each finding is fixed in the code (or the server configuration), or triaged with a reason.\n"
        "- After the fix is deployed to the staging target, the next dynamic test no longer reports it."
    )
    verify = (
        "Deploy the fix to the staging target and run `leuchtfeuer dast run` against it (the scheduled pipeline "
        "does this daily); the findings must be gone."
    )
    prompt = _document(
        "Fix findings of the dynamic test",
        t,
        [
            ("What is wrong", what),
            ("Findings", _findings(findings, total)),
            ("Done when", done),
            ("Triage", TRIAGE),
            ("Verify", verify),
        ],
    )
    return Texts(summary, prompt, _handoff(t, summary, f"{target}: {_files(findings)}"))


def bug(t: Target, d: dict[str, Any]) -> Texts:
    service = d.get("service") or "?"
    exc = d.get("exception_type") or "Error"
    message = _line(d.get("message"), 200)
    summary = _line(f"{exc} in {service}: {message}")
    facts = [
        f"- Service: `{service}`" + (f", version `{d['version']}`" if d.get("version") else ""),
        f"- Error: `{_line(exc, 200)}`",
        f"- Message: {_line(d.get('message'), TEXT)}",
        f"- First seen: {d.get('first_seen')}, last seen: {d.get('last_seen')}, "
        f"{_plural(int(d.get('count') or 1), 'time')}",
    ]
    if d.get("frames"):
        facts.append("- In-app frames: " + ", ".join(f"`{f}`" for f in d["frames"][:5]))
    evidence = "\n".join(facts)
    if d.get("stacktrace"):
        evidence += "\n\nStack trace (credentials masked):\n" + _fence(_clean(d["stacktrace"], BLOCK))
    what = (
        f"The running application `{service}` logs this error. Leuchtfeuer groups errors by type, message (numbers, "
        "ids and quoted values left out) and the top frames of the application's own code, so every occurrence "
        "below is the same bug."
    )
    done = (
        "- The cause is fixed in the code (not only the log line silenced), with a test that reproduces it where "
        "possible.\n"
        "- After the fix is deployed, the error no longer appears in the logs."
    )
    verify = (
        "Run the tests that cover the code in the stack trace. After the deployment, mark it fixed with "
        f"`leuchtfeuer event fixed {t.short_id}`; `leuchtfeuer inbox` then no longer lists it, and if the error comes "
        "back, Leuchtfeuer raises it again. Unmarked, it counts as fixed once the new version of the service has "
        "logged for a day without it (or after 7 quiet days)."
    )
    prompt = _document(
        f"Fix {exc} in {service}",
        t,
        [("What is wrong", what), ("Evidence", evidence), ("Done when", done), ("Verify", verify)],
    )
    where = f"`{service}`" + (f" ({', '.join(d['frames'][:2])})" if d.get("frames") else "")
    return Texts(summary, prompt, _handoff(t, summary, where))


def accepted_risk_expired(t: Target, d: dict[str, Any]) -> Texts:
    findings = d.get("findings") or []
    summary = _line(f"Accepted risk expired for {_plural(len(findings), 'finding')} in {t.repository or t.project}")
    what = (
        "These findings were accepted as a risk until a date that has passed. They count again: in the KPIs and as "
        "open findings."
    )
    done = (
        "- Each finding is fixed in the code, or accepted again with a new justification and date by someone who "
        'may decide that: `leuchtfeuer triage <finding-id> --accept-risk --until YYYY-MM-DD --reason "…"`.\n'
        "- The next scan of the default branch no longer reports the fixed ones."
    )
    prompt = _document(
        "Deal with expired accepted risks",
        t,
        [("What is wrong", what), ("Findings", _findings(findings)), ("Done when", done), ("Verify", VERIFY_SCAN)],
    )
    return Texts(summary, prompt, _handoff(t, summary, _where_repo(t) + f": {_files(findings)}"))


BUILDERS: dict[str, Callable[[Target, dict[str, Any]], Texts]] = {
    "gate_failed": gate_failed,
    "findings_new": findings_new,
    "cve_new": cve_new,
    "dependencies_outdated": dependencies_outdated,
    "pipeline_failed": pipeline_failed,
    "pipeline_standard": pipeline_standard,
    "dast_findings": dast_findings,
    "bug": bug,
    "accepted_risk_expired": accepted_risk_expired,
}


def build(event_type: str, target: Target, details: dict[str, Any]) -> Texts:
    return BUILDERS[event_type](target, details)


# --- the release step (web UI only) ---------------------------------------------------------------------------
#: What the problem page shows in place of a one-time token until the user copies, shares or downloads the prompt.
TOKEN_PLACEHOLDER = "<one-time-token>"  # noqa: S105 - a placeholder, no token
#: The heading of the release step.
RELEASE_HEADING = "## After the release"


def release_section(base_url: str, problem_id: Any, token: str = TOKEN_PLACEHOLDER) -> str:
    """The release step the problem page adds to a prompt: once the fix is released, mark the problem fixed with a
    one-time token (``lfo_``). Never part of the stored prompt (webhooks, e-mail, ``leuchtfeuer prompt``): only the
    page adds it, with :data:`TOKEN_PLACEHOLDER` until the user copies, shares or downloads the prompt."""
    base = base_url.rstrip("/")
    pid = str(problem_id)
    curl = "\n".join(
        [
            f'curl -fsS -X POST "{base}/api/v1/problems/{pid}/release" \\',
            f'  -H "Authorization: Bearer {token}" \\',
            '  -H "Content-Type: application/json" \\',
            """  -d '{"reason": "released <version or commit>"}'""",
        ]
    )
    cli = f'leuchtfeuer event fixed {base}/problems/{pid} --token {token} --reason "released <version or commit>"'
    return "\n".join(
        [
            RELEASE_HEADING,
            "",
            "Once the fix is released (merged and deployed), tell Leuchtfeuer that this problem is fixed. The one-time"
            " token below can only mark this one problem fixed, works once and expires 14 days after it was created.",
            "",
            _fence(curl, "sh"),
            "",
            "Or with the CLI (no login needed with `--token`):",
            "",
            _fence(cli, "sh"),
            "",
            "If a scan or check closes the problem first, that is fine: the token then changes nothing.",
        ]
    )


def with_release(prompt: str, section: str) -> str:
    """The prompt with the release section inserted before its final line (``_Event … prints this again._``)."""
    body = prompt.rstrip("\n")
    head, sep, footer = body.rpartition("\n_Event ")
    if not sep:
        return f"{body}\n\n{section}\n"
    return f"{head.rstrip()}\n\n{section}\n\n_Event {footer}\n"
