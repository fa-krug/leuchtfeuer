"""Rewire: team jobs that only repeat a scan the Leuchtfeuer pipeline runs.

With rewiring on, the generator removes (GitLab) or disables (GitHub, `if: ${{ false }}` in the other
workflow) a job of the team when every command in it either runs a scanner that is selected for the
Leuchtfeuer pipeline or only prepares for it (installs, `cd`, downloads). A job that does anything else
(a formatter check, a build, a test, an unknown action), feeds GitLab's own reports, or that other jobs
need, stays as it is, with the reason. The Leuchtfeuer jobs report every finding and the quality gate
judges new ones, so the pipeline no longer fails on findings that already exist: that is the risk the
person accepts by switching rewiring on.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.services import pipelines, testjobs

_B = r"(?:(?<=[\s/])|^)"  # a command word starts after a blank or a path (node_modules/.bin/eslint)
_E = r"(?=\s|$)"
TOOL_COMMANDS: dict[str, re.Pattern[str]] = {
    tool: re.compile(_B + pattern + _E)
    for tool, pattern in {
        "ruff": r"ruff\s+check",
        "mypy": r"d?mypy",
        "bandit": r"bandit",
        "pyright": r"(?:based)?pyright",
        "eslint": r"eslint",
        "stylelint": r"stylelint",
        "biome": r"biome\s+(?:lint|check|ci)",
        "golangci-lint": r"golangci-lint\s+run",
        "gosec": r"gosec",
        "gitleaks": r"gitleaks(?:\s+(?:detect|git|dir|protect))?",
        "hadolint": r"hadolint",
        "shellcheck": r"shellcheck",
        "checkov": r"checkov",
        "opengrep": r"opengrep(?:\s+scan)?",
        "grype": r"grype",
        "osv-scanner": r"osv-scanner",
        "syft": r"syft",
        "jscpd": r"jscpd",
        "swiftlint": r"swiftlint(?:\s+lint)?",
        "mobsfscan": r"mobsfscan",
        "lizard": r"lizard",
    }.items()
}
_TSC = re.compile(_B + r"(?:vue-)?tsc" + _E)
# GitHub actions that are a scanner of the catalog.
TOOL_ACTIONS = {
    "astral-sh/ruff-action": "ruff",
    "chartboost/ruff-action": "ruff",
    "golangci/golangci-lint-action": "golangci-lint",
    "gitleaks/gitleaks-action": "gitleaks",
    "hadolint/hadolint-action": "hadolint",
    "ludeeus/action-shellcheck": "shellcheck",
    "bridgecrewio/checkov-action": "checkov",
    "anchore/scan-action": "grype",
    "anchore/sbom-action": "syft",
    "google/osv-scanner-action": "osv-scanner",
}
# Actions that only prepare a job (checkout, toolchains, caches).
SETUP_ACTIONS = re.compile(
    r"^(?:actions/(?:checkout|setup-[\w-]+|cache)|astral-sh/setup-uv|pnpm/action-setup|oven-sh/setup-bun"
    r"|dtolnay/rust-toolchain|ruby/setup-ruby)@"
)
SETUP = re.compile(
    r"^\s*(?:cd|pushd|popd|echo|printf|mkdir|export|set|true|chmod|source|\.|ls|cat|which|command|hash|env"
    r"|git\s+config|(?:python3?\s+-m\s+)?pip3?\s+install|uv\s+(?:sync|pip\s+install|tool\s+install|venv|python\s+install)"
    r"|python3?\s+-m\s+venv|poetry\s+install|pipenv\s+(?:install|sync)|npm\s+(?:ci|install|i)|yarn(?:\s+install)?"
    r"|pnpm\s+install|corepack\s+enable|apk\s+(?:add|update)|apt-get\s+(?:update|install)|apt\s+(?:update|install)"
    r"|go\s+(?:install|mod\s+download)|curl|wget|tar|unzip|sha256sum|brew\s+install)(?=\s|$)"
)
_PKG_SCRIPT = re.compile(r"^\s*(npm|yarn|pnpm)\s+(?:run(?:-script)?\s+)?([\w:.-]+)(?=\s|$)")
_GITLAB_OWN_REPORTS = {"codequality"}


@dataclass
class Plan:
    ci: str
    files: dict[str, str] = field(default_factory=dict)
    outcomes: list[dict[str, str]] = field(default_factory=list)


def _leuchtfeuer_job(kind: str, tool: str) -> str:
    return pipelines.tool_job(kind, tool)


def _selected(tools: list[str]) -> set[str]:
    out = set(tools)
    if "grype-image" in out:
        out.add("grype")
    out.add("gitleaks")  # always part of the upload job
    return out


@dataclass
class _Work:
    tools: set[str] = field(default_factory=set)
    other: list[str] = field(default_factory=list)


def _classify(lines: list[str], cwd: str | None, ctx: testjobs.Context, work: _Work) -> None:
    for line in lines:
        for raw in line.split("\n"):
            for _, chunk in testjobs._split_keep(raw):
                text = chunk.strip()
                if not text or text.startswith("#"):
                    continue
                m = testjobs._CD.match(chunk)
                if m:
                    cwd = testjobs._cd(cwd, m.group(1))
                    continue
                _chunk(text, cwd, ctx, work, depth=0)


def _chunk(text: str, cwd: str | None, ctx: testjobs.Context, work: _Work, depth: int) -> None:
    found = {tool for tool, rx in TOOL_COMMANDS.items() if rx.search(text)}
    if _TSC.search(text) and "--noEmit" in text:
        found.add("tsc")
    if found:
        work.tools |= found
        return
    script = _PKG_SCRIPT.match(text)
    if script and depth == 0 and script.group(2) not in {"ci", "install", "i", "add"}:
        command = ((ctx.package(cwd) or {}).get("scripts") or {}).get(script.group(2))
        if isinstance(command, str) and command.strip():
            for _, part in testjobs._split_keep(command):
                if part.strip():
                    _chunk(part.strip(), cwd, ctx, work, depth + 1)
            return
    if SETUP.match(text):
        return
    work.other.append(text)


def _verdict(work: _Work, selected: set[str], kind: str) -> tuple[str, str]:
    """("removed" | "kept" | "", detail): "" when the job runs no scanner at all."""
    if not work.tools:
        return "", ""
    names = sorted(work.tools)
    missing = sorted(work.tools - selected)
    if missing:
        return (
            "kept",
            f"runs {', '.join(missing)}, which the Leuchtfeuer pipeline does not run; switch it on to replace this job",
        )
    if work.other:
        shown = "; ".join(f"`{o[:60]}`" for o in dict.fromkeys(work.other))
        return "kept", f"runs {', '.join(names)}, but also {shown}"
    jobs = list(dict.fromkeys(_leuchtfeuer_job(kind, t) for t in sorted(work.tools)))
    english = f"only runs {', '.join(names)}, which {', '.join(jobs)} now run{'s' if len(jobs) == 1 else ''}"
    return "removed", english


def plan(
    kind: str,
    ci_text: str,
    stack: dict[str, Any],
    tools: list[str],
    files: dict[str, str] | None = None,
) -> Plan:
    """Remove or disable the team's duplicate scanner jobs; ``files`` are CI files already changed."""
    ctx = testjobs.Context.from_stack(kind, stack)
    selected = _selected(tools)
    if kind == "github":
        return _plan_github(ctx, ci_text, selected, dict(files or {}))
    return _plan_gitlab(ctx, ci_text, selected)


def _references(doc: dict[str, Any], name: str, jobs: dict[str, Any]) -> list[str]:
    out = []
    for key, job in jobs.items():
        if key == name or not isinstance(job, dict):
            continue
        refs: list[Any] = []
        for ref in ("needs", "dependencies"):
            value = job.get(ref)
            refs += [value] if isinstance(value, str) else list(value or []) if isinstance(value, list) else []
        ext = job.get("extends")
        refs += [ext] if isinstance(ext, str) else list(ext or []) if isinstance(ext, list) else []
        if any(pipelines._need_name(r) == name for r in refs):
            out.append(str(key))
    return sorted(out)


def _plan_gitlab(ctx: testjobs.Context, ci_text: str, selected: set[str]) -> Plan:
    doc = pipelines.load(ci_text)
    result = Plan(ci=ci_text)
    if doc is None:
        return result
    remove: list[str] = []
    for name, job in doc.items():
        if (
            not isinstance(name, str)
            or not isinstance(job, dict)
            or name in testjobs.GITLAB_RESERVED
            or name.startswith(".")
            or pipelines.is_reserved_name("gitlab", name)
            or testjobs._disabled_gitlab(job)
            or "trigger" in job
        ):
            continue
        work = _Work()
        cwd = "."
        for line in testjobs._flatten(job.get("before_script")):
            for _, chunk in testjobs._split_keep(line):
                m = testjobs._CD.match(chunk)
                if m:
                    cwd = testjobs._cd(cwd, m.group(1)) or "."
        _classify(testjobs._flatten(job.get("script")), cwd, ctx, work)
        action, detail = _verdict(work, selected, "gitlab")
        if not action:
            continue
        reports = (job.get("artifacts") or {}).get("reports") if isinstance(job.get("artifacts"), dict) else None
        own = sorted(set(reports or {}) - _GITLAB_OWN_REPORTS) if isinstance(reports, dict) else []
        users = _references(doc, name, doc)
        if action == "removed" and own:
            action, detail = (
                "kept",
                testjobs.join_texts("; ", [detail, f"kept because it feeds GitLab's {', '.join(own)} report"]),
            )
        elif action == "removed" and users:
            action, detail = "kept", testjobs.join_texts("; ", [detail, f"kept because {', '.join(users)} need it"])
        if action == "removed":
            remove.append(name)
        result.outcomes.append({"job": name, "action": action, "detail": detail, "file": ""})
    if remove:
        out = {k: v for k, v in doc.items() if k not in remove}
        result.ci = pipelines.GITLAB_HEADER + pipelines.dump(out)
    return result


def _plan_github(ctx: testjobs.Context, ci_text: str, selected: set[str], files: dict[str, str]) -> Plan:
    result = Plan(ci=ci_text, files=files)
    for path, original in sorted(ctx.workflows.items()):
        text = files.get(path, original)
        wf = pipelines.load(text)
        if wf is None or not isinstance(wf.get("jobs"), dict):
            continue
        disable: list[tuple[str, str]] = []
        for name, job in wf["jobs"].items():
            if not isinstance(name, str) or not isinstance(job, dict) or "uses" in job:
                continue
            if testjobs._github_disabled(job):
                continue
            work = _Work()
            steps = job.get("steps") if isinstance(job.get("steps"), list) else []
            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if isinstance(uses, str):
                    tool = TOOL_ACTIONS.get(uses.split("@", 1)[0])
                    if tool:
                        work.tools.add(tool)
                    elif not SETUP_ACTIONS.match(uses):
                        work.other.append(uses)
                elif isinstance(step.get("run"), str):
                    _classify([step["run"]], testjobs._working_dir(wf, job, step), ctx, work)
            action, detail = _verdict(work, selected, "github")
            if not action:
                continue
            label = f"{path.rsplit('/', 1)[-1]}: {name}"
            users = sorted(
                str(k)
                for k, j in wf["jobs"].items()
                if isinstance(j, dict)
                and name in ([j["needs"]] if isinstance(j.get("needs"), str) else j.get("needs") or [])
            )
            if action == "removed" and users:
                action, detail = "kept", testjobs.join_texts("; ", [detail, f"kept because {', '.join(users)} need it"])
            if action == "removed":
                action = "disabled"
                targets = ", ".join(dict.fromkeys(_leuchtfeuer_job("github", t) for t in sorted(work.tools)))
                disable.append((name, targets))
                detail = testjobs.join_texts("; ", [detail, "disabled with if: ${{ false }}"])
            result.outcomes.append({"job": label, "action": action, "detail": detail, "file": path})
        if disable:
            result.files[path] = testjobs._disable_github_jobs(text, disable)
    return result


def changed_jobs(kind: str, candidate: str, reference: str) -> tuple[list[str], list[str]]:
    """Team jobs of ``reference`` that ``candidate`` dropped, and those it changed."""
    old, new = pipelines.load(reference), pipelines.load(candidate) or {}
    if old is None:
        return [], []
    if kind == "github":
        old_jobs = old.get("jobs") if isinstance(old.get("jobs"), dict) else {}
        new_jobs = new.get("jobs") if isinstance(new.get("jobs"), dict) else {}
    else:
        old_jobs = {k: v for k, v in old.items() if k != "stages"}
        new_jobs = new
    team = {k: v for k, v in old_jobs.items() if not pipelines.is_leuchtfeuer_job(kind, k)}
    dropped = sorted(str(k) for k in team if k not in new_jobs)
    changed = sorted(str(k) for k, v in team.items() if k in new_jobs and new_jobs[k] != v)
    return dropped, changed
