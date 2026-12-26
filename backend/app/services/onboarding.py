"""The files ``leuchtfeuer init`` writes into a repository: its CI pipeline, ``.leuchtfeuer.yml``, the committed
pre-commit hook and the agent skill for coding agents, generated from the stack the CLI detected and the project's
profile.

GitHub gets a complete ``.github/workflows/leuchtfeuer.yml`` (an existing one keeps its triggers, settings and the
team's jobs); GitLab gets the team's ``.gitlab-ci.yml`` with the Leuchtfeuer stage and jobs merged in (safe merge:
an existing file that can't be merged into raises ``pipelines.CiFileError``, it is never replaced). The server
generates only; the CLI writes, and the team commits.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.models import Repository
from app.services import agentskill, githooks, pipelines, profiles, repoconfig, testjobs


@dataclass
class Generated:
    files: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    config: str = ""
    tools: list[str] = field(default_factory=list)


def stack_from(metadata: dict[str, Any]) -> dict[str, Any]:
    """The stack of the CLI's detect metadata (``{"languages": {name: files}, "markers": [...], ...}``)."""
    languages = metadata.get("languages")
    if not isinstance(languages, dict | list):
        languages = {}
    if isinstance(languages, dict):
        languages = {str(k): v for k, v in languages.items() if isinstance(v, int) and not isinstance(v, bool)}
    else:
        languages = [str(lang) for lang in languages if isinstance(lang, str)]
    stack = repoconfig.stack_of(languages)
    if isinstance(metadata.get("tests"), dict):  # the test projects the CLI found, for the test jobs
        stack["tests"] = metadata["tests"]
    return stack


def generate(
    db: Session,
    repo: Repository,
    *,
    ci: str,
    metadata: dict[str, Any],
    current_path: str | None,
    current_content: str | None,
    server_url: str,
    config_text: str | None = None,
) -> Generated:
    """The repository's generated files (``pipelines.CiFileError`` when its CI file can't be merged into). With
    the repository's current ``.leuchtfeuer.yml`` naming a ``dast.target`` the pipeline gets the DAST job, as in the
    standard check."""
    out = Generated()
    dast = False
    if config_text:
        doc = repoconfig.parse_config(config_text)
        if doc is None:
            out.warnings.append(".leuchtfeuer.yml is not valid: the pipeline was generated without its DAST job.")
        dast = repoconfig.dast_target(doc) is not None
    stack = stack_from(metadata)
    profile, _ = profiles.effective(db, repo.project_id)
    out.tools = repoconfig.propose_tools(profile, stack)
    path = repoconfig.ci_file_path(ci)
    existing = current_content if current_path is not None and current_path.strip("/") == path else None
    if current_path is not None and existing is None:
        out.warnings.append(f"{current_path} was not used: Leuchtfeuer writes {path}.")
    if ci == "github":
        text = pipelines.render_github(out.tools, repo.default_branch, existing, dast=dast, schedule_key=str(repo.id))
    else:
        text = pipelines.render_gitlab(out.tools, existing, dast=dast)
    if isinstance(stack.get("tests"), dict):  # test jobs for the test projects the CLI found
        plan = testjobs.plan(ci, text, stack)
        text = testjobs.wire(ci, plan.ci, plan.jobs)
        out.warnings += [f"{o['job']}: {o['detail']}" for o in plan.outcomes if o.get("action") == "kept"]
    else:  # the Leuchtfeuer test jobs already in the file still reach the regenerated upload job
        plan = testjobs.existing(ci, text)
        text = plan.ci
    changed = pipelines.foreign_changes(ci, text, existing) if existing else []
    if changed:
        out.warnings.append("Jobs or settings of the team changed, check them before committing: " + ", ".join(changed))
    out.files.append({"path": path, "content": text})
    hooks = profile.get("developer_hooks") if isinstance(profile.get("developer_hooks"), dict) else {}
    if hooks.get("pre_commit_hook", True):
        try:
            out.files.append({"path": githooks.HOOK_PATH, "content": githooks.render_hook(server_url)})
        except ValueError as exc:
            out.warnings.append(f"{githooks.HOOK_PATH} was not generated: {exc}")
    if hooks.get("agent_skill", True):
        skill = agentskill.render()
        out.files += [{"path": p, "content": skill} for p in agentskill.SKILL_PATHS]
    out.files += [{"path": p, "content": c} for p, c in sorted(plan.files.items())]
    out.config = repoconfig.render_config(out.tools, stack)
    out.config = testjobs.merge_reports(out.config, plan.coverage, plan.junit)
    if not out.tools:
        out.warnings.append("The profile enables no scan for the detected languages: only the secret scan runs.")
    return out
