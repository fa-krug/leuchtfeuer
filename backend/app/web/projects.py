"""The overview, projects (tabs: an overview with KPIs, repositories and the newest problems; problems; findings
with triage; settings with members, log services, subscriptions, gates) and repositories (adding one with everything
its CI needs, regenerating its files, CI tokens, dependency holds)."""

from __future__ import annotations

import ipaddress
import shlex
import uuid
from dataclasses import dataclass, field
from typing import Annotated, Any
from urllib.parse import quote, urlencode, urlsplit

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import Response
from sqlalchemy import func, select

from app.api import dependency_holds as holds_api
from app.api import events as events_api
from app.api import findings as findings_api
from app.api import projects as projects_api
from app.api import subscriptions as subscriptions_api
from app.api import users as users_api
from app.api.schemas import (
    CiTokenCreate,
    DependencyHoldIn,
    MemberIn,
    PipelineFile,
    PipelineIn,
    PipelineOut,
    ProjectIn,
    ProjectProfileIn,
    ProjectUpdate,
    RepositoryIn,
    RepositoryOut,
    TriageIn,
)
from app.auth import access
from app.auth.deps import DbDep, Principal
from app.core.catalog import SEVERITIES, packs
from app.core.errors import ApiError, not_found
from app.models import DependencyHold, Finding, Problem, Repository
from app.services import agentskill, githooks, instance_settings, pipelines, users
from app.web.account import end_of_day
from app.web.subscriptions import subscription_form_context
from app.web.ui import UserDep, attempt, parse_uuid, redirect, render

router = APIRouter(include_in_schema=False)

FINDINGS_PAGE = 50
PROBLEMS_PAGE = 50
TRIAGED = ("false_positive", "accepted_risk", "wont_fix")
#: The status filter of the project's findings: its choices and the statuses each one asks the API for.
STATUS_FILTERS: dict[str, tuple[str, list[str] | None]] = {
    "": ("Any but fixed", None),
    "open": ("Open", ["open", "confirmed"]),
    "triaged": ("Triaged", list(TRIAGED)),
    "false_positive": ("False positive", ["false_positive"]),
    "accepted_risk": ("Accepted risk", ["accepted_risk"]),
    "wont_fix": ("Won't fix", ["wont_fix"]),
    "fixed": ("Fixed", ["fixed"]),
}
#: How the languages and stack items of the catalog's packs read on the pages (the values stay the catalog's).
LANGUAGE_NAMES = {
    "css": "CSS",
    "dockerfile": "Dockerfile",
    "go": "Go",
    "helm": "Helm",
    "javascript": "JavaScript",
    "kubernetes": "Kubernetes",
    "objective-c": "Objective-C",
    "python": "Python",
    "scss": "SCSS",
    "shell": "Shell",
    "swift": "Swift",
    "terraform": "Terraform",
    "typescript": "TypeScript",
}
#: The languages a repository can name when it is added (the CLI detects them in a clone), by their names.
LANGUAGES = sorted(
    {lang for p in packs() for lang in p["languages"] if lang != "generic"},
    key=lambda lang: LANGUAGE_NAMES.get(lang, lang).lower(),
)
#: The ecosystems a dependency hold can name, as the add form offers them.
HOLD_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "go": "Go", "docker": "Docker image"}
#: The GitLab pipeline schedule `leuchtfeuer init` creates.
SCHEDULE_NAME = "Leuchtfeuer daily checks"


def _open_counts(db: DbDep, project_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    """Open problems per project, as the inbox lists them: a problem recorded silently (the baseline of a first
    check) has no event yet and is not counted."""
    if not project_ids:
        return {}
    rows = db.execute(
        select(Problem.project_id, func.count())
        .where(Problem.project_id.in_(project_ids), Problem.state == "open", Problem.last_event_id.is_not(None))
        .group_by(Problem.project_id)
    )
    return {pid: n for pid, n in rows}


def _open_events(principal: Principal, db: DbDep, request: Request, project_id: uuid.UUID | None, size: int) -> Any:
    return events_api.list_events(principal, db, request, project_id=project_id, page_size=size)


# --- overview -------------------------------------------------------------------------------------------------
@router.get("/")
def overview(request: Request, db: DbDep, principal: UserDep) -> Response:
    projects = projects_api.list_projects(principal, db)
    return render(
        request,
        "overview.html",
        principal,
        section="overview",
        projects=projects,
        open_counts=_open_counts(db, [p.id for p in projects]),
        newest=_open_events(principal, db, request, None, 8),
    )


# --- projects -------------------------------------------------------------------------------------------------
@router.get("/projects/new")
def new_project_page(request: Request, principal: UserDep) -> Response:
    return render(request, "project_new.html", principal, section="overview", form={})


@router.post("/projects/new")
def create_project(
    request: Request,
    db: DbDep,
    principal: UserDep,
    name: Annotated[str, Form(max_length=200)],
    owner: Annotated[str, Form(max_length=200)] = "",
    description: Annotated[str, Form(max_length=4000)] = "",
    services: Annotated[str, Form(max_length=4000)] = "",
) -> Response:
    created, error = attempt(
        db,
        lambda: projects_api.create_project(
            ProjectIn(name=name.strip(), owner=owner.strip(), description=description, services=_lines(services)),
            principal,
            db,
        ),
    )
    if error or created is None:
        form = {"name": name, "owner": owner, "description": description, "services": services}
        return render(request, "project_new.html", principal, section="overview", form=form, error=error, status=422)
    return redirect(request, f"/projects/{created.id}", ok=f"Project {created.name} created. Add its repositories.")


def _init_hint(project_name: str) -> str:
    """The CLI command that sets a repository of the project up from a clone."""
    return f"leuchtfeuer init --project {shlex.quote(project_name)}"


def _lines(text: str) -> list[str]:
    """Log service names: one per line or separated by commas."""
    return [s.strip() for s in text.replace(",", "\n").splitlines() if s.strip()]


def _finding_filters(
    project_id: uuid.UUID,
    *,
    show: str,
    severity: str,
    tool: str,
    repository_id: uuid.UUID | None = None,
    status: str = "",
    q: str = "",
) -> dict[str, Any]:
    return findings_api._filters(  # the API's own filter set, every value given
        project_id=project_id,
        repository_id=repository_id,
        vuln=None,
        route=None,
        severity=[severity] if severity in SEVERITIES else None,
        status=STATUS_FILTERS.get(status, ("", None))[1],
        tool=tool or None,
        new_only=show == "new",
        q=q.strip() or None,
        id_prefix=None,
    )


def _source_url(repo: RepositoryOut | None, file: str, line: int | None, commit: str | None) -> str | None:
    """Where a finding's line is in the repository's web UI: GitHub ``{url}/blob/{ref}/{file}#L{line}``, GitLab
    ``{url}/-/blob/{ref}/{file}#L{line}``, at the commit it was last seen at (else the default branch). None when the
    repository's web URL is unknown (a GitHub repository without one is on github.com)."""
    if repo is None or not file or file.startswith("/") or "://" in file:
        return None
    base = repo.url.rstrip("/") if repo.url.lower().startswith(("https://", "http://")) else ""
    if not base and repo.provider_kind == "github":
        base = f"https://github.com/{repo.path}"
    if not base:
        return None
    ref = quote(commit or repo.default_branch, safe="/")
    blob = "/blob/" if repo.provider_kind == "github" else "/-/blob/"
    return base + blob + ref + "/" + quote(file, safe="/") + (f"#L{line}" if line else "")


def _project_head(principal: Principal, db: DbDep, project_id: uuid.UUID) -> dict[str, Any]:
    """What every tab of a project shows at the top."""
    project = projects_api.get_project(project_id, principal, db)
    role = access.role_in(db, principal, project_id)
    return {"project": project, "role": role, "maintainer": role in ("admin", "maintainer")}


#: Query parameters of the findings tab: an old project URL that has one goes to the findings tab.
FINDINGS_PARAMS = ("show", "severity", "tool", "repository", "status", "q", "page")
#: How many open problems the overview lists (the problems tab lists them all).
OVERVIEW_PROBLEMS = 5


def _severity_counts(principal: Principal, db: DbDep, project_id: uuid.UUID) -> dict[str, int]:
    """New findings on the default branches that are not fixed, by severity (what the findings tab shows first)."""
    filters = _finding_filters(project_id, show="new", severity="", tool="")
    sub = findings_api._visible(db, principal, findings_api.finding_query(**filters, db=db)).subquery()
    rows = db.execute(select(sub.c.severity, func.count()).group_by(sub.c.severity)).all()
    found = {sev: n for sev, n in rows}
    return {s: found.get(s, 0) for s in SEVERITIES}


@router.get("/projects/{project_id}")
def project_page(request: Request, db: DbDep, principal: UserDep, project_id: uuid.UUID) -> Response:
    """The overview: grades, repositories, the newest open problems and the new findings by severity."""
    if any(k in request.query_params for k in FINDINGS_PARAMS):  # a link from before the findings tab
        return redirect(request, f"/projects/{project_id}/findings?{request.url.query}")
    head = _project_head(principal, db, project_id)
    repositories = projects_api.list_repositories(project_id, principal, db)
    counts = _severity_counts(principal, db, project_id) if repositories else {}
    return render(
        request,
        "project.html",
        principal,
        section="overview",
        tab="overview",
        **head,
        repositories=repositories,
        init_hint=_init_hint(head["project"].name),
        events=_open_events(principal, db, request, project_id, OVERVIEW_PROBLEMS),
        severity_counts=counts,
        new_findings=sum(counts.values()),
    )


@router.get("/projects/{project_id}/problems")
def project_problems_page(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: uuid.UUID,
    page: Annotated[int, Query(ge=1, le=10000)] = 1,
) -> Response:
    """The project's open problems, newest first; the inbox acts on them in bulk and shows closed ones."""
    head = _project_head(principal, db, project_id)
    events = events_api.list_events(principal, db, request, project_id=project_id, page=page, page_size=PROBLEMS_PAGE)

    def page_url(n: int) -> str:
        return f"/projects/{project_id}/problems?page={n}"

    first = (page - 1) * PROBLEMS_PAGE + 1
    return render(
        request,
        "project_problems.html",
        principal,
        section="overview",
        tab="problems",
        **head,
        events=events,
        shown=(first, first + len(events.items) - 1) if events.items else None,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page * PROBLEMS_PAGE < events.total else None,
    )


@router.get("/projects/{project_id}/findings")
def project_findings_page(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: uuid.UUID,
    show: Annotated[str, Query(pattern="^(new|all)$")] = "new",
    severity: Annotated[str, Query(max_length=10)] = "",
    tool: Annotated[str, Query(max_length=100)] = "",
    repository: Annotated[str, Query(max_length=36)] = "",
    status: Annotated[str, Query(max_length=20)] = "",
    q: Annotated[str, Query(max_length=200)] = "",
    page: Annotated[int, Query(ge=1, le=10000)] = 1,
) -> Response:
    """The project's findings on the default branches: filters, triage, pages."""
    head = _project_head(principal, db, project_id)
    repositories = projects_api.list_repositories(project_id, principal, db)
    repo_id = parse_uuid(repository)
    if repo_id is not None and all(r.id != repo_id for r in repositories):
        repo_id = None
    status = status if status in STATUS_FILTERS else ""
    findings = findings_api.list_findings(
        principal,
        db,
        filters=_finding_filters(
            project_id, show=show, severity=severity, tool=tool, repository_id=repo_id, status=status, q=q
        ),
        sort="severity",
        page=page,
        page_size=FINDINGS_PAGE,
    )
    tools = list(
        db.scalars(
            select(Finding.tool)
            .join(Repository, Repository.id == Finding.repository_id)
            .where(Repository.project_id == project_id)
            .distinct()
            .order_by(Finding.tool)
        )
    )
    filters = {
        "show": show,
        "severity": severity,
        "tool": tool,
        "repository": str(repo_id) if repo_id else "",
        "status": status,
        "q": q.strip(),
    }

    def page_url(n: int) -> str:
        return f"/projects/{project_id}/findings?" + urlencode({**{k: v for k, v in filters.items() if v}, "page": n})

    by_id = {r.id: r for r in repositories}
    sources = {
        f.id: _source_url(by_id.get(f.repository_id), f.file, f.start_line, f.last_seen_commit)
        for f in findings.items
        if not f.route
    }
    first = (page - 1) * FINDINGS_PAGE + 1
    return render(
        request,
        "project_findings.html",
        principal,
        section="overview",
        tab="findings",
        **head,
        repositories=repositories,
        findings=findings,
        sources=sources,
        filters=filters,
        filtered=any(filters[k] for k in ("severity", "tool", "repository", "status", "q")) or show != "new",
        tools=tools,
        severities=SEVERITIES,
        statuses={k: name for k, (name, _) in STATUS_FILTERS.items()},
        triaged=TRIAGED,
        shown=(first, first + len(findings.items) - 1) if findings.items else None,
        prev_url=page_url(page - 1) if page > 1 else None,
        next_url=page_url(page + 1) if page * FINDINGS_PAGE < findings.total else None,
    )


@router.get("/projects/{project_id}/settings")
def project_settings_page(request: Request, db: DbDep, principal: UserDep, project_id: uuid.UUID) -> Response:
    """Members, log services, subscriptions and gates of the project (read-only for viewers)."""
    head = _project_head(principal, db, project_id)
    maintainer = head["maintainer"]
    profile = projects_api.project_profile(project_id, principal, db)
    # Only admins may see every user name; maintainers type the name.
    known_users = (
        [u.username for u in users_api.list_users(principal, db) if not u.disabled]
        if maintainer and principal.is_admin
        else []
    )
    return render(
        request,
        "project_settings.html",
        principal,
        section="overview",
        tab="settings",
        **head,
        members=users_api.list_members(project_id, principal, db),
        known_users=known_users,
        subscriptions=subscriptions_api.list_subscriptions(principal, db, project_id=project_id) if maintainer else [],
        gates=profile.effective.get("gates") or [],
        overridden=profile.overridden_paths,
        **subscription_form_context(),
    )


@router.post("/projects/{project_id}/findings/{finding_id}/triage")
def triage_finding(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    status: Annotated[str, Form(pattern="^(open|false_positive|accepted_risk|wont_fix)$")],
    justification: Annotated[str, Form(max_length=4000)] = "",
    until: Annotated[str, Form(max_length=10)] = "",
    back: Annotated[str, Form(max_length=500)] = "",
) -> Response:
    access.project(db, principal, project_id)
    finding = db.get(Finding, finding_id)
    repo = db.get(Repository, finding.repository_id) if finding else None
    if repo is None or repo.project_id != project_id:
        raise not_found("finding")
    target = back if back.startswith(f"/projects/{project_id}") else f"/projects/{project_id}/findings"
    try:  # accepted_risk without a date: the API's message says it needs one
        expires = end_of_day(until.strip()) if status == "accepted_risk" else None
    except ValueError:
        return redirect(request, target, error="The date is not a date.")
    body = TriageIn(
        finding_ids=[finding_id],
        status=status,  # type: ignore[arg-type]
        justification=justification.strip() or None,
        expires_at=expires,
    )
    _, error = attempt(db, lambda: findings_api.triage(body, principal, db))
    done = "Finding reopened." if status == "open" else f"Finding triaged as {status.replace('_', ' ')}."
    return redirect(request, target, ok=None if error else done, error=error)


def _settings(project_id: uuid.UUID, anchor: str) -> str:
    return f"/projects/{project_id}/settings#{anchor}"


@router.post("/projects/{project_id}/members")
def add_member(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: uuid.UUID,
    username: Annotated[str, Form(max_length=100)],
    role: Annotated[str, Form(pattern="^(viewer|maintainer)$")],
) -> Response:
    access.project(db, principal, project_id, "maintainer")
    back = _settings(project_id, "members")
    user = users.by_username(db, username.strip())
    if user is None:
        return redirect(request, back, error=f"There is no user {username.strip()}.")
    _, error = attempt(
        db,
        lambda: users_api.set_member(project_id, user.id, MemberIn(role=role), principal, db),  # type: ignore[arg-type]
    )
    ok = f"{user.username} is a {role} of the project."
    return redirect(request, back, ok=None if error else ok, error=error)


@router.post("/projects/{project_id}/members/{user_id}/remove")
def remove_member(
    request: Request, db: DbDep, principal: UserDep, project_id: uuid.UUID, user_id: uuid.UUID
) -> Response:
    _, error = attempt(db, lambda: users_api.remove_member(project_id, user_id, principal, db))
    back = _settings(project_id, "members")
    return redirect(request, back, ok=None if error else "Member removed.", error=error)


@router.post("/projects/{project_id}/services")
def set_services(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: uuid.UUID,
    services: Annotated[str, Form(max_length=4000)] = "",
) -> Response:
    _, error = attempt(
        db,
        lambda: projects_api.update_project(project_id, ProjectUpdate(services=_lines(services)), principal, db),
    )
    back = _settings(project_id, "logs")
    return redirect(request, back, ok=None if error else "Log services saved.", error=error)


@router.post("/projects/{project_id}/gates")
async def set_gates(request: Request, db: DbDep, principal: UserDep, project_id: uuid.UUID) -> Response:
    """Switch the project's gates on or off (its profile override; other overridden values stay)."""
    access.project(db, principal, project_id, "maintainer")
    form = await request.form()
    enabled = {str(v) for v in form.getlist("enabled")}
    current = projects_api.project_profile(project_id, principal, db)
    override = dict(current.override)
    kept = {g["id"]: g for g in override.get("gates") or [] if isinstance(g, dict) and "id" in g}
    override["gates"] = [
        {**kept.get(g["id"], {"id": g["id"]}), "enabled": g["id"] in enabled}
        for g in current.effective.get("gates") or []
    ]
    _, error = attempt(
        db, lambda: projects_api.put_project_profile(project_id, ProjectProfileIn(override=override), principal, db)
    )
    return redirect(request, _settings(project_id, "gates"), ok=None if error else "Gates saved.", error=error)


# --- repositories ---------------------------------------------------------------------------------------------
@dataclass
class SetupFile:
    path: str
    content: str
    note: str = ""

    @property
    def filename(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def anchor(self) -> str:
        return "file-" + "".join(c if c.isalnum() else "-" for c in self.path).strip("-")


@dataclass
class Setup:
    """Everything a repository's CI needs, as the add-repository result and the regenerate page show it."""

    repo: Repository
    project_name: str
    server_url: str
    token: str | None = None
    files: list[SetupFile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    #: Why the server URL handed to CI looks wrong (none: it looks reachable).
    server_warnings: list[str] = field(default_factory=list)
    schedule_cron: str | None = None
    schedule_command: str = ""
    #: GitLab: the optional read_api token that lets failed-pipeline reports include the jobs' logs.
    gitlab_token_command: str = ""
    init_command: str = ""


def _repo_target(repo: Repository | RepositoryOut) -> str:
    """What ``gh --repo`` / ``glab --repo`` take, as ``leuchtfeuer init`` names it."""
    if repo.provider_kind == "github":
        host = (urlsplit(repo.url).hostname or "github.com") if repo.url else "github.com"
        return repo.path if host == "github.com" else f"{host}/{repo.path}"
    return repo.url or repo.path


def _ci_commands(repo: Repository | RepositoryOut, server: str) -> list[str]:
    """The ``gh`` / ``glab`` commands that store the CI token (asked for, so it stays out of the shell history) and
    the server's address in the repository's CI settings."""
    target = shlex.quote(_repo_target(repo))
    if repo.provider_kind == "gitlab":
        return [
            f"glab variable set LEUCHTFEUER_TOKEN --masked --repo {target}",
            f"glab variable set LEUCHTFEUER_URL --value {shlex.quote(server)} --repo {target}",
        ]
    return [
        f"gh secret set LEUCHTFEUER_TOKEN --repo {target}",
        f"gh variable set LEUCHTFEUER_URL --body {shlex.quote(server)} --repo {target}",
    ]


#: Hosts and domains that are never a real server (RFC 2606, RFC 6761).
_EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")
_RESERVED_SUFFIXES = (".example", ".test", ".invalid")


def server_url_warnings(db: DbDep, server: str) -> list[str]:
    """Why ``server`` (the address CI gets as ``LEUCHTFEUER_URL``) probably does not work from CI: no public URL is
    configured (it is this page's address), an example domain, this machine, a private address or plain http."""
    out: list[str] = []
    if not instance_settings.load(db).public_url:
        out.append(f"No public URL is configured, so CI gets {server}, the address you opened this page at.")
    parts = urlsplit(server)
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if (
        host in _EXAMPLE_DOMAINS
        or host.endswith(tuple("." + d for d in _EXAMPLE_DOMAINS))
        or host.endswith(_RESERVED_SUFFIXES)
    ):
        out.append(f"{host} is a reserved example domain: hosted runners cannot reach it.")
    elif host == "localhost" or host.endswith(".localhost") or (ip is not None and ip.is_loopback):
        out.append(f"{host} is this machine as the browser sees it: CI runners cannot reach it.")
    elif ip is not None and (ip.is_private or ip.is_link_local):
        out.append(
            f"{host} is a private address: only runners in the same network reach it, not GitHub-hosted runners "
            "or GitLab.com's shared runners."
        )
    if parts.scheme == "http" and not (ip is not None and ip.is_loopback) and host != "localhost":
        out.append("It is plain http: the CI token would travel unencrypted.")
    return out


def _setup(
    db: DbDep,
    request: Request,
    repo: Repository,
    out: PipelineOut,
    *,
    token: str | None,
    own_config: str | None,
    merged_into_current: bool,
) -> Setup:
    server = instance_settings.public_url(db, request)
    setup = Setup(
        repo=repo,
        project_name=repo.project.name,
        server_url=server,
        token=token,
        warnings=list(out.warnings),
        server_warnings=server_url_warnings(db, server),
    )
    gitlab = repo.provider_kind == "gitlab"
    for f in out.files:
        note = ""
        if f.path == ".gitlab-ci.yml":
            note = (
                "Your .gitlab-ci.yml with the Leuchtfeuer stage and jobs merged in."
                if merged_into_current
                else "Merge the stage and jobs into your .gitlab-ci.yml, or commit it as it is if you have none."
            )
        elif f.path.startswith(".github/workflows/"):
            note = "The complete workflow: push, pull requests and the daily schedule."
        elif f.path == githooks.HOOK_PATH:
            note = "Activate it once per clone: sh .githooks/pre-commit install"
        elif f.path == agentskill.SKILL_PATHS[0]:
            # One block for the identical copies: its note names the other paths.
            note = (
                "Agent skill: tells coding agents (Claude Code, Codex and others) how to use Leuchtfeuer. "
                + "".join(f"Commit the same file as {p} too. " for p in agentskill.SKILL_PATHS[1:])
                + "init updates it while its generated-by line is there."
            )
        elif f.path in agentskill.SKILL_PATHS:
            continue
        setup.files.append(SetupFile(f.path, f.content, note))
    if own_config is not None:
        setup.files.insert(1, SetupFile(".leuchtfeuer.yml", own_config, "Your file, kept as it is."))
    else:
        setup.files.insert(1, SetupFile(".leuchtfeuer.yml", out.config, "The scans of this repository."))
    setup.commands = _ci_commands(repo, server)
    if gitlab:
        setup.schedule_cron = pipelines.schedule_cron(str(repo.id))
        setup.schedule_command = " ".join(
            [
                "glab schedule create",
                f"--description {shlex.quote(SCHEDULE_NAME)}",
                f"--cron {shlex.quote(setup.schedule_cron)}",
                "--cronTimeZone UTC",
                f"--ref {shlex.quote(repo.default_branch)}",
                "--variable LEUCHTFEUER_TRIGGER:schedule",
                f"--repo {shlex.quote(_repo_target(repo))}",
            ]
        )
        setup.gitlab_token_command = (
            f"glab variable set LEUCHTFEUER_GITLAB_TOKEN --masked --repo {shlex.quote(_repo_target(repo))}"
        )
    # The token exists already (created here, or kept when regenerating): init must not create another one.
    setup.init_command = _init_hint(repo.project.name) + " --no-token"
    return setup


def _generate(
    db: DbDep,
    request: Request,
    principal: Principal,
    repo: Repository,
    *,
    languages: list[str],
    config: str,
    current: str,
) -> PipelineOut:
    ci_path = ".github/workflows/leuchtfeuer.yml" if repo.provider_kind == "github" else ".gitlab-ci.yml"
    body = PipelineIn(
        ci=repo.provider_kind,  # type: ignore[arg-type]
        stack={"languages": {lang: 1 for lang in languages if lang in LANGUAGES}},
        current=PipelineFile(path=ci_path, content=current) if current.strip() else None,
        config=config if config.strip() else None,
    )
    return projects_api.generate_pipeline(repo.id, body, principal, db, request)


@router.get("/projects/{project_id}/repositories/new")
def new_repository_page(request: Request, db: DbDep, principal: UserDep, project_id: uuid.UUID) -> Response:
    project = access.project(db, principal, project_id, "maintainer")
    return render(
        request,
        "repository_new.html",
        principal,
        section="overview",
        project=project,
        languages=LANGUAGES,
        language_names=LANGUAGE_NAMES,
        init_hint=_init_hint(project.name),
        form={},
    )


@router.post("/projects/{project_id}/repositories/new")
def add_repository(
    request: Request,
    db: DbDep,
    principal: UserDep,
    project_id: uuid.UUID,
    provider: Annotated[str, Form(pattern="^(github|gitlab)$")],
    path: Annotated[str, Form(max_length=500)],
    url: Annotated[str, Form(max_length=1000)] = "",
    default_branch: Annotated[str, Form(max_length=255)] = "main",
    languages: Annotated[list[str] | None, Form()] = None,
    config: Annotated[str, Form(max_length=1_000_000)] = "",
    current: Annotated[str, Form(max_length=2_000_000)] = "",
) -> Response:
    """Register an existing repository, create its CI token and generate its files: the answer shows them once."""
    project = access.project(db, principal, project_id, "maintainer")
    langs = [lang for lang in languages or [] if lang in LANGUAGES]

    def add() -> Setup:
        created = projects_api.create_repository(
            project_id,
            RepositoryIn(
                path=path,
                provider=provider,  # type: ignore[arg-type]
                url=url.strip() or None,
                default_branch=default_branch.strip() or "main",
                languages={lang: 1 for lang in langs},
            ),
            principal,
            db,
        )
        repo = db.get(Repository, created.id)
        assert repo is not None
        token = projects_api.create_ci_token(repo.id, CiTokenCreate(name="CI token"), principal, db)
        out = _generate(db, request, principal, repo, languages=langs, config=config, current=current)
        return _setup(
            db,
            request,
            repo,
            out,
            token=token.token,
            own_config=config if config.strip() else None,
            merged_into_current=bool(current.strip()),
        )

    setup, error = attempt(db, add)
    if error or setup is None:
        form = {"provider": provider, "path": path, "url": url, "default_branch": default_branch, "config": config}
        form["current"] = current
        form["languages"] = langs
        return render(
            request,
            "repository_new.html",
            principal,
            section="overview",
            project=project,
            languages=LANGUAGES,
            language_names=LANGUAGE_NAMES,
            init_hint=_init_hint(project.name),
            form=form,
            error=error,
            status=422,
        )
    return render(
        request,
        "repository_setup.html",
        principal,
        section="overview",
        setup=setup,
        added=True,
        schedule_name=SCHEDULE_NAME,
    )


def _repository_page(
    request: Request, db: DbDep, principal: Principal, repo_id: uuid.UUID, *, created: Any = None
) -> Response:
    """The repository page; before its first scan it repeats how to set its CI up."""
    repo = access.repository(db, principal, repo_id)
    role = access.role_in(db, principal, repo.project_id)
    maintainer = role in ("admin", "maintainer")
    scans = projects_api.repository_scans(repo_id, principal, db, branch=None, kind=None, page=1, page_size=10)
    out = projects_api.get_repository(repo_id, principal, db)
    server = instance_settings.public_url(db, request)
    setup_help = maintainer and not scans.items
    return render(
        request,
        "repository.html",
        principal,
        section="overview",
        repo=out,
        project=repo.project,
        maintainer=maintainer,
        scans=scans.items,
        tokens=projects_api.list_ci_tokens(repo_id, principal, db) if maintainer else [],
        holds=holds_api.list_dependency_holds(repo_id, principal, db),
        hold_ecosystems=HOLD_ECOSYSTEMS,
        languages=LANGUAGES,
        language_names=LANGUAGE_NAMES,
        created=created,
        server_url=server,
        ci_commands=_ci_commands(out, server) if setup_help else [],
        server_warnings=server_url_warnings(db, server) if setup_help else [],
    )


@router.get("/repositories/{repo_id}")
def repository_page(request: Request, db: DbDep, principal: UserDep, repo_id: uuid.UUID) -> Response:
    return _repository_page(request, db, principal, repo_id)


@router.post("/repositories/{repo_id}/pipeline")
def regenerate(
    request: Request,
    db: DbDep,
    principal: UserDep,
    repo_id: uuid.UUID,
    languages: Annotated[list[str] | None, Form()] = None,
    config: Annotated[str, Form(max_length=1_000_000)] = "",
    current: Annotated[str, Form(max_length=2_000_000)] = "",
) -> Response:
    """Generate the repository's files again (after the stack or the profile changed)."""
    repo = access.repository(db, principal, repo_id, "maintainer")
    langs = [lang for lang in languages or [] if lang in LANGUAGES] or list(repo.languages or {})

    def generate() -> Setup:
        out = _generate(db, request, principal, repo, languages=langs, config=config, current=current)
        own = config if config.strip() else None
        return _setup(db, request, repo, out, token=None, own_config=own, merged_into_current=bool(current.strip()))

    setup, error = attempt(db, generate)
    if error or setup is None:
        return redirect(request, f"/repositories/{repo_id}#regenerate", error=error)
    return render(
        request,
        "repository_setup.html",
        principal,
        section="overview",
        setup=setup,
        added=False,
        schedule_name=SCHEDULE_NAME,
    )


@router.post("/repositories/{repo_id}/ci-tokens")
def create_ci_token(
    request: Request,
    db: DbDep,
    principal: UserDep,
    repo_id: uuid.UUID,
    name: Annotated[str, Form(max_length=200)] = "CI token",
) -> Response:
    """A new CI token, shown once on the repository page this answers with."""
    created, error = attempt(
        db, lambda: projects_api.create_ci_token(repo_id, CiTokenCreate(name=name.strip() or "CI token"), principal, db)
    )
    if error or created is None:
        return redirect(request, f"/repositories/{repo_id}#tokens", error=error)
    return _repository_page(request, db, principal, repo_id, created=created)


@router.post("/repositories/{repo_id}/ci-tokens/{token_id}/revoke")
def revoke_ci_token(
    request: Request, db: DbDep, principal: UserDep, repo_id: uuid.UUID, token_id: uuid.UUID
) -> Response:
    access.repository(db, principal, repo_id, "maintainer")

    def revoke() -> None:
        tok = projects_api.list_ci_tokens(repo_id, principal, db)
        if not any(t.id == token_id for t in tok):
            raise ApiError(404, "not_found", "token not found")
        projects_api.revoke_ci_token(token_id, principal, db)

    _, error = attempt(db, revoke)
    return redirect(request, f"/repositories/{repo_id}#tokens", ok=None if error else "CI token revoked.", error=error)


@router.post("/repositories/{repo_id}/dependency-holds")
def add_dependency_hold(
    request: Request,
    db: DbDep,
    principal: UserDep,
    repo_id: uuid.UUID,
    ecosystem: Annotated[str, Form(max_length=10)],
    name: Annotated[str, Form(max_length=300)],
    reason: Annotated[str, Form(max_length=2000)],
    below: Annotated[str, Form(max_length=100)] = "",
    until: Annotated[str, Form(max_length=10)] = "",
) -> Response:
    """Hold a dependency back, or change the hold of the package (maintainers)."""
    back = f"/repositories/{repo_id}#holds"
    try:
        expires = end_of_day(until.strip())
    except ValueError:
        return redirect(request, back, error="The date is not a date.")

    def add() -> DependencyHold:
        body = DependencyHoldIn.model_validate(
            {
                "ecosystem": ecosystem,
                "name": name,
                "below": below.strip() or None,
                "reason": reason,
                "expires_at": expires,
            }
        )
        return holds_api.put_dependency_hold(repo_id, body, principal, db)

    hold, error = attempt(db, add)
    ok = f"{hold.name} is held back." if hold else None
    return redirect(request, back, ok=ok, error=error)


@router.post("/repositories/{repo_id}/dependency-holds/{hold_id}/remove")
def remove_dependency_hold(
    request: Request, db: DbDep, principal: UserDep, repo_id: uuid.UUID, hold_id: uuid.UUID
) -> Response:
    access.repository(db, principal, repo_id, "maintainer")

    def remove() -> None:
        hold = db.get(DependencyHold, hold_id)
        if hold is None or hold.repository_id != repo_id:
            raise ApiError(404, "not_found", "dependency hold not found")
        holds_api.delete_dependency_hold(hold_id, principal, db)

    _, error = attempt(db, remove)
    back = f"/repositories/{repo_id}#holds"
    return redirect(request, back, ok=None if error else "Dependency hold removed.", error=error)
