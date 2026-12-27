"""Pydantic request/response models. contracts/openapi.json is generated from these."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Generic, Literal, Self, TypeVar
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator
from pydantic_core import PydanticCustomError

T = TypeVar("T")

Severity = Literal["critical", "high", "medium", "low", "info"]
Grade = Literal["A", "B", "C", "D", "E"]
FindingStatus = Literal["open", "confirmed", "false_positive", "accepted_risk", "wont_fix", "fixed", "branch_closed"]
Kpi = Literal["security", "reliability", "maintainability", "coverage", "supply_chain"]


class OrmModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


class Message(BaseModel):
    detail: str


# --- tokens ----------------------------------------------------------------------------------
TokenScope = Literal["read", "write", "admin"]
_WRITE_ONLY_SETTING = "Write-only. An empty string or null clears it."


class ApiTokenOut(OrmModel):
    """A token without its value (shown once, at creation)."""

    id: uuid.UUID
    kind: Literal["personal", "ci", "ingest"]
    name: str
    prefix: str = Field(description="The first characters of the value, to recognize it")
    scopes: list[str]
    repository_id: uuid.UUID | None = Field(None, description="CI tokens: the repository they upload for")
    user_id: uuid.UUID | None = Field(
        None, description="Personal tokens: the user they act as; ingest tokens: the admin who created them"
    )
    username: str | None = Field(None, description="The user's name (user_id)")
    created_by: str | None = None
    created_at: datetime
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ApiTokenCreated(ApiTokenOut):
    token: str = Field(description="The token's value: shown only now, store it")


class ApiTokenCreate(BaseModel):
    """A token an admin creates: a personal token for a user (default: the admin), or an ingest token."""

    name: str = Field(min_length=1, max_length=200, description="Recorded with every change the token makes")
    kind: Literal["personal", "ingest"] = Field(
        "personal", description="personal (lfp_, with scopes) or ingest (lfi_, OTLP log ingest only, no scopes)"
    )
    scopes: list[TokenScope] = Field(
        default_factory=lambda: ["read"],
        min_length=1,
        description="write includes read, admin includes both; they only narrow what the user may do",
    )
    user_id: uuid.UUID | None = Field(None, description="Personal tokens: the user it acts as (default: the caller)")
    expires_at: datetime | None = None


class MyTokenCreate(BaseModel):
    """A personal token of the caller (``lfp_``), acting as the caller."""

    name: str = Field(min_length=1, max_length=200, description="Recorded with every change the token makes")
    scopes: list[TokenScope] = Field(
        default_factory=lambda: ["read", "write"],
        min_length=1,
        description="write includes read; admin only for admins. They only narrow what the user may do",
    )
    expires_at: datetime | None = None


ProjectRole = Literal["viewer", "maintainer"]


class MembershipSummary(BaseModel):
    project_id: uuid.UUID
    project_name: str
    role: ProjectRole


class WhoAmIUser(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str
    email: str | None = None
    is_admin: bool
    must_change_password: bool = Field(
        description="Every request but changing the password, logout and whoami answers 403 password_change_required"
    )
    memberships: list[MembershipSummary] = Field(description="The user's projects and roles (admins see every project)")


class WhoAmIOut(BaseModel):
    """Who is behind a request: a session, a personal token or the admin token, and its user."""

    name: str = Field(description="The token's name (a session: the user name)")
    kind: Literal["session", "personal", "admin"]
    scopes: list[str]
    actor: str | None = Field(None, description="The person the audit log records (X-Leuchtfeuer-Actor or the user)")
    expires_at: datetime | None = None
    user: WhoAmIUser | None = Field(None, description="The user the request acts as")


# --- users, sessions, memberships -------------------------------------------------------------------------------
Username = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,99}$")]


class UserOut(OrmModel):
    id: uuid.UUID
    username: str
    display_name: str
    email: str | None = None
    is_admin: bool
    must_change_password: bool
    disabled: bool
    locked_until: datetime | None = Field(None, description="Locked after 5 failed logins in a row, for 15 minutes")
    last_login_at: datetime | None = None
    password_changed_at: datetime | None = None
    password_from_env: bool = Field(False, description="LEUCHTFEUER_ADMIN_PASSWORD sets this user's password")
    created_at: datetime
    memberships: list[MembershipSummary] = Field(default_factory=list)


class UserCreate(BaseModel):
    """A new user; they must change ``password`` at their first login."""

    username: Username
    display_name: str = Field("", max_length=200)
    email: EmailStr | None = None
    password: str = Field(min_length=1, max_length=256, description="The initial password (at least 12 characters)")
    is_admin: bool = False


class UserUpdate(BaseModel):
    """Change a user; omitted fields stay. Disabling a user ends their sessions; their tokens stop working."""

    display_name: str | None = Field(None, max_length=200)
    email: EmailStr | None = Field(None, description="An empty string clears it")
    is_admin: bool | None = None
    disabled: bool | None = None


class PasswordReset(BaseModel):
    password: str = Field(
        min_length=1, max_length=256, description="The new password; the user must change it at the next login"
    )


class MemberOut(BaseModel):
    user_id: uuid.UUID
    username: str
    display_name: str
    role: ProjectRole
    created_at: datetime


class MemberIn(BaseModel):
    role: ProjectRole


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


class LoginOut(BaseModel):
    """The session cookie ``lf_session`` is set; unsafe requests with it need ``csrf_token`` (header
    ``X-CSRF-Token`` or form field ``csrf_token``)."""

    csrf_token: str
    user: WhoAmIUser


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256, description="At least 12 characters")


class CliTokenIn(BaseModel):
    """The browser login's exchange: the one-time code the browser brought to the CLI's loopback address."""

    code: str = Field(min_length=1, max_length=200)
    code_verifier: str = Field(min_length=43, max_length=128, description="The PKCE verifier of code_challenge")
    redirect_uri: str = Field(min_length=1, max_length=500, description="The same redirect_uri as in /cli/login")


class CliDeviceIn(BaseModel):
    name: str = Field("cli", min_length=1, max_length=200, description="The token's name, e.g. cli@<hostname>")


class CliDeviceOut(BaseModel):
    """A device login: show ``user_code`` and ``verification_uri``, then poll with ``device_code``."""

    device_code: str = Field(description="Secret: only for polling POST /auth/cli/device/token")
    user_code: str = Field(description="What the user enters on verification_uri, e.g. WXYZ-2345")
    verification_uri: str
    verification_uri_complete: str = Field(description="verification_uri with the user code filled in")
    expires_in: int = Field(description="Seconds until both codes expire")
    interval: int = Field(description="Seconds to wait between polls")


class CliDeviceTokenIn(BaseModel):
    device_code: str = Field(min_length=1, max_length=200)


class TokenLoginIn(BaseModel):
    """``leuchtfeuer login``: user name and password for a personal token of that user."""

    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)
    name: str = Field(
        "cli", min_length=1, max_length=200, description="The token's name, e.g. cli@<hostname> (default: cli)"
    )
    new_password: str | None = Field(
        None,
        max_length=256,
        description="Only while the user must change the password: the new one, changed before the token is issued",
    )
    expires_at: datetime | None = None


# --- instance settings ------------------------------------------------------------------------------------------
SettingSource = Literal["env", "database", "default"]
S = TypeVar("S")


class SettingValue(BaseModel, Generic[S]):
    value: S
    source: SettingSource = Field(
        description="env: set by its environment variable (read-only here); database: set in the UI or the API;"
        " default: the built-in default"
    )
    env: str = Field(description="The environment variable that overrides it")


class SecretSetting(BaseModel):
    set: bool = Field(description="Whether a value is stored (it is never returned)")
    source: SettingSource
    env: str


class SettingsOut(BaseModel):
    """The instance settings. A set environment variable wins (``source: env``) and cannot be changed here."""

    public_url: SettingValue[str] = Field(
        description="Where clients reach this server: problem links in notifications, the CI files. Empty: the"
        " request's address, or the last address the web UI was used at"
    )
    effective_public_url: str = Field(description="The public URL in use for this request")
    smtp_host: SettingValue[str] = Field(description="E-mail notifications; empty: no e-mail is sent")
    smtp_port: SettingValue[int]
    smtp_username: SettingValue[str]
    smtp_password: SecretSetting
    smtp_from: SettingValue[str]
    smtp_starttls: SettingValue[bool] = Field(
        description="STARTTLS on a plain connection (587); off: port 465 uses implicit TLS, any other none"
    )
    notify_cooldown_hours: SettingValue[float] = Field(
        description="A problem raised again within this many hours of a delivery to the same subscription is not"
        " delivered there again; 0: every event is delivered"
    )
    image_mirror: SettingValue[str] = Field(
        description="Generated pipelines pull every image through this registry prefix (registry.internal/mirror)"
    )
    download_mirror: SettingValue[str] = Field(
        description="An https URL prefix replacing https://github.com in the pipelines' release downloads"
    )


class SettingsUpdate(BaseModel):
    """Change instance settings: omitted keys stay, ``null`` resets a key to its default, ``""`` clears a text (and
    the SMTP password, which is write-only). A key set by its environment variable answers 409
    ``setting_managed_by_env``."""

    public_url: str | None = Field(None, max_length=500)
    smtp_host: str | None = Field(None, max_length=255)
    smtp_port: int | None = Field(None, ge=1, le=65535)
    smtp_username: str | None = Field(None, max_length=320)
    smtp_password: str | None = Field(None, max_length=1000, description=_WRITE_ONLY_SETTING)
    smtp_from: str | None = Field(None, max_length=320)
    smtp_starttls: bool | None = None
    notify_cooldown_hours: float | None = Field(None, ge=0, le=8760)
    image_mirror: str | None = Field(None, max_length=300)
    download_mirror: str | None = Field(None, max_length=500)


TokenOut = ApiTokenOut
TokenCreated = ApiTokenCreated


class CiTokenCreate(BaseModel):
    name: str = Field(default="CI token", max_length=200)
    expires_at: datetime | None = None


class WorkerInfo(BaseModel):
    alive: bool
    last_heartbeat: datetime | None = None


class SystemInfo(BaseModel):
    version: str
    catalog_version: str
    db: str
    migrations: str | None = None
    worker: WorkerInfo
    jobs: dict[str, int]
    backup_hints: list[str]


class AuditOut(OrmModel):
    id: int
    at: datetime
    token_name: str | None = Field(
        None, description="Who made the change: a token's name, a user name (web UI), admin, ci:<prefix>, scheduler"
    )
    actor: str | None = Field(None, description="The person: X-Leuchtfeuer-Actor, or the personal token's user")
    action: str
    object_type: str | None = None
    object_id: str | None = None
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    ip: str | None = None


ScheduleName = Literal["kpi_snapshots", "risk_expiry", "retention", "bugs_quiet"]


class ScheduleRunOut(BaseModel):
    """A daily job started now (``POST /admin/schedules/{schedule}/run``)."""

    schedule: ScheduleName
    queued: bool
    """False: the job was already queued or running, nothing was added."""


class TestResult(BaseModel):
    ok: bool
    detail: str


class AuditFacets(BaseModel):
    """Distinct values for the audit log filters."""

    actions: list[str]
    object_types: list[str]
    tokens: list[str]
    actors: list[str]


class TestMailIn(BaseModel):
    to: EmailStr


_WRITE_ONLY = "Write-only. Omit or null keeps the stored value, an empty string clears it."


class ScannedCommitOut(BaseModel):
    commit_sha: str
    branch: str
    at: datetime


class RepositoryRefs(BaseModel):
    """The commits Leuchtfeuer has scanned, with their branches."""

    scanned: list[ScannedCommitOut] = Field(default_factory=list)


# --- catalog & profiles ------------------------------------------------------------------------
class ToolOut(BaseModel):
    id: str
    name: str
    category: str
    kpi: str
    languages: list[str]
    version: str
    version_policy: str = Field(
        default="",
        description="'project': the repository's own installation is used when present, the catalog version "
        "is a fallback and not enforced; empty: the catalog version is pinned",
    )
    sarif: str
    default_enabled: bool
    license: str = ""
    homepage: str = ""
    notes: str = ""
    custom: bool = False
    # Pipeline step: public image the tool runs in ("" when the tool has no step of its own).
    ci_image: str = ""
    # Job the step shares with the other tools of its image ("" for a job of its own).
    ci_job: str = ""
    # True for gitleaks: it runs inside the final upload job, so raw secrets never leave that job.
    in_upload_job: bool = False
    ci_script: list[str] = Field(default_factory=list)


class PackOut(BaseModel):
    """A bundle of tools for one language or area (Python, Go, …); what users choose."""

    id: str
    name: str
    description: str = ""
    # Detected languages that propose the pack; "generic" = every repository, empty = never proposed.
    languages: list[str]
    tools: list[str]


class CatalogOut(BaseModel):
    catalog_version: str
    tools: list[ToolOut]
    packs: list[PackOut] = Field(default_factory=list)


class ProfileOut(BaseModel):
    version: int
    content: dict[str, Any]
    updated_at: datetime | None = None
    updated_by: str | None = None


class ProfileIn(BaseModel):
    content: dict[str, Any]


class ProfileVersionOut(OrmModel):
    version: int
    content: dict[str, Any]
    created_at: datetime
    created_by: str | None = None


class ProjectProfileOut(BaseModel):
    default: dict[str, Any]
    override: dict[str, Any]
    effective: dict[str, Any]
    overridden_paths: list[str]
    version: str


class ProjectProfileIn(BaseModel):
    override: dict[str, Any]


# --- projects, repos, KPIs -------------------------------------------------------------------
ServiceName = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[^\s*]+(/\*)?$")]
SERVICES_DESCRIPTION = (
    "OpenTelemetry service.name values of the project's running applications (exact, or <prefix>/* for every"
    " service below it); their error logs become bug events. A name belongs to one project."
)


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    owner: str = Field(default="", max_length=200)
    """Free-text owner (team or person)."""
    description: str = ""
    services: list[ServiceName] = Field(default_factory=list, max_length=100, description=SERVICES_DESCRIPTION)


class ProjectUpdate(BaseModel):
    name: str | None = None
    owner: str | None = Field(default=None, max_length=200)
    description: str | None = None
    services: list[ServiceName] | None = Field(None, max_length=100, description=SERVICES_DESCRIPTION)


class KpiValue(BaseModel):
    key: Kpi | None = None
    label: str = ""
    grade: Grade | None = None
    value: float | None = None
    counts: dict[str, int] = Field(default_factory=dict)


class ProjectOut(OrmModel):
    id: uuid.UUID
    name: str
    owner: str
    description: str
    services: list[str] = Field(default_factory=list)
    created_at: datetime
    repository_count: int = 0
    kpis: dict[str, KpiValue] = Field(default_factory=dict)
    kpi_version: int = 0
    """Version of the project's KPI snapshot these ``kpis`` are at least as new as."""
    last_gate_status: str | None = None
    """Gate status of the project's latest finished scan (any repository, any branch)."""
    last_gate_at: datetime | None = None
    """When that scan was created."""
    last_gate_scan_id: uuid.UUID | None = None
    last_gate_repository_path: str | None = None
    failed_image_count: int = 0
    """Images of active releases whose SBOM could not be read (status ``failed``)."""
    pipeline_diverged_count: int = 0
    """Repositories whose uploaded CI file diverges from the standard (state ``outdated`` or ``missing``)."""


class TrendPoint(BaseModel):
    date: str
    grade: Grade | None = None
    value: float | None = None


class KpiWithTrend(KpiValue):
    trend: list[TrendPoint] = Field(default_factory=list)


class ScanSummary(OrmModel):
    id: uuid.UUID
    repository_id: uuid.UUID
    repository_path: str | None = None
    commit_sha: str
    branch: str
    target_branch: str | None = None
    mr_id: str | None = None
    pipeline_id: str | None = None
    pipeline_url: str | None = None
    is_default_branch: bool
    kind: Literal["ci", "staging"] = Field(
        "ci", description="ci: a pipeline's code scan; staging: a dynamic test of a staging target"
    )
    target_url: str | None = Field(None, description="staging: the target's base URL")
    status: str
    gate_status: str
    sarif_hash: str | None = None
    created_at: datetime
    new_count: int = 0
    fixed_count: int = 0


class StagingScanInfo(BaseModel):
    """The latest staging scan of the project: its dynamic findings count for the security KPI
    "as of staging commit ...", next to the default branch's static ones."""

    scan_id: uuid.UUID
    repository_id: uuid.UUID
    commit_sha: str
    branch: str
    target_url: str | None = None
    created_at: datetime


class FindingCounts(BaseModel):
    """Open findings on their reference (not suppressed, not triaged away) by severity."""

    open: dict[str, int] = Field(default_factory=dict, description="All of them")
    new: dict[str, int] = Field(default_factory=dict, description="Those that are not legacy")
    legacy: dict[str, int] = Field(default_factory=dict, description="Those present when the project was onboarded")


class DynamicKpi(BaseModel):
    grade: Grade | None = None
    value: float | None = None
    counts: dict[str, int] = Field(default_factory=dict)


DYNAMIC_KPI_DESCRIPTION = (
    "The security of the running application: open dynamic findings on the staging targets, graded like the"
    " security KPI and part of its grade; null before the first finished staging scan"
)


class RepositoryScanState(BaseModel):
    """Whether a repository's default branch was scanned yet: KPIs and baselines come from that scan."""

    repository_id: uuid.UUID
    path: str
    default_branch: str
    default_branch_scanned: bool = Field(
        description="False until the first finished pipeline scan of the default branch (waiting for it)"
    )
    last_default_branch_scan_at: datetime | None = Field(
        None, description="When the latest finished pipeline scan of the default branch was uploaded"
    )


class ProjectKpisOut(BaseModel):
    kpis: list[KpiWithTrend]
    recent_scans: list[ScanSummary]
    repositories: list[RepositoryScanState] = Field(
        default_factory=list, description="Every repository of the project, by path, with its default-branch scan"
    )
    staging: StagingScanInfo | None = Field(None, description="Where the dynamic findings are from")
    dynamic: DynamicKpi | None = Field(None, description=DYNAMIC_KPI_DESCRIPTION)
    findings: FindingCounts = Field(default_factory=FindingCounts)


class KpiBreakdownRepo(BaseModel):
    repository_id: uuid.UUID
    path: str
    grade: Grade | None = None
    value: float | None = None
    counts: dict[str, int] = Field(default_factory=dict)


class KpiBreakdownRelease(BaseModel):
    release_id: uuid.UUID
    name: str
    version: str
    grade: Grade | None = None
    value: float | None = None
    counts: dict[str, int] = Field(default_factory=dict)


class KpiBreakdown(BaseModel):
    kpi: Kpi
    label: str
    grade: Grade | None = None
    value: float | None = None
    by_repository: list[KpiBreakdownRepo]
    by_release: list[KpiBreakdownRelease]
    by_scan_type: dict[str, dict[str, int]] = Field(
        default_factory=dict, description="Open counted findings per scan type (category) and severity"
    )
    staging: StagingScanInfo | None = Field(None, description="Where the dynamic findings are from")
    dynamic: DynamicKpi | None = Field(None, description=DYNAMIC_KPI_DESCRIPTION + " (security only)")


ProviderKind = Literal["github", "gitlab"]


def _repository_error(message: str) -> PydanticCustomError:
    return PydanticCustomError("repository_location", message)


def host_provider(host: str) -> ProviderKind | None:
    """The provider a host names by itself: github.com and gitlab.com (others can be either, self-hosted)."""
    return {"github.com": "github", "gitlab.com": "gitlab"}.get(host.lower())  # type: ignore[return-value]


def split_repository_url(raw: str, provider: str) -> tuple[str, str, str]:
    """``(host, path, web URL)`` of a pasted repository address, as ``leuchtfeuer init`` reads a Git remote:
    ``https://host/owner/repo(.git)``, ``git@host:owner/repo.git`` or ``ssh://git@host[:port]/group/sub/repo.git``.
    Credentials are dropped; the web URL keeps an http(s) address's scheme and port (SSH: https, no port). Pages
    of the repository (GitLab ``/-/…``, GitHub ``/tree/…``) are cut off: a GitHub path is owner/repo when the host is
    github.com, or ``provider`` is github and the host is not recognisably GitLab (gitlab.com, a host name with
    "gitlab", a ``/-/`` page), since a GitLab path can have subgroups. A plain path answers ``("", path, "")``."""
    raw = raw.strip()
    scheme, host, port, path = "", "", None, raw
    if "://" in raw:
        parts = urlsplit(raw)
        scheme, host, path = parts.scheme.lower(), (parts.hostname or ""), parts.path
        try:
            port = parts.port
        except ValueError:
            port = None
        if not host or scheme not in ("http", "https", "ssh", "git"):
            raise _repository_error(f"Cannot read the address {scheme}://…: use owner/repo or the web URL.")
        if ":" in host:  # IPv6: urlsplit drops the brackets
            host = f"[{host}]"
    elif ":" in raw:  # scp-like: [user@]host:path
        user_host, rest = raw.split(":", 1)
        candidate = user_host.rsplit("@", 1)[-1].strip()
        if "." in candidate or candidate == "localhost":
            host, path = candidate, rest
    host = host.lower()
    path = path.strip().strip("/")
    gitlab_page = "/-/" in f"/{path}/"
    path = path.split("/-/", 1)[0]  # GitLab: /-/tree/main, /-/merge_requests …
    named = host_provider(host)
    if host and (
        named == "github" or (named is None and provider == "github" and "gitlab" not in host and not gitlab_page)
    ):
        path = "/".join(path.split("/")[:2])  # GitHub: /tree/main/…, /pulls …
    path = path.removesuffix(".git").strip("/")
    if not host:
        return "", path, ""
    web_scheme = scheme if scheme in ("http", "https") else "https"
    netloc = host + (f":{port}" if port and web_scheme == scheme else "")
    return host, path, f"{web_scheme}://{netloc}/{path}" if path else ""


class RepositoryIn(BaseModel):
    """A repository of the project. Where it lives is metadata for links; Leuchtfeuer never connects to it."""

    path: str = Field(min_length=1, max_length=500, description="group/sub/project or owner/repo")
    provider: ProviderKind = "gitlab"
    url: str | None = Field(None, max_length=1000, description="Its web URL")
    default_branch: str = Field("main", min_length=1, max_length=255)
    languages: dict[str, int] | None = Field(None, description="Detected languages with file counts (from the CLI)")

    @model_validator(mode="after")
    def _normalize_location(self) -> Self:
        """A pasted URL as the path becomes the path (and the web URL when none is given); github.com and
        gitlab.com name their provider."""
        host, path, web = split_repository_url(self.path, self.provider)
        self.provider = host_provider(host) or self.provider
        if ":" in path or any(c.isspace() for c in path) or ".." in path.split("/") or not path:
            raise _repository_error(
                "Path: give the repository's path, like owner/repo or group/sub/project, or its web URL."
            )
        url = (self.url or "").strip()
        if url:
            if "://" in url and not url.lower().startswith(("http://", "https://", "ssh://")):
                raise _repository_error("Web URL: give the repository's https:// address.")
            url_host, _, url = split_repository_url(url, self.provider)
            if not url_host or not url:
                raise _repository_error("Web URL: give the repository's https:// address.")
        self.path, self.url = path, url or web or None
        return self


class PipelineFile(BaseModel):
    path: str = Field(min_length=1, max_length=500, description="Path in the repository")
    content: str = Field(max_length=2 * 1024 * 1024)


class PipelineIn(BaseModel):
    """What ``leuchtfeuer init`` sends to generate a repository's files."""

    ci: Literal["github", "gitlab"]
    stack: dict[str, Any] = Field(
        description="The CLI's detect metadata (`leuchtfeuer init --json`): languages with file counts, markers, stats"
    )
    current: PipelineFile | None = Field(
        None, description="The repository's current CI file (.github/workflows/leuchtfeuer.yml or .gitlab-ci.yml)"
    )
    config: str | None = Field(
        None,
        max_length=1_000_000,
        description="The repository's current .leuchtfeuer.yml: with a dast.target the pipeline gets the DAST job",
    )


class PipelineOut(BaseModel):
    """The generated files: the CI file (GitHub: the complete workflow; GitLab: the merged .gitlab-ci.yml), the
    committed pre-commit hook and the agent skill (``.claude/skills/leuchtfeuer/SKILL.md`` and
    ``.agents/skills/leuchtfeuer/SKILL.md``) as the profile's ``developer_hooks`` enable them, the files of the test
    jobs, plus ``.leuchtfeuer.yml``. Nothing is committed: the caller writes them."""

    files: list[PipelineFile]
    warnings: list[str] = Field(default_factory=list)
    config: str = Field(description="The content of .leuchtfeuer.yml")


class RepositoryUpdate(BaseModel):
    provider: ProviderKind | None = None
    url: str | None = Field(None, max_length=1000)
    default_branch: str | None = Field(None, min_length=1, max_length=255)
    languages: dict[str, int] | None = None


PipelineCheckState = Literal["current", "adapted", "outdated", "missing", "unknown"]
PipelineDifferenceKind = Literal["missing", "unexpected", "image", "version", "settings", "script", "adapted"]


class PipelineDifference(BaseModel):
    """One way a Leuchtfeuer job of the repository differs from the standard one."""

    job: str
    kind: PipelineDifferenceKind
    tools: list[str] = Field(default_factory=list)
    """Catalog ids of the tools concerned (missing job, version, adapted script)."""
    expected: str = ""
    """What the standard has: the image, the version, or the job keys that differ."""
    actual: str = ""


class RaisedEvent(BaseModel):
    """An event a CI request raised, with its texts (a CI token cannot read ``/events``)."""

    id: uuid.UUID
    type: str
    summary: str
    handoff: str
    prompt: str


class PipelineCheckOut(BaseModel):
    """Whether the repository's uploaded CI file still has the standard Leuchtfeuer jobs."""

    state: PipelineCheckState
    """``outdated`` and ``missing`` diverge from the standard; ``adapted`` only has scanner commands
    adapted to the repository, which is fine."""
    checked_at: datetime | None = None
    catalog_version: str | None = None
    ci_path: str | None = None
    differences: list[PipelineDifference] = Field(default_factory=list)
    error: str = ""
    """Why the files could not be compared (state ``unknown``)."""


class CiPipelineCheckIn(BaseModel):
    """The repository's CI file and configuration, as committed on the branch the pipeline runs on."""

    system: Literal["github", "gitlab"]
    ci_path: str | None = Field(None, max_length=500, description="Default: the generated file's path")
    ci_content: str | None = Field(None, max_length=2_000_000, description="None: the file does not exist")
    config_content: str | None = Field(None, max_length=1_000_000, description="The .leuchtfeuer.yml")
    languages: list[str] | None = Field(None, description="Detected languages (updates the repository's)")


class CiPipelineCheckOut(PipelineCheckOut):
    events: list[RaisedEvent] = Field(default_factory=list, description="Events the check raised")
    diff: str = Field("", description="Unified diff that brings the CI file back to the standard; empty: none")
    kept: list[str] = Field(default_factory=list)
    carried: list[str] = Field(default_factory=list)
    replaced: list[str] = Field(default_factory=list)


class CiBranchesIn(BaseModel):
    branches: list[str] = Field(
        max_length=10_000, description="Branches that live: with an open merge request, or existing"
    )


class CiBranchesOut(BaseModel):
    closed: int = Field(description="Findings that ended as branch_closed")


class RepositoryOut(OrmModel):
    id: uuid.UUID
    project_id: uuid.UUID
    provider_kind: str
    path: str
    url: str
    default_branch: str
    languages: dict[str, Any]
    baseline_scan_id: uuid.UUID | None = None
    legacy_marked_at: datetime | None = None
    created_at: datetime
    kpis: dict[str, KpiValue] = Field(default_factory=dict)
    last_scan: ScanSummary | None = None
    pipeline_check: PipelineCheckOut | None = None
    """None until the repository's pipeline uploaded its CI file (``POST /ci/pipeline-check``)."""


class BreakdownRow(BaseModel):
    key: str
    tool: str | None = None
    rule_id: str | None = None
    rule_name: str | None = None
    counts: dict[str, int]
    status_counts: dict[str, int]
    total: int


class RepositoryBreakdown(BaseModel):
    by_category: list[BreakdownRow]
    by_tool: list[BreakdownRow]
    by_rule: list[BreakdownRow]


class GateResult(BaseModel):
    id: str
    name: str
    type: str = ""
    passed: bool
    message: str
    advisory: bool = False
    value: float | None = None
    evaluated: bool = True
    """False when the gate had nothing to judge (e.g. no coverage or test report, no scanner of
    its category ran, the release image is not scanned yet). Such gates keep ``passed=true``: a
    missing report never fails a gate, but it is not a pass either."""
    fingerprints: list[str] = Field(
        default_factory=list,
        description="new_findings gates: the fingerprints of the new findings the gate counted (its value), at most"
        " 500; the scan's new_findings carry their details",
    )


class NewFinding(BaseModel):
    id: uuid.UUID
    fingerprint: str
    tool: str
    rule_id: str
    severity: Severity
    category: str
    kpi: str
    message: str
    file: str
    start_line: int | None = None
    end_line: int | None = None
    url: str


class ScanDetail(ScanSummary):
    merge_base_sha: str | None = None
    baseline_scan_id: uuid.UUID | None = None
    tool_versions: dict[str, Any]
    db_versions: dict[str, Any]
    cli_version: str | None = None
    catalog_version: str | None = None
    scanner_image: str | None = None
    profile_version: str | None = None
    gate_results: list[GateResult]
    summary: dict[str, Any]
    coverage_overall: float | None = None
    coverage_changed: float | None = None
    processed_at: datetime | None = None
    error: str | None = None
    new_findings: list[NewFinding] = Field(
        default_factory=list,
        description="The scan's new findings (not in its baseline), at most 500: what a failed new_findings gate"
        " counted, matched by the gate result's fingerprints",
    )
    new_findings_total: int = Field(0, description="How many new findings the scan has")


# --- findings -----------------------------------------------------------------------------------
class FindingOut(OrmModel):
    id: uuid.UUID
    repository_id: uuid.UUID
    repository_path: str | None = None
    project_id: uuid.UUID | None = None
    fingerprint: str
    tool: str
    rule_id: str
    rule_name: str | None = None
    severity: Severity
    category: str
    kpi: Kpi
    cwe: list[str]
    message: str
    file: str
    start_line: int | None = None
    end_line: int | None = None
    route: str | None = Field(None, description="Dynamic findings: '<METHOD> <route template>', in place of file:line")
    status: FindingStatus
    labels: list[str]
    is_legacy: bool
    on_default_branch: bool
    suppressed: bool
    suppression_kind: str | None = None
    suppression_reason: str | None = None
    accepted_until: datetime | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    last_seen_commit: str | None = None
    accepted_by: str | None = Field(None, description="Who accepted the risk: the token (and the person)")
    fixed_at: datetime | None = None
    fixed_reason: Literal["tool_disabled", "no_files"] | None = Field(
        None,
        description="Why a fixed finding was closed without a run of its tool: the tool was switched off (the problem"
        " may still be there), or the repository has no file it checks any more. null: a scan no longer showed it",
    )


class OccurrenceOut(BaseModel):
    scan_id: uuid.UUID
    commit_sha: str
    branch: str
    created_at: datetime
    file: str
    start_line: int | None = None


class TriageOut(OrmModel):
    id: uuid.UUID
    status: str
    previous_status: str | None = None
    labels: list[str]
    justification: str | None = None
    expires_at: datetime | None = None
    token_name: str | None = Field(None, description="The token that decided (scheduler: an expired risk)")
    actor: str | None = Field(None, description="The person the client named (X-Leuchtfeuer-Actor)")
    created_at: datetime


class RuleOut(BaseModel):
    tool: str
    rule_id: str
    name: str = ""
    short_description: str = ""
    help_text: str = ""
    help_uri: str | None = None
    cwe: list[str] = Field(default_factory=list)


class AdvisoryOut(BaseModel):
    """Advisory data of a finding whose rule is a vulnerability id (CVE, GHSA, ...)."""

    id: str
    url: str
    package: str | None = None
    version: str | None = None
    """Installed version of ``package``."""
    fixed_versions: list[str] = Field(default_factory=list)
    epss: float | None = None
    kev: bool = False
    source: Literal["release_images", "repository_sbom"] | None = None
    """Where package, versions, EPSS and KEV come from: the latest match of this id in the project's
    release images, else in the repository's default-branch SBOM scan; ``null`` when neither has it."""


class FindingDetail(FindingOut):
    occurrences: list[OccurrenceOut]
    occurrences_pruned_until: datetime | None = None
    """Set when the occurrences up to this time were removed (a month after the finding was fixed)."""
    triage: list[TriageOut]
    rule: RuleOut | None = None
    snippet: str | None = None
    advisory: AdvisoryOut | None = None
    properties: dict[str, Any] = Field(
        default_factory=dict,
        description="Dynamic findings only: leuchtfeuer/parameter, leuchtfeuer/parameterIn and"
        " leuchtfeuer/handler {file, line}; empty for every other finding",
    )


class FileGroup(BaseModel):
    file: str
    route: str | None = Field(None, description="Dynamic findings: grouped by their route, file empty")
    repository_id: uuid.UUID | None = None
    counts: dict[str, int]
    total: int


class RuleGroup(BaseModel):
    tool: str
    rule_id: str
    rule_name: str | None = None
    severity: Severity | None = None
    help_uri: str | None = None
    counts: dict[str, int]
    total: int


class TriageIn(BaseModel):
    finding_ids: list[uuid.UUID] = Field(min_length=1, max_length=5000)
    status: FindingStatus | None = None
    labels_add: list[str] = Field(default_factory=list)
    labels_remove: list[str] = Field(default_factory=list)
    justification: str | None = Field(default=None, max_length=4000)
    expires_at: datetime | None = None


class TriageResult(BaseModel):
    updated: int


class ReleaseImageIn(BaseModel):
    """An image of a new release with the repository it is built from."""

    ref: str = Field(min_length=1, max_length=500)
    repository_id: uuid.UUID | None = None


class ReleaseIn(BaseModel):
    name: str | None = Field(None, max_length=200, description="Defaults to the project's name.")
    version: str = Field(min_length=1, max_length=100)
    released_at: datetime | None = None
    images: list[str | ReleaseImageIn] = Field(
        default_factory=list,
        description="References, or references with the repository they are built from.",
    )


class ReleaseUpdate(BaseModel):
    name: str | None = None
    version: str | None = None
    released_at: datetime | None = None
    is_active: bool | None = None


class ReleaseImageOut(OrmModel):
    id: uuid.UUID
    release_id: uuid.UUID
    ref: str
    digest: str | None = None
    status: str = Field(description="pending: no SBOM yet; ready: its SBOM arrived from CI")
    package_count: int
    last_scanned_at: datetime | None = None
    sbom_formats: list[str] = Field(default_factory=list)
    vulnerability_counts: dict[str, int] = Field(default_factory=dict)
    gate_results: list[GateResult] = Field(default_factory=list)
    repository_id: uuid.UUID | None = Field(None, description="The repository the image is built from.")
    repository_path: str | None = None


class ImageSourceUpdate(BaseModel):
    """Link a release image to the repository it is built from (null = unlink)."""

    repository_id: uuid.UUID | None = None


class ReleaseOut(OrmModel):
    id: uuid.UUID
    project_id: uuid.UUID
    name: str
    version: str
    released_at: datetime
    is_active: bool
    created_at: datetime
    images: list[ReleaseImageOut] = Field(default_factory=list)
    kpi: KpiValue | None = None


class ImageIn(BaseModel):
    ref: str = Field(min_length=1, max_length=1000)


class PackageOut(OrmModel):
    id: uuid.UUID
    name: str
    version: str
    type: str
    purl: str | None = None
    licenses: list[str]


class VulnerabilityOut(OrmModel):
    id: uuid.UUID
    release_image_id: uuid.UUID | None = None
    repository_id: uuid.UUID | None = None
    vuln_id: str
    aliases: list[str]
    package_name: str
    package_version: str
    package_type: str
    purl: str | None = None
    fixed_version: str | None = None
    severity: Severity
    description: str | None = None
    epss: float | None = None
    kev: bool
    first_seen_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None = None
    vex_status: str
    vex_justification: str | None = None
    vex_by: str | None = None
    vex_at: datetime | None = None


class VexUpdate(BaseModel):
    vex_status: Literal["not_affected", "affected", "fixed", "under_investigation"]
    justification: str | None = Field(default=None, max_length=4000)


class ReleaseDiff(BaseModel):
    added: list[dict[str, Any]]
    removed: list[dict[str, Any]]
    upgraded: list[dict[str, Any]]


class SearchHit(BaseModel):
    project_id: uuid.UUID | None = None
    project: str | None = None
    repository_id: uuid.UUID | None = None
    repository: str | None = None
    branch: str | None = None
    release_id: uuid.UUID | None = None
    release: str | None = None
    image: str | None = None
    package: str
    version: str
    type: str = ""
    cve: str | None = None
    severity: str | None = None
    fixed_version: str | None = None
    # A repository's dependency finding of the vulnerability: triage it
    finding_id: uuid.UUID | None = None
    file: str | None = None
    status: str | None = None


# --- dependency holds ------------------------------------------------------------------------------
DependencyEcosystem = Literal["npm", "pypi", "go", "docker"]
HOLD_BELOW_PATTERN = r"^v?\d+(\.\d+)*$"
_HOLD_BELOW = "Exclusive version ceiling (7, 7.1, v1.2.3): versions from it on are held; null: every newer version"
_HOLD_EXPIRES = "When the hold ends (null: when it is removed); a date without a time zone is UTC"


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


class DependencyHoldIn(BaseModel):
    """Hold a direct dependency back: the dependency check lists it as held instead of outdated."""

    ecosystem: DependencyEcosystem
    name: str = Field(min_length=1, max_length=300, description="pypi names are normalized (PEP 503)")
    below: str | None = Field(None, max_length=100, pattern=HOLD_BELOW_PATTERN, description=_HOLD_BELOW)
    reason: str = Field(min_length=1, max_length=2000, description="Why it cannot be upgraded (the blocker)")
    expires_at: datetime | None = Field(None, description=_HOLD_EXPIRES)

    @model_validator(mode="after")
    def _clean(self) -> Self:
        self.name, self.reason = self.name.strip(), self.reason.strip()
        if not self.name or not self.reason:
            raise PydanticCustomError("blank", "name and reason must not be blank")
        self.expires_at = _utc(self.expires_at)
        return self


class DependencyHoldUpdate(BaseModel):
    """Only the fields sent change; null clears below or expires_at (reason cannot be cleared)."""

    below: str | None = Field(None, max_length=100, pattern=HOLD_BELOW_PATTERN, description=_HOLD_BELOW)
    reason: str | None = Field(None, min_length=1, max_length=2000)
    expires_at: datetime | None = Field(None, description=_HOLD_EXPIRES)

    @model_validator(mode="after")
    def _clean(self) -> Self:
        if "reason" in self.model_fields_set and not (self.reason or "").strip():
            raise PydanticCustomError("blank", "reason must not be blank")
        if self.reason is not None:
            self.reason = self.reason.strip()
        self.expires_at = _utc(self.expires_at)
        return self


class DependencyHoldOut(OrmModel):
    id: uuid.UUID
    repository_id: uuid.UUID
    ecosystem: str
    name: str
    below: str | None = None
    reason: str
    expires_at: datetime | None = None
    active: bool = Field(description="No expiry, or one in the future")
    created_by: str
    created_at: datetime
    updated_at: datetime
    current: str | None = Field(None, description="The version the last dependency check saw")
    latest: str | None = Field(None, description="The newest release the last dependency check found")
    checked_at: datetime | None = Field(None, description="When the dependency check last reported the package")


# --- CI -------------------------------------------------------------------------------------------
class WhoAmI(BaseModel):
    project_id: uuid.UUID
    project_name: str
    repository_id: uuid.UUID
    repository_path: str
    provider: str
    default_branch: str
    server_version: str
    scopes: list[str]


class CiDependencyHold(BaseModel):
    """An active dependency hold of the repository: the check and ``leuchtfeuer deps update`` leave the package's
    newer versions (from ``below`` on; null: every one) alone."""

    ecosystem: str
    name: str = Field(description="pypi: normalized (PEP 503)")
    below: str | None = None
    reason: str
    expires_at: datetime | None = None


class CiConfig(BaseModel):
    profile_version: str
    catalog_version: str
    tools: dict[str, dict[str, Any]]
    dependency_holds: list[CiDependencyHold] = Field(
        default_factory=list, description="The repository's active dependency holds"
    )
    image_mirror: str = Field(
        "", description="The instance's image mirror (registry prefix); empty: none. The base-image check asks it"
    )


class ScanAccepted(BaseModel):
    scan_id: uuid.UUID
    status: str
    url: str
    events: list[RaisedEvent] = Field(default_factory=list, description="Events the scan raised")
    prompt: str | None = Field(None, description="The prompt of the failed gate (gate_failed), if the scan raised it")


class GateOut(BaseModel):
    status: str
    results: list[GateResult]


class CiScanResult(BaseModel):
    scan_id: uuid.UUID
    status: str
    error: str | None = None
    url: str
    sarif_hash: str | None = None
    baseline_scan_id: uuid.UUID | None = None
    gate: GateOut
    summary: dict[str, Any]
    new_findings: list[NewFinding]
    events: list[RaisedEvent] = Field(default_factory=list, description="Events the scan raised")
    prompt: str | None = Field(None, description="The prompt of the failed gate (gate_failed), if the scan raised it")


class CiPipeline(BaseModel):
    path: str
    content: str
    tools: list[str]


class CiSbomIn(BaseModel):
    image_ref: str = Field(min_length=1, max_length=1000)
    digest: str | None = None
    format: Literal["cyclonedx", "spdx"] = "cyclonedx"
    content: dict[str, Any]


class CiSbomOut(BaseModel):
    release_image_id: uuid.UUID | None = None
    stored: bool


class CiRaised(BaseModel):
    """The events an upload raised (none when nothing is new)."""

    events: list[RaisedEvent] = Field(default_factory=list)


class OutdatedPackage(BaseModel):
    ecosystem: str = Field(
        min_length=1,
        max_length=50,
        description="npm, pypi, go … ; docker: a base image of a Dockerfile's FROM line (name: the image, current and"
        " latest: tags)",
    )
    name: str = Field(min_length=1, max_length=500)
    current: str = Field("", max_length=200)
    latest: str = Field(min_length=1, max_length=200)
    manifest: str = Field(
        "", max_length=1000, description="The manifest (path in the repository) that pins it; docker: the Dockerfile"
    )


class CiDependenciesIn(BaseModel):
    """The scheduled dependency check: every outdated dependency of the repository (empty: none)."""

    branch: str | None = Field(None, max_length=255, description="Default: the repository's default branch")
    commit_sha: str | None = Field(None, pattern=r"^[0-9a-fA-F]{7,64}$")
    packages: list[OutdatedPackage] = Field(max_length=5000)
    held: list[OutdatedPackage] = Field(
        default_factory=list,
        max_length=5000,
        description="Packages with newer releases that an active hold keeps back; latest: the newest release found,"
        " regardless of the hold's ceiling",
    )


class CiDependenciesOut(CiRaised):
    outdated: int
    held: int = Field(0, description="Packages held back by an active hold")


class FailedJob(BaseModel):
    name: str = Field(min_length=1, max_length=300, description="The job's name as the CI system shows it")
    status: str = Field("failed", max_length=40)
    url: str = Field("", max_length=1000)
    log_tail: str = Field(
        "", max_length=200_000, description="The end of the job's log; masked and cut to its last 16 kB on the server"
    )
    allow_failure: bool | None = Field(
        None,
        description="The CI system marks the job as allowed to fail (GitLab allow_failure, GitHub continue-on-error);"
        " null: read from the CI file. Leuchtfeuer's own jobs count either way",
    )


class CiFailureIn(BaseModel):
    """A failed pipeline (``leuchtfeuer report-failure``): its failed jobs and the CI file."""

    system: Literal["github", "gitlab"]
    branch: str = Field(min_length=1, max_length=255)
    commit_sha: str | None = Field(None, pattern=r"^[0-9a-fA-F]{7,64}$")
    pipeline_id: str | None = Field(None, max_length=100)
    pipeline_url: str | None = Field(None, max_length=1000)
    ci_path: str | None = Field(None, max_length=500)
    ci_content: str | None = Field(None, max_length=2_000_000, description="The CI file as committed")
    scan_received: bool = Field(False, description="The pipeline's scan was uploaded before it failed")
    jobs: list[FailedJob] = Field(min_length=1, max_length=50)


class JobDiagnosis(BaseModel):
    name: str
    job: str = Field("", description="The CI file's job behind it (empty: not found)")
    role: str = Field(description="scan | upload | dast | report | test | own")
    cause: str = Field("", description="leuchtfeuer | upload | gate | tests | own")
    detail: str = ""
    fix: str = Field("", description="disable_scan | restore_test | remove_test (empty: none)")
    known: str = Field("", description="A known cause recognized in the log tail (e.g. image_pull, out_of_memory)")


class CiFailureOut(CiRaised):
    diagnosis: list[JobDiagnosis]


class CiVulnerabilitiesIn(BaseModel):
    """Grype JSON (``grype sbom:… -o json``) for an SBOM the server has: a release image's (by digest or id) or the
    source SBOM of a scan."""

    image_digest: str | None = Field(None, max_length=100)
    release_image_id: uuid.UUID | None = None
    scan_id: uuid.UUID | None = None
    grype: dict[str, Any]


class CiVulnerabilitiesOut(CiRaised):
    matches: int
    new: int


class CiDastIn(BaseModel):
    """The results of a dynamic test of the staging target: the scheduled ``leuchtfeuer dast run``, or any other
    tester under its own tool name (a pen test: ``pentest``). Each run is SARIF with category ``dast``; a result's
    route is its logical location of kind ``resource`` (``GET /users/{id}``), a stable
    ``partialFingerprints["leuchtfeuer/v1"]`` keeps it the same finding across runs, ``properties.severity`` sets its
    severity."""

    target_url: str = Field(min_length=1, max_length=1000, pattern=r"^https?://")
    branch: str = Field(min_length=1, max_length=255)
    commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{7,64}$")
    modes: list[str] = Field(default_factory=list, max_length=10)
    runs: list[dict[str, Any]] = Field(
        min_length=1, max_length=20, description="SARIF runs as uploads carry them: {tool, category, sarif}"
    )


class CiDastOut(CiRaised):
    scan_id: uuid.UUID
    new_count: int


# --- events (inbox) and problems ---------------------------------------------------------------------------------
EventType = Literal[
    "gate_failed",
    "findings_new",
    "cve_new",
    "dependencies_outdated",
    "pipeline_failed",
    "pipeline_standard",
    "dast_findings",
    "bug",
    "accepted_risk_expired",
]
ProblemState = Literal["open", "fixed", "triaged", "dismissed"]


class EventProject(BaseModel):
    id: uuid.UUID
    name: str | None = None
    repository: str | None = Field(None, description="The repository's path (the same as repository.path)")
    provider: str | None = None
    web_url: str | None = None


class EventRepository(BaseModel):
    """The repository an event is about."""

    id: uuid.UUID
    path: str = Field(description="group/sub/project or owner/repo")
    provider: str = Field(description="github or gitlab")
    web_url: str | None = Field(None, description="The repository's web URL")


class EventOut(BaseModel):
    """An event in the inbox. ``state`` is its problem's; ``latest`` is false when the problem was raised again
    later (that newer event has the current texts)."""

    id: uuid.UUID
    type: EventType
    project: EventProject
    repository: EventRepository | None = Field(None, description="Null: the event is about the whole project")
    branch: str | None = None
    commit: str | None = None
    summary: str
    handoff: str
    details: dict[str, Any]
    state: ProblemState
    latest: bool
    problem_id: uuid.UUID
    occurrences: int = Field(description="How often the problem was seen")
    first_seen_at: datetime
    last_seen_at: datetime
    resolution: str | None = None
    url: str = Field(description="The problem's page in the web UI: <public URL>/problems/<problem_id>")
    created_at: datetime


class DeliveryOut(BaseModel):
    """The event for one subscription."""

    subscription_id: uuid.UUID
    subscription_name: str | None = None
    state: Literal["queued", "delivered", "skipped", "suppressed"] = Field(
        description="queued: handed to the worker (it retries failures); delivered: sent; skipped: the subscription"
        " was deleted or disabled, or no SMTP host is configured; suppressed: not sent, the same problem went to this"
        " subscription within the notification cooldown (setting notify_cooldown_hours)"
    )
    created_at: datetime
    finished_at: datetime | None = None


class EventDetail(EventOut):
    prompt: str = Field(description="Markdown, ready for a coding agent")
    deliveries: list[DeliveryOut] = Field(
        default_factory=list, description="Where the event was sent, and where the repeat cooldown held it back"
    )


class EventStateIn(BaseModel):
    state: Literal["fixed", "dismissed", "open"] = Field(
        description="fixed: a fix is deployed (bugs); dismissed: nothing to do; open: take it back"
    )
    reason: str = Field("", max_length=500)


class ReleaseTokenOut(BaseModel):
    """A one-time release token (``lfo_...``) for one problem: shown only now, only its hash is stored."""

    token: str = Field(description="The token's value: send it as Authorization: Bearer to url, once")
    problem_id: uuid.UUID
    expires_at: datetime = Field(description="14 days after it was created")
    url: str = Field(description="Where to send it: POST <public URL>/api/v1/problems/{problem_id}/release")


class ProblemReleaseIn(BaseModel):
    reason: str | None = Field(
        None, max_length=500, description='Recorded as the resolution (default "released"), e.g. "released v1.4.2"'
    )


class ProblemReleaseOut(BaseModel):
    """The problem after the release token was used: ``fixed``, or the state it had when it was closed already."""

    problem_id: uuid.UUID
    state: str
    resolution: str | None = None


# --- subscriptions -----------------------------------------------------------------------------------------------
WebhookFormat = Literal["json", "github-dispatch", "gitlab-trigger"]


class SubscriptionIn(BaseModel):
    """Where events go. ``webhook``: ``url`` and ``format``; ``email``: ``email``. ``project_id`` null: every project
    (admin only)."""

    project_id: uuid.UUID | None = None
    name: str = Field("", max_length=200)
    kind: Literal["webhook", "email"]
    url: str | None = Field(None, max_length=2000)
    format: WebhookFormat = "json"
    secret: str | None = Field(
        None,
        max_length=1000,
        description="Write-only. json/github-dispatch: the HMAC key of X-Leuchtfeuer-Signature; gitlab-trigger: the"
        " pipeline trigger token",
    )
    headers: dict[str, str] | None = Field(None, description="Write-only custom headers (e.g. Authorization)")
    ref: str | None = Field(None, max_length=255, description="gitlab-trigger: the ref the pipeline runs on")
    email: EmailStr | None = None
    event_types: list[EventType] = Field(default_factory=list, description="Empty: every event type")
    enabled: bool = True
    personal: bool = Field(
        False,
        description="A personal e-mail subscription of the calling user: kind email without email; the mails go to the"
        " e-mail address of the user record. Needs only membership of the project (viewers may), every project only"
        " for admins",
    )


class SubscriptionUpdate(BaseModel):
    """Changes; omitted fields stay. ``secret`` and ``headers``: omitted or null keeps them, "" / {} clears them."""

    name: str | None = Field(None, max_length=200)
    url: str | None = Field(None, max_length=2000)
    format: WebhookFormat | None = None
    secret: str | None = Field(None, max_length=1000)
    headers: dict[str, str] | None = None
    ref: str | None = Field(None, max_length=255)
    email: EmailStr | None = None
    event_types: list[EventType] | None = None
    enabled: bool | None = None


class SubscriptionOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID | None = None
    name: str
    kind: Literal["webhook", "email"]
    url: str | None = None
    format: WebhookFormat | None = None
    secret_set: bool
    header_names: list[str] = Field(default_factory=list, description="The custom headers' names (values hidden)")
    ref: str | None = None
    email: str | None = Field(
        None,
        description="A personal subscription: its owner's current e-mail address, shown to the owner and admins only",
    )
    event_types: list[str]
    enabled: bool
    personal: bool = Field(False, description="Sent to its owner's own e-mail address")
    owner: str | None = Field(None, description="A personal subscription: its owner's user name")
    created_by: str | None = None
    created_at: datetime
    updated_at: datetime


# --- log ingest ------------------------------------------------------------------------------------------------------
class UnknownServiceOut(OrmModel):
    """A service.name no project lists: its records were counted and dropped."""

    service: str
    records: int
    first_seen_at: datetime
    last_seen_at: datetime
