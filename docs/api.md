# Leuchtfeuer HTTP API (v1)

The contract is [`contracts/openapi.json`](../contracts/openapi.json), generated from the backend. A
running server serves it at `/api/openapi.json` and as Swagger UI at `/api/docs` (no external assets).
This page explains the conventions and what the schema alone does not say.

## Conventions

* Everything under `/api/v1`, except health (`/api/health`, `/api/ready`), OTLP ingest (`/v1/logs`) and
  the web UI's login and logout forms (`POST /login`, `POST /logout`).
* JSON with `snake_case` keys. Timestamps are ISO 8601 in UTC. Ids are UUIDs.
* Lists that can grow are paged: `?page=1&page_size=50` (at most 200) returns
  `{"items": [...], "total": n, "page": 1, "page_size": 50}`.
* Responses under `/api/` carry `Cache-Control: no-store` and a strict CSP.

### Authentication

Every request except health, downloads and the logins carries a session cookie (people in the web UI) or
`Authorization: Bearer <token>` (the CLI, agents, automation). A request with an `Authorization` header
never uses the cookie.

**Sessions.** A login sets the cookie `lf_session` (HttpOnly, SameSite=Lax, Path=/, Secure when the
request came over https). The server stores only a SHA-256 of its value. A session is valid for 30 days
after its last use (renewed at most once an hour).

| Endpoint | Does |
| --- | --- |
| `POST /login` | HTML form with `username`, `password`, `next`: 303 to `next` (a path of this server) with the cookie, or to `/login?error=<code>` |
| `POST /api/v1/auth/login` | `{"username", "password"}` → `{"csrf_token", "user"}` with the cookie |
| `POST /logout`, `POST /api/v1/auth/logout` | end the session (form: 303 to `/login`; JSON: 204) |
| `POST /api/v1/auth/password` | `{"current_password", "new_password"}`: the user's other sessions end, this one stays |

**CSRF.** Every unsafe request (not `GET`, `HEAD`, `OPTIONS`) authenticated by the cookie carries the
session's CSRF token in the header `X-CSRF-Token` or the form field `csrf_token`, and an `Origin` header,
when sent, must name the server's own host. Otherwise it answers 403 `csrf_failed`. The login endpoints
check only the `Origin` header. Requests with an `Authorization` header need no CSRF token.

**Users and passwords.** Passwords have 12 to 256 characters and differ from the user name; only an
Argon2id hash is stored. User names: letters, digits and `. _ @ -`, unique regardless of case. Five
failed logins in a row lock the account for 15 minutes (429 `account_locked`). While a user must change
the password (`must_change_password`: the bootstrap admin's `admin` / `admin`, a new user, a reset by an
admin), every request except `POST /api/v1/auth/password`, the logouts and `GET /api/v1/whoami` answers
403 `password_change_required`, with that user's personal tokens too.

**Tokens.**

| Credential | Acts as | Reaches |
| --- | --- | --- |
| session | its user | everything the user may (see [Roles](#roles)) |
| personal `lfp_…` | its owner | the owner's access, narrowed by its scopes: `read` (safe methods only), `write` (every method, includes read), `admin` (also the admin endpoints, includes both; only for admin owners) |
| admin token (`LEUCHTFEUER_ADMIN_TOKEN`) | the bootstrap admin user, every scope | everything; recorded as `admin`, never stored (compared by its hash in constant time), exempt from the forced password change |
| CI `lfci_…` | its repository | only `/api/v1/ci/*`, for its one repository |
| ingest `lfi_…` | | only `POST /v1/logs` |
| release `lfo_…` | its problem | only `POST /api/v1/problems/{id}/release` of its one problem, once, for 14 days |

A scope never widens what the owner may do. An admin's token without the `admin` scope still sees every
project; the scope only limits the admin endpoints. The admin token is meant for automation (a parent
chart that runs Leuchtfeuer as a Helm subchart, for example).

`POST /api/v1/auth/token` is the login of clients such as the CLI: `{"username", "password", "name", "expires_at",
"new_password"}` (`name` defaults to `cli`, e.g. `cli@<hostname>`; `expires_at` and `new_password` are
optional) creates a personal token of that user with the scopes `read` and `write` (plus `admin` for
admins) and returns it once. While the user must change the password it answers 403
`password_change_required` unless `new_password` is sent: then the password is changed first and the
token issued.

#### Browser login for the CLI

A CLI can get the same token without handling the password: the user allows it in the web UI. Both flows
issue a personal token named as the CLI asked (`cli@<hostname>`), with the scopes `read` and `write` (plus
`admin` for admins), returned once; an active token of the user with that name is replaced (revoked). The
audit log records `cli_login.allowed` and `token.created` with `via` `browser login` or `device code`.
Failures answer 400 with the OAuth error as `code`.

**Loopback with PKCE** (RFC 8252). The CLI listens on a free port of the loopback interface, makes a
`code_verifier` (43 to 128 characters of `A-Z a-z 0-9 - . _ ~`) and its `code_challenge`
(`BASE64URL(SHA256(verifier))` without padding), and opens in the browser:

```
<public URL>/cli/login?redirect_uri=http://127.0.0.1:<port>/callback&state=<random>
  &code_challenge=<challenge>&code_challenge_method=S256&name=cli@<hostname>
```

`redirect_uri` must be `http://127.0.0.1:<port>/…` or `http://[::1]:<port>/…` with an explicit port and no
user info, query or fragment; anything else shows an error page and redirects nowhere. `state` (1 to 200
printable characters) is required, `code_challenge_method` must be `S256`. The page needs a session (the
login page comes first, then a required password change) and asks "Allow the Leuchtfeuer CLI on <name> to
act as <user>?". **Allow** sends the browser to `redirect_uri?code=<code>&state=<state>`, **Deny** to
`redirect_uri?error=access_denied&state=<state>`. The code works once, for 2 minutes, bound to the user,
the challenge, the redirect URI and the name. The CLI checks `state` and exchanges the code:

```
POST /api/v1/auth/cli/token  {"code": "...", "code_verifier": "...", "redirect_uri": "<the same>"}
201 → the token (ApiTokenCreated)
400 invalid_grant → unknown, expired, used, another redirect_uri or a wrong verifier (the first attempt uses the code up)
```

**Device code** (RFC 8628 shaped), when no browser runs where the CLI runs:

```
POST /api/v1/auth/cli/device  {"name": "cli@<hostname>"}
201 → {"device_code": "<secret>", "user_code": "WXYZ-2345", "verification_uri": "<public URL>/cli/device",
       "verification_uri_complete": "<public URL>/cli/device?code=WXYZ-2345", "expires_in": 600, "interval": 5}
```

The CLI shows `user_code` and `verification_uri`; the user opens it (logged in), enters or confirms the
code and allows or denies. User codes are 8 characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (no 0, O, 1,
I, L), shown as `XXXX-XXXX`; case and dashes are ignored on input. The CLI polls every `interval` seconds:

```
POST /api/v1/auth/cli/device/token  {"device_code": "..."}
201 → the token, once
400 authorization_pending → not decided yet, poll again
400 slow_down → polled within the interval
400 access_denied → the user denied it
400 expired_token → after 10 minutes; start again
400 invalid_grant → unknown or already used
```

`GET /api/v1/whoami` returns `name`, `kind` (`session`, `personal` or `admin`), `scopes`, `actor`,
`expires_at` and `user` (`id`, `username`, `display_name`, `email`, `is_admin`,
`must_change_password`, `memberships[]` with `project_id`, `project_name`, `role`).
`GET /api/v1/ci/whoami` does the same for a CI token.

### Roles

| Role | May |
| --- | --- |
| admin (a user with `is_admin`, or the admin token) | everything |
| `viewer` of a project | see the project: repositories, findings, scans, KPIs, releases, events, problems; triage findings, set VEX decisions on vulnerabilities, mark problems fixed, dismiss and reopen them, keep personal e-mail subscriptions to the project |
| `maintainer` of a project | also change the project (name, owner, description, log services), its profile override and members, create and update repositories, generate pipelines (`POST /repositories/{id}/pipeline`), CI tokens, dependency holds, releases, project subscriptions |

Only admins manage users, instance-wide subscriptions, ingest tokens, settings, the global
profile, the audit log and schedules, and delete projects and repositories. Any user with a credential
of scope `write` may create a project and becomes its maintainer (admins do not become members).

A project a user is no member of does not exist for them: 404. A viewer asking for a maintainer's action
gets 403 `project_role_required`. Every list (projects, repositories by path, findings and their file
and rule groupings, events, package and CVE searches, subscriptions) contains only what the caller may
see.

### Actor

A client acting for a person sends `X-Leuchtfeuer-Actor: <name>` (printable, at most 200 characters).
The audit log and triage decisions record it next to the token's name; a personal token without the
header records its owner. It is informational: the credential decides what is allowed. The audit log's
token name is the token's name, the user name for a session and `admin` for the admin token.

### Errors

```json
{"detail": "The token is unknown, expired or revoked.", "code": "invalid_token"}
```

`detail` is an English message, `code` a stable machine code. Validation errors are 422 with
`"code": "validation_error"` and `detail` as a list of `{"loc": [...], "msg": "..."}`.

| Status | Typical codes |
| --- | --- |
| 400 | `invalid_body`, other request errors |
| 401 | `not_authenticated`, `invalid_token`, `invalid_credentials` (a wrong login) |
| 403 | `insufficient_scope`, `admin_required`, `project_role_required`, `password_change_required`, `csrf_failed` |
| 404 | `not_found` (also a project the caller is no member of) |
| 409 | conflicts, e.g. `exists`, `last_admin` (the last enabled admin can't be demoted, disabled or deleted), `password_managed_by_env`, `setting_managed_by_env`, a CI file that can't be merged into |
| 413 | `too_large` (CI uploads: 200 MB decompressed; OTLP: 5 MB, 20 MB decompressed) |
| 415 | `unsupported_media_type`, `unsupported_encoding` |
| 422 | `validation_error`, `weak_password`, `justification_required`, `invalid_expiry`, `invalid_status` |
| 429 | `rate_limited`, `account_locked` |

### Rate limits

Per web process: 10 login attempts a minute per client address (`POST /login`, `POST /api/v1/auth/login`,
`POST /api/v1/auth/token`, `POST /api/v1/auth/password`), 20 a minute per client address to
`POST /api/v1/auth/cli/token` and `POST /api/v1/auth/cli/device` together, 60 polls a minute per client
address to `POST /api/v1/auth/cli/device/token`, 120 requests a minute to `/api/v1/ci/*` per CI
token, 600 a minute to `/v1/logs` per ingest token. Exceeding them answers 429; retry later.

## Endpoint groups

| Group | Endpoints |
| --- | --- |
| Auth | `POST /auth/login`, `POST /auth/logout`, `POST /auth/password`, `POST /auth/token`, `POST /auth/cli/token`, `POST /auth/cli/device`, `POST /auth/cli/device/token`, `GET /whoami` |
| Tokens | your own: `GET/POST /tokens`, `DELETE /tokens/{id}`; admin: `GET/POST /admin/tokens` (personal for any `user_id`, default the caller, or `ingest`), `DELETE /admin/tokens/{id}`, `GET /admin/ingest/unknown-services` |
| Users and members | `GET/POST /admin/users`, `GET/PATCH/DELETE /admin/users/{id}`, `POST /admin/users/{id}/password`, `GET /projects/{id}/members`, `PUT/DELETE /projects/{id}/members/{user_id}` |
| Projects | `GET/POST /projects`, `GET/PATCH/DELETE /projects/{id}` (`services`: the OpenTelemetry service names), `GET /projects/{id}/kpis` (with `repositories[]`: `default_branch_scanned`, `last_default_branch_scan_at`), `GET /projects/{id}/kpis/{kpi}` |
| Repositories | `GET/POST /projects/{id}/repositories`, `GET /repositories?path=…&provider=…`, `GET/PATCH/DELETE /repositories/{id}`, `GET /repositories/{id}/breakdown`, `/refs`, `/scans` (filters `branch`, `commit`, `kind`), `/packages`, `/sbom`, `/vulnerabilities` |
| Onboarding | `POST /repositories/{id}/pipeline`, `GET/POST /repositories/{id}/ci-tokens`, `DELETE /ci-tokens/{id}` |
| Dependency holds | `GET/POST /repositories/{repo_id}/dependency-holds`, `PATCH/DELETE /dependency-holds/{hold_id}` |
| Scans | `GET /scans/{id}` (gate results and new findings), `GET /scans/{id}/sarif` (normalized SARIF) |
| Findings | `GET /findings` (filters: project, repository, scan, `branch` (with repository), kpi, category, tool, rule, file, route, severity, status, legacy, suppressed, `new_only`, label, `q`, `id_prefix`), `GET /findings/files`, `/findings/rules`, `GET /findings/{id}`, `/findings/{id}/triage-history`, `POST /findings/triage` |
| Events and problems | `GET /events`, `GET /events/{id}`, `GET /events/{id}/prompt`, `POST /events/{id}/state`, `GET /problems` (filters `project_id`, `repository_id`, `branch`, `commit`, `type`, `state`), `GET /problems/{id}`, `POST /problems/{id}/state`, `POST /problems/{id}/release-tokens`, `POST /problems/{id}/release` (the one-time `lfo_` token only) |
| Subscriptions | `GET/POST /subscriptions`, `GET/PATCH/DELETE /subscriptions/{id}` |
| Profiles | `GET/PUT /admin/profile`, `GET /admin/profile/versions`, `GET/PUT /projects/{id}/profile`, `GET /projects/{id}/profile/versions` |
| Releases and supply chain | `GET/POST /projects/{id}/releases`, `GET/PATCH/DELETE /releases/{id}`, images, SBOM download, packages, vulnerabilities, `GET/PATCH /vulnerabilities/{id}` (VEX), `GET /releases/{id}/diff`, `/releases/{id}/vex`, `GET /projects/{id}/vex`, `GET /search/packages`, `/search/cves` |
| Evidence | `GET /projects/{id}/evidence` (ZIP) |
| Administration | `GET/PATCH /settings` (instance settings), `GET/PUT /admin/settings/{area}` (`scanners`, `schedules`), `POST /admin/notifications/test-mail`, `POST /admin/schedules/{schedule}/run`, `GET /admin/audit`, `/admin/audit/facets`, `/admin/audit/export?format=csv\|json`, `GET /system/info`, `GET /catalog/tools` |
| CI | see below |
| Downloads (no auth) | `GET /downloads`, `/downloads/cli/{os}/{arch}`, `/downloads/cli/SHA256SUMS`, `/downloads/rules/opengrep.tar.gz` |

Paths in this table are relative to `/api/v1`. Outside it, without auth: `GET /install.sh` serves the CLI
installer (the repository's `install.sh`, `text/x-shellscript`): `curl -fsSL <server>/install.sh | sh -s --
--from <server>` installs the CLI build this server serves, checked against `/api/v1/downloads/cli/SHA256SUMS`.

### Integrating clients

A platform that runs Leuchtfeuer for its users (its own pages, its own fix automation) works with
`LEUCHTFEUER_ADMIN_TOKEN` and names the person it acts for in `X-Leuchtfeuer-Actor` (see [Actor](#actor)).
What it needs, by task (paths relative to `/api/v1`):

| Need | Endpoints |
| --- | --- |
| Project and repository | `POST /projects` (`name`, `services`: the OpenTelemetry service names whose error logs become `bug` events), `PATCH /projects/{id}`; `GET /repositories?path=<group/repo>&provider=gitlab` finds a repository, `POST /projects/{id}/repositories` (`path`, `provider`, `url`, `default_branch`) creates it (409 `exists` in the same project); `DELETE /repositories/{id}`, `DELETE /projects/{id}` |
| CI setup | `POST /repositories/{id}/ci-tokens` (the `lfci_` value once), `POST /repositories/{id}/pipeline` with `{"ci": "gitlab", "stack": {"languages": {...}}, "current": {...}, "config": "<.leuchtfeuer.yml>"}`: the merged `.gitlab-ci.yml`, the hook, the agent skill and `config` (see [Onboarding](#onboarding)); the client commits them and sets the CI variables `LEUCHTFEUER_URL` and `LEUCHTFEUER_TOKEN` and a daily pipeline schedule with `LEUCHTFEUER_TRIGGER=schedule` |
| Log ingest | `POST /admin/tokens` with `{"kind": "ingest"}` (an `lfi_` token for `POST /v1/logs`) |
| Notifications | `POST /subscriptions` (a `json` webhook with a secret, `project_id: null` for every project) |
| Problems | `GET /problems?repository_id=&branch=&commit=&type=&state=` (each problem as its latest event, paged), `GET /problems/{id}` (with the prompt), `POST /problems/{id}/state` |
| The gate of a commit | `GET /repositories/{id}/scans?commit=<sha>`: no item means no scan of that commit yet; the first item is the latest one, its `status` (`processing`, `done`, `error`) and `gate_status` (`passed`, `failed`; `not_evaluated` while processing). `GET /scans/{id}` adds `gate_results` (a failed `new_findings` gate lists the `fingerprints` it counted) and `new_findings` (`fingerprint`, `file`, `start_line`, `end_line`, `tool`, `rule_id`, `severity`, `message`, `url`, at most 500; `new_findings_total`) |
| Findings, KPIs, triage | `GET /findings?repository_id=` (the default branch; `branch=` the branch's latest scan; `new_only`, `legacy`), `GET /findings/{id}`, `POST /findings/triage`, `GET /projects/{id}/kpis`, `GET /repositories/{id}` (`kpis`, `last_scan`) |
| Supply chain | `GET /projects/{id}/releases`, `GET /releases/{id}`, `GET /release-images/{id}/packages`, `/sbom`, `/vulnerabilities`; for a repository's source SBOM `GET /repositories/{id}/packages`, `/sbom`, `/vulnerabilities`; `GET /vulnerabilities/{id}`, `PATCH /vulnerabilities/{id}` (VEX: `vex_status`, `justification`) |
| Dynamic tests | `GET /repositories/{id}/scans?kind=staging`, `GET /findings?repository_id=&category=dast` (with `route`), `GET /projects/{id}/kpis` (`staging`, `dynamic`); uploads: `POST /ci/dast` (see [Dynamic test results](#dynamic-test-results)) |

### Users and memberships

Admins manage users:

* `POST /api/v1/admin/users` with `{"username", "display_name", "email", "password", "is_admin"}`: the
  user must change the initial password at the first login.
* `PATCH /api/v1/admin/users/{id}` changes `display_name`, `email`, `is_admin` and `disabled`. Disabling
  ends the user's sessions; their tokens stop working while they are disabled.
* `POST /api/v1/admin/users/{id}/password` with `{"password"}` resets the password: the user must change
  it at the next login, every session ends and a lockout is lifted.
* `DELETE /api/v1/admin/users/{id}` deletes the user with their sessions, personal tokens and
  memberships; the audit log keeps the name.

The last enabled admin can't be demoted, disabled or deleted (409 `last_admin`). The password of the
bootstrap admin with `LEUCHTFEUER_ADMIN_PASSWORD` follows that variable: changing or resetting it
answers 409 `password_managed_by_env` (`password_from_env` in `UserOut`).

`GET /api/v1/projects/{id}/members` lists a project's members and roles (viewers may read it; admins
are not listed). `PUT /api/v1/projects/{id}/members/{user_id}` with `{"role": "viewer" | "maintainer"}`
adds a member or changes the role, `DELETE` removes one (the project's maintainers and admins).

### Instance settings

`GET /api/v1/settings` and `PATCH /api/v1/settings` (admins) hold the public URL, SMTP, the
notification cooldown and the image and download mirrors. Each one comes from, in this order:

1. its environment variable, when set and not empty: the environment manages it (`"source": "env"`),
   and a `PATCH` of that key answers 409 `setting_managed_by_env`;
2. the database (`"source": "database"`), set with `PATCH` or in the web UI;
3. the built-in default (`"source": "default"`).

| Key | Variable | Default |
| --- | --- | --- |
| `public_url` | `LEUCHTFEUER_PUBLIC_URL` | empty |
| `smtp_host` | `LEUCHTFEUER_SMTP_HOST` | empty (no e-mail) |
| `smtp_port` | `LEUCHTFEUER_SMTP_PORT` | `587` |
| `smtp_username` | `LEUCHTFEUER_SMTP_USERNAME` | empty |
| `smtp_password` | `LEUCHTFEUER_SMTP_PASSWORD` | empty |
| `smtp_from` | `LEUCHTFEUER_SMTP_FROM` | `leuchtfeuer@localhost` |
| `smtp_starttls` | `LEUCHTFEUER_SMTP_STARTTLS` | `true` |
| `notify_cooldown_hours` | `LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS` | `6` |
| `image_mirror` | `LEUCHTFEUER_IMAGE_MIRROR` | empty |
| `download_mirror` | `LEUCHTFEUER_DOWNLOAD_MIRROR` | empty |

`GET` returns each key as `{"value", "source", "env"}` (`env`: the variable's name), the SMTP password
only as `{"set", "source", "env"}`, plus `effective_public_url`. The SMTP password is write-only: stored
encrypted with `LEUCHTFEUER_SECRET_KEY`, never returned, `***` in the audit log. In `PATCH`, omitted
keys stay, `null` resets a key to its default and `""` clears a text or the SMTP password.

Without a public URL, links use the address of the request; the worker, which has no request, uses the
last address the web UI was used at. Without either, links are relative.

### Onboarding

`POST /api/v1/repositories/{id}/pipeline` (scope `write`) is what `leuchtfeuer init` calls:

```json
{"ci": "github", "stack": {"languages": {"python": 120}, "markers": ["pyproject.toml"]},
 "current": {"path": ".github/workflows/leuchtfeuer.yml", "content": "..."},
 "config": "version: 1\ndast:\n  target: https://staging.example.com\n"}
```

When a repository is registered (`POST /projects/{id}/repositories`, `RepositoryIn`), `path` may be a
pasted web or clone URL (`https://host/group/repo`, `ssh://git@host/group/repo.git`,
`git@host:group/repo.git`): the path and, when `url` is not given, the web URL are derived from it,
credentials dropped, and `github.com` or `gitlab.com` set `provider`; `url` is normalized the same way
(an `ssh://` address becomes its `https://` web URL). A path with spaces, `:` or `..` and a `url` that
can't be read as an http(s) address answer 422.

`current` and `config` (the repository's `.leuchtfeuer.yml`) are optional; a `dast.target` in `config` adds
the scheduled DAST job.

It answers `{"files": [{"path", "content"}], "warnings": [...], "config": "<.leuchtfeuer.yml>"}`. GitHub
gets a complete workflow, GitLab the merged `.gitlab-ci.yml`. `files` also holds the pre-commit hook
`.githooks/pre-commit` and the agent skill (`.claude/skills/leuchtfeuer/SKILL.md` and
`.agents/skills/leuchtfeuer/SKILL.md`, the same content), unless the profile's `developer_hooks` turn them
off. A current file that can't be merged into
answers 409 with the reason. The server only generates; the client writes and commits.

### Dependency holds

A dependency hold keeps a direct dependency of a repository back, with a reason (`leuchtfeuer deps hold`,
the repository page). Viewers list them, maintainers change them; each change is audited
(`dependency_hold.created`, `dependency_hold.updated`, `dependency_hold.deleted`, with before and after).

* `GET /api/v1/repositories/{repo_id}/dependency-holds`: every hold, expired ones too, by ecosystem and name.
* `POST /api/v1/repositories/{repo_id}/dependency-holds` with
  `{"ecosystem": "npm" | "pypi" | "go" | "docker", "name", "below", "reason", "expires_at"}` (`docker`: a
  base image as its `FROM` line names it, without the tag): creates the hold, or
  replaces `below`, `reason` and `expires_at` of the package's hold (keyed by ecosystem and name; `pypi`
  names are normalized per PEP 503). `reason` is required; `below` is an optional exclusive ceiling like
  `7`, `7.1` or `v1.2.3` (versions from it on are held; `null`: every newer version); `expires_at` is
  optional (a time without a zone is UTC) and must be in the future (422 `invalid_expiry`).
* `PATCH /api/v1/dependency-holds/{hold_id}` changes only the fields sent; `null` clears `below` or
  `expires_at`. `DELETE` removes the hold (204).

`DependencyHoldOut` adds `id`, `repository_id`, `active` (no expiry, or one in the future), `created_by`,
`created_at`, `updated_at` and what the last daily check saw of the package: `current`, `latest`,
`checked_at`. An expired hold no longer applies. An unknown hold or one of a repository the caller can't
see answers 404.

### CI contract

Used by the CLI with the repository's CI token:

| Endpoint | Purpose |
| --- | --- |
| `GET /ci/whoami` | token check: project and repository |
| `GET /ci/config` | the enabled tools and profile version, when `.leuchtfeuer.yml` does not decide; `dependency_holds`: the repository's active holds (`ecosystem`, `name`, `below`, `reason`, `expires_at`); `image_mirror`: the instance's image mirror (empty: none) |
| `GET /ci/pipeline?system=github\|gitlab` | the standard pipeline of the repository (`dast=true`: with the DAST job) |
| `POST /ci/scans` | normalized runs, JUnit, coverage, changed lines, test job results, optional source SBOM, and `inactive_tools` (`{tool: disabled \| no_files}`, tools the repository no longer uses: a default-branch scan closes their findings, see `fixed_reason` of a finding) (gzip allowed). `202 {scan_id, status, url, events, prompt}` |
| `GET /ci/scans/{id}` | poll until `done` or `error`: gate results, summary, new findings, raised events, the prompt of a failed gate |
| `POST /ci/sbom` | an image SBOM (CycloneDX or SPDX) for a release image |
| `POST /ci/vulnerabilities` | Grype JSON for an SBOM the server has (a scan's or a release image's): `cve_new` |
| `POST /ci/dependencies` | the outdated direct dependencies and base images in `packages` (empty: none; a base image has `ecosystem: "docker"`, `name`: the image, `current`/`latest`: tags, `manifest`: the Dockerfile) and those an active hold keeps back in `held` (`latest`: the newest release, regardless of the ceiling): `dependencies_outdated`, never for held packages. The server applies the holds as well (an outdated package whose `latest` an active hold covers counts as held, a held one without an active hold as outdated). `{outdated, held, events}` |
| `POST /ci/dast` | SARIF runs of a dynamic test of the staging target: `dast_findings` (see below) |
| `POST /ci/failures` | the failed jobs of a pipeline with masked log tails and the CI file: `pipeline_failed` |
| `POST /ci/pipeline-check` | the committed CI file and `.leuchtfeuer.yml` (daily) compared with the generated pipeline: `pipeline_standard` |
| `POST /ci/branches` | the branches that live (daily); findings only ended branches had become `branch_closed` |

### Dynamic test results

`POST /ci/dast` takes the results of any dynamic test of a staging target with the repository's CI token: the
scheduled `leuchtfeuer dast run`, or another tester such as a pen test under its own tool name:

```json
{"target_url": "https://staging.example.com", "branch": "main", "commit_sha": "4f2a9c1e8b7d",
 "modes": ["pentest"],
 "runs": [{"tool": "pentest", "category": "dast", "sarif": {"version": "2.1.0", "runs": [{
   "tool": {"driver": {"name": "pentest", "version": "1", "rules": [{"id": "idor", "name": "Insecure direct object reference"}]}},
   "invocations": [{"executionSuccessful": true}],
   "results": [{"ruleId": "idor", "level": "error",
     "message": {"text": "Orders of other users are readable. Evidence: GET /orders/7 as user 2 answered 200."},
     "locations": [{"logicalLocations": [{"kind": "resource", "name": "GET /orders/{id}"}]}],
     "partialFingerprints": {"leuchtfeuer/v1": "<sha256 of tool, rule and route>"},
     "properties": {"severity": "critical"}}]}]}}]}
```

* One SARIF run per entry, category `dast`. The title is the rule's `name`, the evidence goes into the
  message; the route (`<METHOD> <path template>`) is the logical location of kind `resource` (or the property
  `leuchtfeuer/route`), never a file. `properties.severity` (`critical` … `info`) wins over `level`.
* A stable `partialFingerprints["leuchtfeuer/v1"]` keeps a result the same finding across runs; without it
  the fingerprint is built from tool, rule and message, so a reworded message is a new finding.
* Recorded requests and responses must be masked: an `Authorization`, `Cookie`, `Set-Cookie` or
  `X-Api-Key` header with a value, or a JWT anywhere, is refused (422 `unmasked`).
* The upload is a staging scan (advisory, no gate). Each tool is compared with the previous scan of the same
  target that ran it: its new findings raise `dast_findings`, and only its own findings that are gone are
  fixed, so a pen test and the scheduled scanner don't affect each other's findings.

The upload job's command (`leuchtfeuer run --reports-dir .leuchtfeuer/reports`), the report names
`<tool>.<ext>` (one `<tool>.<n>.<ext>` per project of a monorepo) and the download paths are a contract with pipelines in the field: keep them stable.

## Events

`GET /api/v1/events` lists, by default, the latest event of every open problem, newest first. Filters:
`project_id`, `type` (repeatable), `state` (`open`; `fixed`, `triaged`, `dismissed`: problems in that
state; `closed`: fixed, triaged or dismissed ones; `all`), `since`, `id_prefix`. `GET /events/{id}` adds the `prompt` and the `deliveries` (subscription, `state`: `queued`,
`delivered`, `skipped` or `suppressed` by the repeat cooldown), `GET /events/{id}/prompt` returns the prompt as
`text/markdown`.

### Short ids

Prompts and handoffs show event and finding ids by their first 8 characters (`leuchtfeuer prompt 60146821`).
`GET /events?id_prefix=60146821&state=all` and `GET /findings?id_prefix=b102b7f0` (also with `project_id` or
`repository_id`) return every item whose id starts with the prefix: at least 6 hex digits, hyphens ignored, any
case, a full id too (fewer digits or other characters: 422). For findings the prefix searches every branch and
status unless `status` or `scan_id` narrow it. One item: the prefix is unique; several: ambiguous, ask for more
characters; none: unknown.

`POST /events/{id}/state` with `{"state": "fixed" | "dismissed" | "open", "reason": "..."}` changes the
state of the event's problem (audited, with the user as the actor). `fixed` means a fix is deployed
(bugs), `dismissed` (the web UI's Dismiss) says there is nothing to do: being seen again does not reopen
it, only a new item does (a new finding, vulnerability, package or failed job), so a dismissed `bug` never
comes back by itself. `open` takes it back. Viewers of the project may do it.

### Problem URLs

Every problem has one stable URL, `<public URL>/problems/<problem id>`: the problem's page in the web UI.
Events (`url` in `EventOut` and `EventDetail`) and every notification carry it. In the API,
`GET /api/v1/problems/{id}` returns the problem's latest event with its prompt (`EventDetail`), and
`POST /api/v1/problems/{id}/state` changes its state like `POST /events/{id}/state`. Both need a session
or a token of a viewer of the project.

**One-time release tokens.** `POST /api/v1/problems/{id}/release-tokens` (a viewer of the project, write
access; 409 `problem_closed` unless the problem is open) returns `{"token": "lfo_…", "problem_id", "expires_at",
"url"}` once: a token that can only mark this one problem fixed, works once and expires after 14 days. The
web UI's problem page creates one when its prompt, with *Add the release step* ticked, is copied, shared or
downloaded, and puts it into the prompt's *After the release* section (the stored prompt of the event,
notifications and `leuchtfeuer prompt` never carry one). The coding agent that releases the fix then calls
`POST /api/v1/problems/{id}/release` (`url`) with `Authorization: Bearer lfo_…` and an optional
`{"reason": "released 1.4.2"}` (at most 500 characters), or `leuchtfeuer event fixed <problem URL> --token lfo_…`.
It answers `{"problem_id", "state", "resolution"}`: an open problem becomes `fixed` (audited, by
`release token of <user>`); a closed one stays as it is. The token is used up either way. Every failure
(wrong, used, expired, another problem's token) is 401 `invalid_token`; the endpoint takes no other
credential, and an `lfo_` token is refused everywhere else. Only its SHA-256 is stored; the retention job
deletes release tokens 30 days after they expired, and the admin token list does not show them.

Event types: `gate_failed`, `findings_new`, `cve_new`, `dependencies_outdated`, `pipeline_failed`,
`pipeline_standard`, `dast_findings`, `bug`, `accepted_risk_expired`.

### The event payload

Notifications carry this object (webhook format `json`):

```json
{
  "id": "7d1e5a0c-3b8f-4d2a-9c61-2f0e8b7a4d13",
  "type": "gate_failed",
  "problem_id": "5a9c3e71-2d4b-4f86-a0e1-6b7c8d9e0f12",
  "project": {
    "id": "0b6f2c1e-8a47-4f3d-b5e2-9d1c7a6e3f80",
    "name": "shop",
    "repository": "acme/shop-api",
    "provider": "github",
    "web_url": "https://github.com/acme/shop-api"
  },
  "repository": {
    "id": "e2c4a6b8-1d3f-4a5c-8e7b-9f0a1b2c3d4e",
    "path": "acme/shop-api",
    "provider": "github",
    "web_url": "https://github.com/acme/shop-api"
  },
  "branch": "feature/login",
  "commit": "4f2a9c1e8b7d6a5f3e2c1b0a9f8e7d6c5b4a3f2e",
  "summary": "Quality gate failed on feature/login of acme/shop-api: 2 new findings",
  "details": {
    "scan_id": "c3a1…",
    "pipeline_url": "https://github.com/acme/shop-api/actions/runs/123",
    "gates": [{"id": "no_new_critical_high", "name": "No new Critical or High findings", "message": "2 new findings ≥ high"}],
    "findings": [{"tool": "bandit", "rule_id": "B602", "severity": "high", "file": "app/run.py", "start_line": 42, "message": "subprocess call with shell=True"}],
    "findings_total": 2
  },
  "prompt": "# Fix the failed quality gate\n\nProject **shop**, repository `acme/shop-api` (github, https://github.com/acme/shop-api), branch `feature/login`, commit `4f2a9c1e8b7d`.\n\n## What is wrong\n…",
  "handoff": "Quality gate failed on feature/login of acme/shop-api: 2 new findings\nWhere: `acme/shop-api` on `feature/login`: `app/run.py`\nRun `leuchtfeuer prompt 7d1e5a0c` in the repository for the details.",
  "url": "https://leuchtfeuer.example.com/problems/5a9c3e71-2d4b-4f86-a0e1-6b7c8d9e0f12",
  "created_at": "2026-12-13T04:12:09.512345+00:00"
}
```

* `repository` is the repository the event is about (`null` for events of the whole project, such as a
  `bug` from the logs); `project.repository`, `project.provider` and `project.web_url` repeat its path,
  provider and web URL. `problem_id`, `branch` and `commit` say which problem and where it was last seen.
* `summary` is one line, `handoff` three short lines, `prompt` the full Markdown text. None of them
  contains a secret value.
* `details` depends on the type (findings, packages and vulnerabilities, failed jobs with their
  diagnosis, the stack trace of a bug). Clients should not rely on more than the fields shown above.
* `url` is the problem's page (see [Problem URLs](#problem-urls)), the same for every event of the
  problem. It is built with the public URL setting (see [Instance settings](#instance-settings)).
* The API's `EventOut` has the same fields (without `prompt`, which `EventDetail` adds) plus `state`, `latest`, `occurrences`, `first_seen_at`, `last_seen_at` and
  `resolution`.
* A problem raised again (it came back, or has a new item) within the notification cooldown
  (`notify_cooldown_hours`, default 6) of a delivery of the same problem to the same subscription is not delivered there again. The event is
  stored and in the inbox as usual; its `deliveries` show `suppressed`. The first event of a problem always
  goes out.

### Webhook formats

| Format | Body | Headers |
| --- | --- | --- |
| `json` | the payload above, compact JSON with sorted keys | `Content-Type: application/json`, `X-Leuchtfeuer-Event`, `X-Leuchtfeuer-Signature` (with a secret) |
| `github-dispatch` | `{"event_type": "leuchtfeuer.<type>", "client_payload": {id, type, problem_id, project, repository, branch, commit, summary, prompt, url}}` (GitHub's limit of 10 keys; `handoff`, `details` and `created_at` are left out), prompt cut at 40,000 characters | as `json`, plus `Accept: application/vnd.github+json` and your `Authorization` header |
| `gitlab-trigger` | form: `token`, `ref`, `variables[LEUCHTFEUER_EVENT]`, `variables[LEUCHTFEUER_EVENT_ID]`, `variables[LEUCHTFEUER_PROMPT_URL]` (the prompt in the API), `variables[LEUCHTFEUER_PROBLEM_URL]` (the problem's page) | `X-Leuchtfeuer-Event` |

`X-Leuchtfeuer-Signature: sha256=<hex>` is the HMAC-SHA256 of the exact body with the subscription's
secret ([how to verify it](admin-guide.md#verifying-x-leuchtfeuer-signature)). Custom headers (at most
20) are sent as given, except the request's own framing headers and Leuchtfeuer's.

### Subscriptions

```json
{"project_id": null, "name": "home assistant", "kind": "webhook",
 "url": "http://192.168.1.20:8123/api/webhook/<id>", "format": "json",
 "secret": "…", "headers": {"Authorization": "Bearer …"}, "event_types": ["bug", "cve_new"], "enabled": true}
```

`kind: email` takes `email` instead of `url`. `secret` and `headers` are write-only: reads show
`secret_set` and `header_names`. In `PATCH`, omitted or `null` keeps them, `""` / `{}` clears them.
A project's subscriptions need its maintainer; `project_id: null` (every project) needs an admin
(403 `admin_required`).

**Personal subscriptions.** `{"kind": "email", "personal": true, "project_id": "…", "event_types": […]}`
(no `email`, `url`, `secret` or `headers`) subscribes the calling user by e-mail: any member of the project
may, viewers too (admins also for every project). The mails go to the e-mail address of the user record
as it is when a mail is sent, and stop while the user has no access to the project; a user without an
address gets 422 `email_required`. `SubscriptionOut` marks them with `personal: true` and `owner` (the
user name; `email` is the owner's current address, `null` for anyone but the owner and admins, and it never enters the audit log). Their owner sees and manages them (only `name`,
`event_types` and `enabled` change, otherwise 422 `personal_subscription`); maintainers and admins keep
seeing every subscription of their projects. `GET /subscriptions` returns the subscriptions of the
projects you maintain plus your own personal ones (admins: all).

## OTLP log ingest

`POST /v1/logs` with an ingest token, `Content-Type: application/json`, optionally
`Content-Encoding: gzip`. The body is an OTLP `ExportLogsServiceRequest`:

```json
{"resourceLogs": [{
  "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "shop/api"}}]},
  "scopeLogs": [{"logRecords": [{
    "timeUnixNano": "1765598400000000000",
    "severityNumber": 17, "severityText": "ERROR",
    "body": {"stringValue": "payment failed"},
    "attributes": [
      {"key": "exception.type", "value": {"stringValue": "ValueError"}},
      {"key": "exception.message", "value": {"stringValue": "amount must be positive"}},
      {"key": "exception.stacktrace", "value": {"stringValue": "Traceback (most recent call last):\n  File \"/app/shop/pay.py\", line 12, in charge\n    raise ValueError(...)\nValueError: amount must be positive"}}
    ]}]}]}]}
```

The answer follows the collector protocol: `{}`, or
`{"partialSuccess": {"rejectedLogRecords": n, "errorMessage": "No project lists these services: …"}}`.
Protobuf is refused with 415. What is kept and how errors are grouped: [admin guide](admin-guide.md#otlp-log-ingest).

## Health

`GET /api/health` returns `{"status": "ok", "version", "revision"}` (the commit the image was built
from). `GET /api/ready` checks the database and returns the migration, or 503.
