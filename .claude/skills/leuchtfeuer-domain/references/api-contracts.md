# API contracts

## Source of truth

* `contracts/openapi.json` is generated from the FastAPI backend (`make openapi`, i.e.
  `cd backend && uv run python -m app openapi`). Never edit it by hand. `make contracts-check` fails when the
  generated file differs from the committed one.
* `docs/api.md` explains conventions (auth, roles, settings), the CI contract, the event payload, webhook
  formats, problem URLs and OTLP in prose; keep it in sync when they change.
* `contracts/tool-catalog.json` (tools, categories, KPIs, packs, pinned versions, pipeline step templates
  `tools[].ci`, the pre-commit bundle, `catalog_version`), `contracts/leuchtfeuer-config.schema.json`
  (`.leuchtfeuer.yml`) and `contracts/githooks-pre-commit.sh` (the committed hook) are shared by the
  backend (`backend/app/data/`) and the CLI (`cli/internal/...`); `contracts/agent-skill.md` (the agent
  skill `init` writes) only by the backend. Embedded copies must be byte-identical; `make contracts-check`
  compares them.

## Conventions

* Everything under `/api/v1`; health `GET /api/health` (liveness, version, revision), `GET /api/ready`
  (database and migration); OTLP `POST /v1/logs`; the web UI's pages (`app/web/`, server-rendered Jinja2,
  not in the schema; `/static/` for its one stylesheet and script). Pages call the API's functions, so they
  follow its access rules and audit; their errors are HTML pages, the API's stay JSON; they send their own
  strict CSP (self only, no inline script or style) and `Cache-Control: no-store`.
* JSON, `snake_case`, timestamps ISO 8601 UTC, UUID ids.
* Pagination: `?page=1&page_size=50` (at most 200) ⇒ `{items, total, page, page_size}`.
* Errors: `{"detail": "<English message>", "code": "<machine code>"}` (`ApiError` in `core/errors.py`);
  validation errors 422 with `code: validation_error` and `detail` as a list of `{loc, msg}`.
* Auth (`auth/deps.py`): a session cookie `lf_session` (web UI; server-side, only its SHA-256 stored, 30 days
  after last use) or `Authorization: Bearer <token>`; with that header the cookie is ignored. Unsafe requests
  with the cookie need the session's CSRF token (header `X-CSRF-Token` or form field `csrf_token`) and a
  same-host `Origin` when one is sent (403 `csrf_failed`). Tokens: `lfp_…` acts as its owner, its scopes
  `read` (safe methods), `write` (every method), `admin` (admin endpoints, admin owners only) only narrow the
  owner's access; `LEUCHTFEUER_ADMIN_TOKEN` (optional, automation) acts as the bootstrap admin with every
  scope, recorded as `admin`; `lfci_…` only for `/api/v1/ci/*` of its repository; `lfi_…` only for
  `/v1/logs`; `lfo_…` (release token: one problem, single use, 14 days, issued by
  `POST /problems/{id}/release-tokens`) only for `POST /problems/{id}/release` of its problem, which takes no other
  credential. `X-Leuchtfeuer-Actor` names the person behind a client; it is recorded, never trusted for
  access. While a user must change the password, everything but `POST /auth/password`, the logouts and
  `GET /whoami` is 403 `password_change_required`.
* Browser login for the CLI (`services/cli_login.py`, pages `/cli/login` and `/cli/device`, table
  `cli_logins` with code hashes only): loopback with PKCE S256 (`redirect_uri` only `http://127.0.0.1:<port>/…`
  or `http://[::1]:<port>/…`; one-time code, 2 minutes, single use; `POST /auth/cli/token`) and device code
  (`POST /auth/cli/device`, poll `POST /auth/cli/device/token`: 400 `authorization_pending`, `slow_down`,
  `access_denied`, `expired_token`, `invalid_grant`). Both issue the same personal token as
  `POST /auth/token` (replacing an active one of the same name), audited with `via`.
* Access (`auth/access.py`): admins see and manage everything; per project `viewer` (see, triage, VEX, problem
  state) and `maintainer` (also the project, its members, repositories, pipeline generation, CI tokens,
  dependency holds, releases, project subscriptions). A project the user is no member of is 404, a viewer asking for a maintainer's action 403
  `project_role_required`; every list contains only what the caller may see.
* Instance settings (`/api/v1/settings`, `services/instance_settings.py`): a set environment variable wins
  (`source: env`, 409 `setting_managed_by_env` on change), else the database, else the default.
* Subscriptions: a project's need its maintainer, every project's an admin (403 `admin_required`); a
  **personal** one (`personal: true`, kind email without address) any member of the project: it mails the
  owner's own address (422 `email_required` without one), `SubscriptionOut` has `personal` and `owner`, and
  only its owner changes it (name, event types, enabled).
* Repositories (`RepositoryIn`): `path` may be a pasted web or clone URL (https, ssh, `git@host:…`); the
  server derives path and web URL, drops credentials, and `github.com` / `gitlab.com` set the provider
  (`schemas.split_repository_url`; `leuchtfeuer init --repo` sends it as given). Paths with spaces, `:` or
  `..` are 422.
* Secrets are write-only: subscriptions return `secret_set` and `header_names`; in `PATCH`, omitted or
  `null` keeps a secret, `""` / `{}` clears it. Token values are returned once, on creation.
* Rate limits per web process: 10 login attempts a minute per client address, 120 requests a minute per CI
  token on `/ci`, 600 per ingest token on `/v1/logs` (429 `rate_limited`); 5 failed logins in a row lock the
  account for 15 minutes (429 `account_locked`).

## CI contract (CLI ⇄ server)

1. `GET /api/v1/ci/whoami`: token check, project and repository.
2. `GET /api/v1/ci/config`: effective tools and `profile_version` when `.leuchtfeuer.yml` does not decide;
   `dependency_holds`: the repository's active dependency holds; `image_mirror`: the instance's image mirror.
3. `POST /api/v1/ci/scans`: normalized runs, JUnit, coverage, changed lines, test job results, optional
   source SBOM, trigger; body may be gzip-encoded; `202 {scan_id, status, url, events, prompt}`.
4. `GET /api/v1/ci/scans/{id}`: poll until `done`/`error`: gate results, summary, new findings, the raised
   events and the prompt of a failed gate. The CLI maps it to exit code 0/1 (2–5: errors, see
   `kpis-gates-profiles.md`), a GitLab Code Quality report,
   GitHub annotations and the job summary.
5. `POST /api/v1/ci/sbom`: image SBOMs for release images.
6. `POST /api/v1/ci/vulnerabilities`, `/ci/dependencies`, `/ci/pipeline-check`, `/ci/dast`: the daily checks
   (`leuchtfeuer daily`, `leuchtfeuer dast run`). `/ci/dependencies` takes `packages` (outdated) and `held`
   (kept back by an active hold) and answers `{outdated, held, events}`; base images of Dockerfile `FROM`
   lines come as ecosystem `docker` (name: the image as written, current/latest: tags, manifest: the
   Dockerfile; the CLI's `internal/baseimage` reads the registries, never the server). `/ci/dast` takes any
   dynamic tester's SARIF (category `dast`, e.g. tool `pentest`); each tool's baseline is the previous scan of
   the target that ran it.
7. `POST /api/v1/ci/failures`: a failed pipeline (`leuchtfeuer report-failure`).
8. `POST /api/v1/ci/branches`: the branches that live (findings only ended branches had become
   `branch_closed`, gate problems of ended branches are dismissed).
9. `GET /api/v1/ci/pipeline?system=gitlab|github`: the standard pipeline.

Onboarding is `POST /api/v1/repositories/{id}/pipeline` (scope `write`, `leuchtfeuer init`):
`{ci, stack, current}` ⇒ `{files, warnings, config}`; a CI file that can't be merged into is 409. The server
generates, the CLI writes, the team commits.

Integrating clients (a platform with the admin token and `X-Leuchtfeuer-Actor`) read problems with
`GET /problems?repository_id=&branch=&commit=&type=&state=` (each as its latest event), the verdict of a commit
with `GET /repositories/{id}/scans?commit=<sha>` (no item: not scanned yet) and `GET /scans/{id}` (`gate_results`
with the counted `fingerprints` of a `new_findings` gate, `new_findings` with file, line, rule and message),
findings of a branch with `GET /findings?repository_id=&branch=`, a repository's source SBOM with
`/repositories/{id}/packages`, `/sbom`, `/vulnerabilities`. `docs/api.md` ("Integrating clients") lists them.

Public, no auth: `GET /install.sh` (the repository's `install.sh`, a byte-identical copy in
`backend/app/data/install.sh` checked by `make contracts-check`; `curl -fsSL <server>/install.sh | sh -s --
--from <server>`), and under `/api/v1/downloads`: `GET /downloads` (index), `/downloads/cli/{os}/{arch}` (linux|darwin ×
amd64|arm64, built into the app image so the CLI matches the server), `/downloads/cli/SHA256SUMS`,
`/downloads/rules/opengrep.tar.gz` (vendored rules, deterministic tar.gz). Generated pipelines and
committed hooks depend on these paths: keep them stable. The committed hook takes Gitleaks from its
official release (the catalog's `release`: URL and sha256 per platform, pinned in the hook too).

The upload job's command `leuchtfeuer run --reports-dir .leuchtfeuer/reports`, the report names
`<tool>.<ext>` and `<tool>.version`, and `.leuchtfeuer/reports/daily/grype.json` are a contract between the
catalog step templates, the generated pipelines in repositories and the CLI importers.

Changing any of these is a breaking change for pipelines in the field: keep the old shape working for at
least one minor release.

## Notification contract

The event payload (`problems.payload`: `id`, `type`, `problem_id`, `project{id, name, repository, provider,
web_url}`, `repository{id, path, provider, web_url}` (null for project-wide events), `branch`, `commit`,
`summary`, `details`, `prompt`, `handoff`, `url` (the problem URL), `created_at`), the webhook formats
(`json`, `github-dispatch` with at most 10 `client_payload` keys (`webhooks.DISPATCH_KEYS`): `id`, `type`,
`problem_id`, `project`, `repository`, `branch`, `commit`, `summary`, `prompt`, `url`; `gitlab-trigger`
form fields `LEUCHTFEUER_EVENT`, `LEUCHTFEUER_EVENT_ID`, `LEUCHTFEUER_PROMPT_URL` (the API prompt URL),
`LEUCHTFEUER_PROBLEM_URL`) and the headers
`X-Leuchtfeuer-Signature: sha256=<hex>` (HMAC-SHA256 of the exact body) and `X-Leuchtfeuer-Event` are a
contract with receivers (Home Assistant automations, workflows). Add fields, never rename or remove them.
The `json` body is compact JSON with sorted keys (`webhooks.body_of`), and the signature covers exactly
those bytes.
