# AGENTS.md

Instructions for coding agents working on this repository (Claude Code reads this through `CLAUDE.md`).

## Architecture in brief

Leuchtfeuer is a self-hosted code quality and security service with an HTTP API and a Go CLI.

* **Generated CI pipelines** (GitHub Actions, GitLab CI) run every scanner of `contracts/tool-catalog.json`
  in its public image at a pinned version. The last job downloads the **Go CLI** (`cli/`) from the server
  and runs `leuchtfeuer run`: Gitleaks, import, normalization to SARIF, upload, gate. The scheduled
  pipeline adds `leuchtfeuer daily` (Grype on the SBOM, outdated dependencies, DAST); a failed pipeline
  runs `leuchtfeuer report-failure`.
* **The server** (`backend/`, FastAPI, one image running as `web` and `worker`, PostgreSQL only) tracks
  findings, grades five KPIs A to E, evaluates gates and turns problems into events with a fix prompt,
  a handoff and a problem URL (`services/problems.py`, `services/sources.py`, `services/prompts.py`). The
  worker delivers events as webhooks (`json`, `github-dispatch`, `gitlab-trigger`) or email, refreshes
  KPI snapshots and runs retention and risk expiry. `POST /v1/logs` (OTLP/HTTP JSON) turns new error
  patterns into `bug` events; `leuchtfeuer logs arcane` relays a Docker host's container logs.
* **Auth: users and tokens** (`auth/deps.py`, `auth/access.py`, `services/users.py`): users with Argon2id
  passwords and server-side sessions (cookie `lf_session`, CSRF token) for the web UI; personal `lfp_`
  tokens that act as their user (scopes read, write, admin only narrow its access), CI tokens `lfci_`,
  ingest tokens `lfi_`, the optional `LEUCHTFEUER_ADMIN_TOKEN` for automation (acts as the bootstrap admin),
  the optional `X-Leuchtfeuer-Actor` header. Roles: admin, and per project `viewer` or `maintainer`;
  projects a user is no member of answer 404.
* **Web UI** (`app/web/`): server-rendered Jinja2 pages (templates and the one stylesheet and script in
  `app/web/templates/`, `app/web/static/`, no build step, nothing from other hosts, strict CSP without inline
  code). Pages call the API's functions, so access, validation and audit stay in one place; form posts carry
  the CSRF token and answer with a redirect and a flash message.
* **Instance settings** (`services/instance_settings.py`: public URL, SMTP, cooldown, mirrors) live in the
  database and are edited in the UI or `/api/v1/settings`; a set environment variable wins and makes the
  setting read-only.
* People and agents use the CLI (`status`, `findings`, `triage`, `inbox`, `prompt`, `event`) or the API.

See `README.md` and `docs/`.

## Skills: always apply

Committed in `.claude/skills/` and `.agents/skills/` (identical copies). Load the matching ones before
you change code:

| Area | Skills |
| --- | --- |
| Everything (domain rules, contracts) | `leuchtfeuer-domain` (source: `skills/leuchtfeuer-domain/`) |
| `backend/` (FastAPI) | `fastapi` |
| `cli/`, Go code (cobra) | `golang-cli`, `golang-spf13-cobra`, `golang-security`, `golang-testing`, `golang-error-handling`, `golang-code-style`, `golang-lint`, `golang-project-layout`, `golang-concurrency`, `golang-context`, `golang-naming`, `golang-safety`, `golang-modernize` |

Update: `npx skills update` (Go skills; lock file `skills-lock.json`), `uvx library-skills --claude --copy`
from a synced backend venv (FastAPI), `make skills-sync` after editing the domain skill.

## Commands

`make help` lists every target; `make check` runs what CI runs before building images.

| Area | Commands |
| --- | --- |
| backend | `make backend-install` (`uv sync --frozen`), `make test-db` (throwaway PostgreSQL 17), `make backend-test` (pytest in parallel, `TEST_DATABASE_URL`), `make backend-lint`, `make backend-format`, `make backend-run` |
| cli | `make cli-build`, `make cli-test`, `make cli-lint` (gofmt, go vet); `make -C cli smoke` runs the CLI offline against a fixture repository; `make install-test` checks `install.sh` (shellcheck, tests against fake releases) |
| contracts | `make openapi` (regenerate `contracts/openapi.json`), `make contracts-check` (OpenAPI diff and contract copies) |
| deploy | `make helm-lint`, `make compose-config`, `make arcane-test` |
| images | `make image-app`, `make image-cli`, `make image-dast` (context: repo root), `make dockerfile-lint` |
| skills | `make skills-sync`, `make skills-check` |

## Checks before every commit

The committed hook `.githooks/pre-commit` runs `leuchtfeuer precommit` on the staged changes (Gitleaks on
the staged diff plus the fast linters of the catalog's pre-commit bundle; only findings on changed lines
block). Claude Code sessions activate it through `.claude/settings.json`; elsewhere activate it once per
clone: `sh .githooks/pre-commit install`.

* Never bypass it (`git commit --no-verify`) and never commit a secret, not even a test value that looks
  real: use obvious fakes or build them at runtime.
* Fix a finding, or suppress it on (or above) the line with a reason:
  `leuchtfeuer:ignore <tool>:<rule> <reason>`. `leuchtfeuer precommit -v` shows details.
* `.githooks/pre-commit` is generated from `contracts/githooks-pre-commit.sh` (`leuchtfeuer hook init`);
  change the contract, not the copy.

## Conventions

* **Pin versions exactly**: dependencies, tools and their pipeline images (`contracts/tool-catalog.json`),
  images by digest, GitHub Actions by commit SHA. No ranges, no `latest`. Renovate updates them.
* **OpenAPI is the source of truth**: change the backend, run `make openapi`, commit
  `contracts/openapi.json`, then adapt the CLI. Never hand-edit the generated file.
* **Contract copies**: files in `contracts/` are copied byte-identically into the apps that embed them
  (`backend/app/data/`, `cli/internal/...`); `make contracts-check` compares them.
* **Never store, log or send secrets**: finding values, tokens, passwords, webhook secrets and headers.
  Secret findings are masked in the CLI and hashed; messages, log lines and stack traces pass
  `core/masking.py`; stored credentials (webhook secrets and headers, the SMTP password) are encrypted
  with `LEUCHTFEUER_SECRET_KEY` and write-only in the API; tokens and session cookies are stored as
  SHA-256 hashes, passwords as Argon2id hashes.
* **Gates judge only new findings**: against the baseline, never legacy, suppressed or triaged ones.
* **Fingerprints and normalization** follow `skills/leuchtfeuer-domain/`. Changing the fingerprint
  algorithm needs a new versioned key and a data migration.
* **Everything that changes state is audited** (`services/audit.py`: token name or user name, actor,
  before/after, no secrets).
* **The server never calls git hosts, registries or AI models.** Every check runs in the project's CI;
  the server only stores, judges and notifies (webhooks and SMTP are its only outbound connections).
  Work that needs a git host or a registry belongs in the CLI.
* **Prompts are plain templates** (`services/prompts.py`): one function per event type, English, built
  from the problem's details, masked, naming the CLI's exact commands. No model generates them.
* **Problems raise events only for news**: a new problem, one that came back, or a new item. Every event
  type has a key, a source and a rule that closes it (`services/sources.py`); keep that table in sync.
* Schema changes go through an Alembic migration; never edit one that has shipped.
* Containers run as non-root with a read-only root filesystem; the runtime image has no shell, so probes
  and entrypoints use exec form.
* **Keep docs in sync** in the same change: `README.md`, `docs/user-guide.md`, `docs/admin-guide.md`,
  `docs/api.md`, `docs/home-lab.md`, the deploy READMEs, CLI `--help` texts and the domain skill.
  Commands, endpoints and environment variables named in docs must exist exactly.
* Do not commit secrets, `.env` files or generated build output.
