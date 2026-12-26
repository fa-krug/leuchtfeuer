# Leuchtfeuer

**Self-hosted code quality and security service with an API and a CLI.**

Leuchtfeuer ("beacon light") runs proven open-source scanners in your CI pipelines (GitHub Actions or
GitLab CI), tracks every finding across commits, grades each project from A to E on five KPIs
(security, reliability, maintainability, coverage, supply chain) and fails a pipeline only on problems
the change introduces. Every problem becomes an **event with a ready fix prompt** that goes to a
webhook, an email address or the inbox, so you or your coding agent can fix it right away.

## Getting started

From nothing to the first graded pipeline; each step links to the details.

1. **Deploy the server** on a Linux host with Docker ([details](#run-the-server)):

   ```bash
   git clone https://github.com/fa-krug/leuchtfeuer.git && cd leuchtfeuer/deploy/compose
   sh init-env.sh && docker compose up -d     # .env with generated secrets, then db, web and worker
   ```

2. **Log in and set your password**: open `http://<host>:8080`, log in as `admin` / `admin` and choose a
   new password. Do this before the server is reachable from the internet (or set
   `LEUCHTFEUER_ADMIN_PASSWORD` in `.env` first), then put a reverse proxy with TLS in front
   ([details](#first-login-and-tls)).
3. **Add a project and a repository**: in the web UI, follow the admin checklist on the overview: "Add a
   project", then "Add a repository" (paste the repository's URL). It shows the CI token, the secret and
   variable to set with `gh` or `glab`, and the files to commit ([details](#onboard-a-repository)).
4. **Push**: set the secret and the variable, commit the files and push. The pipeline runs the scanners
   and uploads their results. The first one marks everything already there as legacy: counted in the grades,
   never failing a pipeline. From then on only what a change introduces fails it.
5. **See the results**: the overview shows the project's grades A to E, the gate and the open problems;
   each problem has a page with a fix prompt ([details](#web-ui)).
6. **Get notified and use the CLI**: add an e-mail or webhook subscription under the project's Settings
   tab (members subscribe themselves on their profile page; [details](#notifications)), and install the
   CLI from your server, as the profile page shows ([details](#install-the-cli)):

   ```bash
   curl -fsSL https://<your server>/install.sh | sh -s -- --from https://<your server>
   leuchtfeuer login --url https://<your server> && leuchtfeuer inbox
   ```

## How it works

```mermaid
flowchart LR
  subgraph CI["CI pipeline (GitHub Actions / GitLab CI)"]
    STEPS["scanner jobs<br/>one public image each, pinned"]
    CLI["leuchtfeuer job<br/>CLI: Gitleaks, normalize, upload,<br/>gate, daily checks, failure report"]
    STEPS -- "raw reports" --> CLI
  end
  APPS["running applications<br/>OpenTelemetry, Arcane log relay"]
  subgraph LF["Leuchtfeuer"]
    WEB["web<br/>API, OTLP /v1/logs,<br/>login, CLI downloads"]
    WORKER["worker<br/>deliveries, KPI snapshots,<br/>retention, expired risks"]
  end
  DB[("PostgreSQL")]
  HOOK["webhook<br/>json, github-dispatch,<br/>gitlab-trigger"]
  MAIL["email"]
  DEV(["people and their agents<br/>leuchtfeuer status, inbox, prompt"])

  CLI -- "SARIF, JUnit, coverage, SBOM,<br/>vulnerabilities, dependencies, DAST" --> WEB
  WEB -. "CLI download" .-> CLI
  APPS -- "OTLP/HTTP JSON logs" --> WEB
  WEB <--> DB
  WORKER <--> DB
  WORKER --> HOOK
  WORKER --> MAIL
  DEV <--> WEB
```

`leuchtfeuer init` writes the pipeline into your repository. Every scanner runs as its own job. The
last job downloads the CLI from your server, scans for secrets, uploads the reports and enforces the
quality gate. The server turns what it receives into findings, grades and events. It never talks to a
git host, a registry or an AI model: every check runs in your CI.

## Features

Terms like baseline, legacy, profile and handoff are explained in the
[Concepts](docs/user-guide.md#concepts) table of the user guide.

* **Scanners in your CI**, each in its vendor's public image at a pinned version.
* **Focus on changed code**: a change is compared with its baseline, the scan of the merge base on the
  target branch. Findings that existed at onboarding are legacy: they count in the grades and never block.
* **Daily checks**: vulnerabilities in the SBOM (software bill of materials, the packages a build
  contains), outdated dependencies, a dynamic test (DAST: attacks against a running staging deployment),
  drift of the CI file.
* **Fix prompts**: each event carries a summary, a Markdown prompt (what is wrong, where, how to
  verify), a short handoff (the few lines to pass to a person or an agent) and a stable link to the
  problem.
* **Secrets stay secret**: masked in CI before upload, only a hash is stored. A pre-commit hook stops
  secrets before the commit.
* **Errors from production**: an OTLP/HTTP log endpoint groups error logs into patterns and raises a
  `bug` event for each one it has not seen before (a plain error line without a stack trace once it
  occurred 3 times within 24 hours).
* **Reproducible**: normalized SARIF 2.1.0 with a hash per scan, tool versions and the version of the
  profile (the server's measurement rules) recorded.
* **Simple to run**: one application image (web and worker) and PostgreSQL, with Docker Compose,
  Arcane or Helm.

## Run the server

Docker Compose on one Linux host (amd64 or arm64; 1 vCPU, 1 GB RAM and 10 GB disk to start with):

```bash
git clone https://github.com/fa-krug/leuchtfeuer.git && cd leuchtfeuer/deploy/compose
sh init-env.sh          # writes .env (mode 600) with generated secrets; never overwrites one
docker compose up -d
curl -fsS localhost:8080/api/ready
```

`init-env.sh` (or `make compose-env` from the repository root) copies `.env.example` to `.env` and fills in
the two required secrets. To write `.env` yourself, `cp .env.example .env` and replace each `change-me`:

| Variable | Value |
| --- | --- |
| `POSTGRES_PASSWORD` | `openssl rand -hex 32`; the compose file builds `DATABASE_URL` from it. Never start with the placeholder |
| `LEUCHTFEUER_SECRET_KEY` | `openssl rand -hex 32`; encrypts stored secrets, back it up with the database. The server refuses to start with the placeholder |
| `LEUCHTFEUER_ADMIN_PASSWORD` | optional: the bootstrap admin's password instead of `admin` / `admin` |
| `LEUCHTFEUER_PUBLIC_URL` | optional, your server's address; problem links point here. Unset, you set it in the web UI |
| `LEUCHTFEUER_ADMIN_TOKEN` | optional, `openssl rand -hex 32`: an API token for automation that acts as the bootstrap admin |

The public URL, SMTP for email, the notification cooldown and the mirrors of generated pipelines are
instance settings that admins edit in the web UI or the API; their variables (`LEUCHTFEUER_SMTP_*` and
others) are an alternative that makes the setting read-only in the UI.

### First login and TLS

The bootstrap admin is `admin` with the password `admin` (or `LEUCHTFEUER_ADMIN_USERNAME` and
`LEUCHTFEUER_ADMIN_PASSWORD` from `.env`). Log in at `http://<host>:8080` **before** you make the server
reachable from the internet: the first login asks for a new password, and until then anyone who reaches
the server could set it. On a host with a public address port 8080 is reachable from the internet too:
set `LEUCHTFEUER_ADMIN_PASSWORD` in `.env` before the first start, or bind the port to localhost
(`LEUCHTFEUER_HTTP_PORT=127.0.0.1:8080`) and log in through an SSH tunnel
(`ssh -L 8080:127.0.0.1:8080 <host>`).

Then put a reverse proxy with TLS in front that allows request bodies of at least 50 MB, and set the
public URL (Admin, Settings in the web UI). Create a user for every person (Admin, Users) and a token for
every agent, so every change records who made it.

Details: [Docker Compose](deploy/compose/README.md) (TLS, backup, upgrades, pinned images),
[Arcane](deploy/arcane/README.md), [Helm chart](deploy/helm/leuchtfeuer/README.md) for Kubernetes and
OpenShift, and the [admin guide](docs/admin-guide.md) (environment, users and roles, tokens, settings,
profiles, email).

## Install the CLI

The installer picks your platform (Linux, macOS; Windows in Git Bash), checks every download against
its sha256 and installs `leuchtfeuer` with its alias `lfr` to `~/.local/bin`. Use one of:

```bash
# from your own server, so the CLI matches its version (Linux and macOS); the server serves the script too
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com
sh install.sh --from https://leuchtfeuer.example.com    # in a clone

# from the latest GitHub release
curl -fsSL https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/install.sh | sh

# while the repository is private (with gh logged in, it downloads with gh)
gh api -H "Accept: application/vnd.github.raw" repos/fa-krug/leuchtfeuer/contents/install.sh | sh
```

Options: `LEUCHTFEUER_VERSION=v0.1.0` (or `--version`) pins a release, `LEUCHTFEUER_INSTALL_DIR` (or
`--dir`) changes the directory. `leuchtfeuer update` updates the CLI to the version its server runs
(commands run in a terminal say when there is a newer one). It ends with the next step,
`leuchtfeuer login --url <server>`.

Then log this machine in and check the setup:

```bash
leuchtfeuer login --url https://leuchtfeuer.example.com
leuchtfeuer doctor        # the settings, the server, the token and the local scanners
```

`login` opens the server's login page in your browser: log in (the first login asks for a new password)
and allow the CLI. Without a browser on this machine (an SSH session) it shows a code to allow from any
device (`--device`). It saves a personal token named `cli@<host>` that acts as you, with the URL, to
`~/.config/leuchtfeuer/config.toml` (readable by you only); `leuchtfeuer logout` revokes it.
`LEUCHTFEUER_URL` and `LEUCHTFEUER_TOKEN` in the environment win over the file.

You need a user and a membership in your projects (`viewer` to look, triage and close problems,
`maintainer` to onboard repositories), both from your admin. Give each coding agent its own token, acting
as you: `leuchtfeuer token create --name claude --scope write`.

For scripts and automation without a browser: `leuchtfeuer login --username <name> --password-stdin`
reads the password from standard input, `--token-stdin` saves a token you already have, and
`POST /api/v1/auth/token` returns a token for a user name and password
([API reference](docs/api.md#authentication)).

## Web UI

The server's address opens the web UI (server-rendered, served by the app itself, nothing from other
hosts; light and dark, usable on a phone):

* **Overview**: your projects with their grades A to E, the last gate and the open problems; for admins
  a first-run checklist until every step is done or an admin finishes the setup.
* **Projects**: an Overview tab with KPIs, repositories, the newest open problems and the new findings
  by severity; a Problems tab; a Findings tab (search, filters, links to the code on GitHub or GitLab)
  with triage (false positive, won't fix, accepted risk until a date, reopen); and a Settings tab with
  members, log services, subscriptions and gates.
* **Add a repository**: registers an existing GitHub or GitLab repository (paste its URL) and shows
  everything its CI needs, with Copy and Download: the CI token (once), the secret and variable to set
  with the exact `gh` or `glab` commands, the generated CI file, `.leuchtfeuer.yml`, the pre-commit hook
  and, for GitLab, the daily schedule. It warns when the server address CI would get looks unreachable.
  Leuchtfeuer never connects to the git host.
* **Problem pages** (`/problems/<id>`, the link in every notification): handoff and prompt with Copy and
  Share, Fixed, Dismiss and Reopen.
* **Inbox** (open, closed, fixed, dismissed, triaged; several at once), **profile** (password, your
  tokens, your e-mail notifications, the CLI install command) and, for admins, users, notifications,
  tokens and the instance settings. Times show in your local time.

## Onboard a repository

In a clone of the repository, with a token of scope `write`:

```bash
leuchtfeuer init                                    # project = the repository's name
leuchtfeuer init --project shop --services 'shop/*' # name the project and its log services
```

`init` detects the stack, registers the repository and its project on the server and writes:

* **GitHub**: `.github/workflows/leuchtfeuer.yml` with a daily schedule. It stores the repository's CI
  token as the secret `LEUCHTFEUER_TOKEN` and the variable `LEUCHTFEUER_URL` with `gh`.
* **GitLab**: the Leuchtfeuer stage and jobs merged into your `.gitlab-ci.yml` (your jobs stay). It
  stores the masked variables with `glab` and creates the daily pipeline schedule with your
  `GITLAB_TOKEN` (scope `api`). Set the CI/CD variable `LEUCHTFEUER_GITLAB_TOKEN` (scope `read_api`) too, so
  failed-pipeline reports include the job logs ([GitLab tokens](docs/user-guide.md#gitlab-tokens)).
* **Both**: `.leuchtfeuer.yml` (what to scan, where the reports are), the pre-commit hook
  `.githooks/pre-commit` and an agent skill for coding agents (`.claude/skills/leuchtfeuer/SKILL.md`
  and `.agents/skills/leuchtfeuer/SKILL.md`): how to read findings, fix problems and suppress with a
  reason, using the CLI.

Without `gh` or `glab` it prints the commands. It never commits: review the files, then commit and
push them. Without a clone at hand, the web UI's "Add a repository" shows the same files and commands.
The first pipeline marks everything already there as legacy. Each developer activates the hook once per
clone with `sh .githooks/pre-commit install`.

## Use it

### Status, findings and triage

```bash
leuchtfeuer status                          # every project: five grades, last gate, open problems
leuchtfeuer status --project shop           # one project with its open problems and latest scans
leuchtfeuer findings --project shop --new   # only findings that appeared in their latest scan
leuchtfeuer triage <finding-id> --false-positive --reason "test fixture"
```

Every command prints JSON with `--json`. Exit codes: 0 success, 1 gate or check failed, 2 usage or other
error, 3 not logged in or not allowed, 4 not found, 5 server unreachable or timed out (with `--json`, errors
are one JSON line on stderr). `--timeout` (or `LEUCHTFEUER_TIMEOUT`) changes the 30-second limit per request.

### Inbox and fix prompts

```bash
leuchtfeuer inbox                           # the open problems with their handoff
leuchtfeuer prompt <id>                     # the full fix prompt (Markdown); event or problem id, or its URL
leuchtfeuer prompt <id> | claude            # hand it to a coding agent
leuchtfeuer event fixed <id> --reason "fixed in 1.4.2"   # close a problem no scan re-checks
leuchtfeuer event fixed <problem URL> --token lfo_…      # the same without a login: the one-time token from the web UI's prompt
leuchtfeuer inbox --state closed            # fixed, triaged or dismissed problems
```

A problem closes by itself when a later pipeline shows it fixed. Event types:

| Event | Raised when |
| --- | --- |
| `gate_failed` | a pipeline's quality gate fails |
| `findings_new` | the scheduled scan of the default branch finds something |
| `cve_new` | the daily SBOM check finds a vulnerability |
| `dependencies_outdated` | the daily check finds outdated direct dependencies |
| `pipeline_failed` | a pipeline fails for another reason (diagnosis from the job logs) |
| `pipeline_standard` | the CI file drifts from what Leuchtfeuer generates |
| `dast_findings` | the daily DAST run of the staging target finds something |
| `bug` | an unseen error pattern arrives at the log endpoint |
| `accepted_risk_expired` | an accepted risk passed its date |

### Notifications

```bash
# maintainers: one project's events
leuchtfeuer subscribe webhook --project shop --url https://hooks.example.com/leuchtfeuer --secret - --events gate_failed,cve_new,bug
leuchtfeuer subscribe email team@example.com --project shop
# every member, viewers too: e-mails to your own address (also on your profile page)
leuchtfeuer subscribe email --me --project shop
# admins only: every project (without --project; others get 403 admin_required)
leuchtfeuer subscribe webhook --url https://hooks.example.com/leuchtfeuer --secret - --events gate_failed,cve_new,bug
```

Webhooks are signed with `X-Leuchtfeuer-Signature` when a secret is set, and come as plain JSON, as a
GitHub `repository_dispatch` (`--format github-dispatch`) or as a GitLab pipeline trigger
(`--format gitlab-trigger`) to start your own fix workflow. Email needs the SMTP settings. Each
notification carries the problem's URL (`<public URL>/problems/<id>`): one stable link per problem, to
its page in the web UI. A problem raised again within 6 hours is not sent again to the same subscription
(the notification cooldown setting).

### Daily checks

The scheduled pipeline (between 02:00 and 05:59 UTC) runs the scan and then `leuchtfeuer daily`:
Grype on the SBOM (`cve_new`), outdated dependencies in `package-lock.json`, `uv.lock` and `go.mod`
(`dependencies_outdated`), the CI file against what Leuchtfeuer generates (`pipeline_standard`) and,
when `.leuchtfeuer.yml` names a `dast.target`, ZAP, Nuclei and authentication checks against that
staging deployment (`dast_findings`). On GitHub, "Run workflow" starts the same checks at any time.

A dependency that cannot be upgraded yet is held back on the server, with a reason, by a maintainer:
`leuchtfeuer deps hold npm:typescript --below 7 --reason "typescript-eslint does not support TypeScript 7 yet"`
(`deps holds` lists them, `deps unhold` removes one; also on the repository page). Held packages are listed
apart and raise no `dependencies_outdated` event until the hold expires.

### Logs from production

Send error logs as OTLP/HTTP JSON to `https://leuchtfeuer.example.com/v1/logs` with an ingest token
(`leuchtfeuer token create --kind ingest --name <name>`), and map each `service.name` to a project with
`leuchtfeuer project services shop --add 'shop/*'`. On a Docker host managed by
[Arcane](https://getarcane.app), `leuchtfeuer logs arcane` (the optional `logs` service of the compose
files) relays the containers' errors. See the [admin guide](docs/admin-guide.md#otlp-log-ingest).

The [home lab guide](docs/home-lab.md) shows the whole loop: daily check, Home Assistant, phone
notification, Claude fixes it, CI closes it.

## Documentation

* [User guide](docs/user-guide.md): onboarding, pipeline and gate, findings and triage, inbox and
  prompts, KPIs, pre-commit hook, `.leuchtfeuer.yml` reference
* [Admin guide](docs/admin-guide.md): running it, environment and settings, users and roles, tokens,
  profiles, subscriptions and
  webhook signatures, email, OTLP ingest, the Arcane log relay, backups, upgrades
* [HTTP API](docs/api.md), also served at `/api/docs`
* [Home lab](docs/home-lab.md): Arcane, Traefik, GitHub, Home Assistant and Claude end to end
* [ISO 9001 / 27001 evidence](docs/iso-evidence.md)
* [Contributing](CONTRIBUTING.md): development setup, tests, releases
* [Security policy](SECURITY.md)

## License

All rights reserved: the source is visible, but nobody may use, copy, change or distribute it without
written permission ([LICENSE](LICENSE)). The scanners run from their vendors' images and keep their own
licenses (see `contracts/tool-catalog.json`). The Opengrep starter rules are under the same terms
(`rules/opengrep/LICENSE`).
