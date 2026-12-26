# Leuchtfeuer CLI

`leuchtfeuer` (short alias `lfr`) is the client of Leuchtfeuer. In CI it collects the results of the
pinned scanners of the tool catalog, normalizes their SARIF reproducibly, uploads it with commit
metadata, runs the scheduled checks (vulnerabilities, outdated dependencies, the dynamic test of a
staging target) and reports failed pipelines. For people and their coding agents it reads grades,
findings and open problems with their fix prompts, triages, and manages projects, tokens,
notifications and the log relay. State and policy (quality gates, severities, baselines, events)
live on the server; the CLI turns the server's verdict into an exit code, a GitLab Code Quality
report, GitHub annotations and the fix prompt of a failed gate.

**In CI** the pipeline that `leuchtfeuer init` writes runs the tools in their public images at the versions
pinned in `contracts/tool-catalog.json` (`tools[].ci`: `image` and `script`), one job per image
(tools sharing an image, `ci.job`, share that job: installs in turn, scans in parallel); each tool
writes its raw report to `.leuchtfeuer/reports/<tool>.<ext>` (`$LF_REPORTS`) and the output of its
`ci.version` command to `.leuchtfeuer/reports/<tool>.version`. The final `leuchtfeuer` job runs in
the Gitleaks image (`pipeline.upload_image`), downloads this CLI from the server and runs
`leuchtfeuer run --reports-dir .leuchtfeuer/reports --trigger <push|merge_request|schedule>`; the
scheduled pipeline then runs `leuchtfeuer daily`, a DAST job runs `leuchtfeuer dast run` when
`.leuchtfeuer.yml` has `dast.target`, and a last job runs `leuchtfeuer report-failure` when the
pipeline failed:

```sh
# linux/amd64 or linux/arm64, as the runner; the generated job retries this for ~100 s
wget -q -O .leuchtfeuer/bin/leuchtfeuer "$LEUCHTFEUER_URL/api/v1/downloads/cli/linux/amd64"
chmod 0755 .leuchtfeuer/bin/leuchtfeuer
.leuchtfeuer/bin/leuchtfeuer run --reports-dir .leuchtfeuer/reports
```

It runs Gitleaks itself (raw secrets never leave that job), imports the other reports through the
same converters it uses for local runs, checks every tool's version against the catalog,
normalizes, fingerprints, uploads and enforces the gate.
The server serves CLI builds for linux/darwin × amd64/arm64 from the application image, so the CLI
version always matches the server.

**Locally** `leuchtfeuer run` runs the installed tools itself, and `leuchtfeuer precommit` checks
the staged changes before every commit (Git hook: `leuchtfeuer hook install`).

## Install

```sh
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com   # the build a server serves
sh install.sh --from https://leuchtfeuer.example.com          # the same from a clone
curl -fsSL https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/install.sh | sh   # latest GitHub release
gh api -H "Accept: application/vnd.github.raw" repos/fa-krug/leuchtfeuer/contents/install.sh | sh   # private repository
```

`install.sh` (repository root) checks the sha256 of every download and installs `leuchtfeuer` and
the alias `lfr` to `~/.local/bin` (`--dir`, `LEUCHTFEUER_INSTALL_DIR`); `LEUCHTFEUER_VERSION=vX.Y.Z`
pins a release. The server serves the script at `GET /install.sh`; at the end it prints the next step,
`leuchtfeuer login --url <server>`. Details: [docs/user-guide.md](../docs/user-guide.md#set-up-the-cli).

`leuchtfeuer update` later replaces the CLI with the build its server serves, checked against the
server's `SHA256SUMS`. Commands run in a terminal end with a notice when the server runs a newer release
(checked at most once a day; never in CI, when stderr is no terminal, with `--quiet` or with
`LEUCHTFEUER_NO_UPDATE_CHECK=1`). Details: [docs/user-guide.md](../docs/user-guide.md#update-the-cli).

Every tag `vX.Y.Z` (`vX.Y.Z-<pre>`: a prerelease) runs `.github/workflows/release.yml`: it builds
linux, darwin and windows for amd64 and arm64 with `make build` (version = tag without the `v`) and
attaches `leuchtfeuer_<version>_<os>_<arch>.tar.gz` (`.zip` for Windows: binary, LICENSE, this
README), `checksums.txt` and its keyless cosign bundle `checksums.txt.cosign.bundle` to a GitHub
Release. The `ci` workflow of the same tag publishes the images and the Helm chart.

## Commands

| Command | Purpose |
| --- | --- |
| **CI** | |
| `leuchtfeuer run` | run the enabled scanners, normalize, upload, wait for the quality gate (`--trigger`) |
| `leuchtfeuer daily` | the scheduled checks: Grype matches, outdated dependencies and base images, DAST, pipeline standard, live branches → the server |
| `leuchtfeuer report-failure` | the failed jobs of a pipeline with masked log tails and the CI file → the server |
| `leuchtfeuer sbom <image>` | CycloneDX + SPDX SBOM of a container image with syft, `--upload` to the server |
| `leuchtfeuer dast run` | ZAP, Nuclei and the authentication checks against `dast.target`, upload |
| **Results and triage** | |
| `leuchtfeuer status [--project]` | every project's grades (or "waiting" for the first default-branch scan), last gate and open problems |
| `leuchtfeuer findings [--project --repo --branch --new --state …]` | list findings |
| `leuchtfeuer triage <finding-id>… --false-positive\|--wont-fix\|--accept-risk --until D --reason R` (`--reopen`, `--project`/`--repo` narrow short ids) | record a decision |
| `leuchtfeuer inbox [--project --type --state --limit]` | open problems (`--state closed\|fixed\|triaged\|dismissed\|all`) with their handoff and the link to their page in the web UI |
| `leuchtfeuer prompt <id> [--handoff]` | a problem's fix prompt (Markdown); `<id>`: an event or problem id, a prefix of one, or the problem URL of a notification; `--handoff`: the short version and the problem's link |
| `leuchtfeuer event fixed\|dismiss\|reopen <id>` | close or reopen a problem (the same ids as `prompt`) |
| **Setup and administration** | |
| `leuchtfeuer login` / `logout` | log in through the browser (`--device`: with a device code, `--with-password`: in the terminal) and save a personal token for this machine / revoke it and remove it from the config file |
| `leuchtfeuer whoami` | the server, the user (admin, projects and roles) and the token the CLI uses |
| `leuchtfeuer init` | register the repository, write its pipeline, pre-commit hook, agent skill and `.leuchtfeuer.yml`, store a CI token (`--offline`: only the yml; `--detect`: only print the detected stack) |
| `leuchtfeuer project list\|show\|create\|services` | projects and their log service names |
| `leuchtfeuer token create\|list\|revoke` | personal (`--scope`), ingest (`--kind ingest`) and CI tokens |
| `leuchtfeuer subscribe webhook\|email\|list\|delete` | notifications |
| `leuchtfeuer logs arcane` | relay the error logs of an Arcane environment's containers as OTLP |
| `leuchtfeuer doctor` | check `.leuchtfeuer.yml`, client settings, server, token and user, scanners and their versions (`--json`) |
| `leuchtfeuer update` | replace the CLI with the build its server serves when the server runs a newer release (`--check`: only tell, `--force`: whatever the version, `--json`) |
| `leuchtfeuer completion bash\|zsh\|fish\|powershell` | shell completion, also for enum flags, project names and event ids |
| **Local** | |
| `leuchtfeuer precommit` | check the staged changes with the pre-commit bundle (offline, no upload) |
| `leuchtfeuer hook init\|install\|uninstall` | write the committed hook `.githooks/pre-commit`; install or remove the clone's pre-commit hook |
| `leuchtfeuer deps update --ecosystem npm\|uv\|go` | dependency updates: bump the manifests and regenerate the lock files in place, print the result as JSON; applies the repository's dependency holds when a personal token can read them (`--no-holds`: never asks the server) |
| `leuchtfeuer deps hold <ecosystem>:<name> --reason R [--below V --until D --repo]` / `holds [--all]` / `unhold <ecosystem>:<name>` | hold a direct dependency back on the server, entirely or from version `V` on (exclusive), list and remove holds (`npm`, `pypi` or `uv`, `go`, `docker`; the repository: `--repo`, else the Git remote `origin`) |
| `leuchtfeuer version` | CLI version, catalog version, installed vs. pinned scanner versions (`--json`) |

Every result and administration command supports `--json`. A usage error (unknown flag or subcommand,
missing argument) names what is missing and ends with `see 'leuchtfeuer <command> --help'`; an unknown
subcommand of `event`, `project`, `token`, `subscribe`, `dast`, `logs`, `deps` or `hook` exits 2 with
suggestions. Shell completion (`leuchtfeuer completion <shell>`) completes the values of enum flags
(`--severity`, `--state`, `--type`, …), project names and event ids (asking the server for at most 2 s).

**Short ids.** Ids are UUIDs; `inbox`, `findings`, `status`, `project list|show`, `subscribe list` and
`token list` show their first 8 characters (`--full-ids` shows them whole, `--json` always has full
ids). Every command that takes an id accepts the full id or a unique prefix of at least 6 characters:
`triage` (findings, looked up with `GET /api/v1/findings?id_prefix=<p>&include_fixed=true` in the scope
of `triage --project/--repo`), `token revoke` (a token of any kind; `--ci` only narrows the search;
listing every token needs the admin scope, so a maintainer passes `--repo <repository>` to search that
repository's CI tokens, or the full id), `subscribe delete`, `--project` and `--repo` (after the names
and paths), and `prompt` and `event fixed|dismiss|reopen`, which also take a problem id or the problem
URL of a notification (`<server>/problems/<id>`; events are looked up with
`GET /api/v1/events?id_prefix=<p>&state=all`). Only `prompt` accepts a shortened problem id: changing a
state needs the event's id (or prefix), the full problem id or its URL, and names the problem on stderr.
The CLI stops when nothing matches and lists the candidates when several do. A full id needs no lookup.

Global flags: `-v/--verbose` (print every tool command line), `-q/--quiet`, `--actor <name>` (the
person behind the token, sent as `X-Leuchtfeuer-Actor` and recorded with every change),
`--timeout <duration>` (time limit of each request to the server, e.g. `45s`; default
`LEUCHTFEUER_TIMEOUT`, else 30 s for the people and agent commands, while the CI commands ignore
`LEUCHTFEUER_TIMEOUT` and keep their own 5 minutes with retries unless `--timeout` is given). On `daily`,
`sbom` and `deps update`, `--timeout` is a deprecated spelling of their `--tool-timeout` (the time limit
of Grype, syft or the package manager). Symbols (✓ ✗ ! ·) become ASCII stand-ins with
`TERM=dumb` or a locale that is not UTF-8.

### Client settings

Where the URL and the token come from:

| Commands | URL | Token |
| --- | --- | --- |
| results and administration (`status`, `inbox`, `init`, `token`, …, also shell completion) | `LEUCHTFEUER_URL`, else `url` in the config file (never `server:` in `./.leuchtfeuer.yml`) | `LEUCHTFEUER_TOKEN`, else `token` in the config file |
| CI (`run`, `daily`, `report-failure`, `sbom`, `dast`) | `LEUCHTFEUER_URL`, else `server:` in `.leuchtfeuer.yml` | `LEUCHTFEUER_TOKEN` only |

The config file is `~/.config/leuchtfeuer/config.toml` (`$XDG_CONFIG_HOME/leuchtfeuer/`, or the file
`LEUCHTFEUER_CONFIG` names); `LEUCHTFEUER_ACTOR` wins over its `actor`. The saved token is only sent to
the URL it was saved with: when `LEUCHTFEUER_URL` names another server and no `LEUCHTFEUER_TOKEN` is
set, the command stops with exit 3 instead of sending it there. `server:` in `.leuchtfeuer.yml` comes
with whatever repository is checked out, so the people commands never send a personal token to it. URLs
are compared normalized: a URL without a scheme gets `https://` (`http://` for `localhost` and loopback
addresses), scheme and host are lowercased and a default port (`:443`, `:80`) is dropped; an invalid
URL names where it came from. `leuchtfeuer doctor` shows which URL each command family uses
when they differ.

An unreachable server answers `<what the command did>: cannot reach <url> (<cause>): <Go's error> —
check <where the URL came from> or run leuchtfeuer doctor` (exit 5); the server's diagnosis of failed
CI jobs matches Go's wording (`no such host`, `connection refused`, `x509: …`) in the job log. A refused connection, an unknown host and a TLS error are not retried
in interactive commands; a timeout suggests raising `--timeout`.

`leuchtfeuer login` writes the file:

```sh
leuchtfeuer login                                   # asks for the URL, then logs in through the browser
leuchtfeuer login --url https://leuchtfeuer.example.com --device         # a device code, for SSH sessions
leuchtfeuer login --url https://leuchtfeuer.example.com --with-password  # user name and password (no echo)
printf '%s\n' "$LF_PASSWORD" | leuchtfeuer login --username jane --password-stdin
printf '%s' "$LF_TOKEN" | leuchtfeuer login --url https://leuchtfeuer.example.com --token-stdin
leuchtfeuer whoami                                  # who the CLI is logged in as
leuchtfeuer logout                                  # revokes the token, keeps url, username and actor
```

Every login gets a personal token for this machine, named `cli@<hostname>`, with the scopes `read`
and `write` (`admin` for admins). The token is listed on your profile page in the web UI. `login`
offers `LEUCHTFEUER_URL` or the file's URL as the default. It first checks the URL with
`GET /api/health`: an answer that is not Leuchtfeuer's stops with "… is not a Leuchtfeuer server …:
check the URL", and a server without the browser login with "the server is too old for the browser
login: update it, or use --with-password".

**Browser** (the default, like `gh auth login`): `login` listens on a free port of `127.0.0.1` (else
`[::1]`) and opens `<server>/cli/login?redirect_uri=http://127.0.0.1:<port>/callback&state=…&code_challenge=…&code_challenge_method=S256&name=cli@<hostname>`
with the platform's opener (`open`, `xdg-open`, `rundll32 url.dll,FileProtocolHandler`; never
through a shell) and prints the URL in case the browser does not open. Log in there if needed and
allow the CLI: the browser comes back to the loopback address with a one-time code, which `login`
checks against its `state`, answers with a short page (you can close the tab) and exchanges with
its PKCE verifier at `POST /api/v1/auth/cli/token`. Deny ends the login. `login` waits 5 minutes;
Ctrl-C cancels. A code works once, for 2 minutes (`invalid_grant` otherwise).

**Device code** (`--device`, and on its own when no browser can be opened here: an SSH session
(`$SSH_CONNECTION`), Linux without `$DISPLAY` or `$WAYLAND_DISPLAY`, or a missing or failing opener):
`login` starts a device login (`POST /api/v1/auth/cli/device`) and shows a URL and a code
(`XXXX-XXXX`). Open the URL in a browser on any device, check that it shows the code and allow the
login. `login` polls `POST /api/v1/auth/cli/device/token` every 5 seconds (5 more after each
`slow_down` or `rate_limited`) until the token comes, the login is denied or the code expires (10
minutes). The browser and device logins replace an active token of this machine's name.

**Password** (`--with-password`; `--username` implies it): `login` offers the file's `username` or
`$USER` and reads the password without echo. It sends both to `POST /api/v1/auth/token`. When the
server answers `password_change_required` (the first login of a new account), `login` asks for a
new password twice and sends it as `new_password`. A wrong password answers `invalid_credentials`;
five failures in a row lock the account for 15 minutes (`account_locked`). When this user already
has an active token with the machine's name, `login` revokes it if it is the token in the config
file (the machine's previous login), else it asks for a name with the time added.

`login` saves `url`, `token`, `username` and `actor` (the user name, or `--actor`) and prints who is
logged in: the user name, whether the user is an admin, and the number of projects, followed by a
`Next:` hint (`leuchtfeuer status` and `inbox`, or asking an admin for a project membership). Other keys and
comments in the file stay; the file gets mode 0600 and a new directory 0700. A `LEUCHTFEUER_URL`,
`LEUCHTFEUER_TOKEN` or `LEUCHTFEUER_ACTOR` in the environment still wins, and `login` says so.

For scripts, `--username` with `--password-stdin` asks nothing (a required password change needs
the interactive login or the web UI). For automation without a user, `--token-stdin` saves a token
you already have after checking it with `GET /api/v1/whoami`: a personal token, or the server's
`LEUCHTFEUER_ADMIN_TOKEN`; CI and ingest tokens are refused.

`logout` finds the saved token among your tokens (`GET /api/v1/tokens`, by its prefix), revokes it
(`DELETE /api/v1/tokens/{id}`) and removes it from the file. When the server cannot be reached it
only removes it and says so: revoke the token on your profile page in the web UI. The file:

```toml
url      = "https://leuchtfeuer.example.com"
token    = "lfp_…"     # this machine's personal token (leuchtfeuer login)
username = "jane"      # offered by the next login
actor    = "jane"      # recorded with every change
```

A file that holds a token must stay `chmod 600` (a looser one is used with a warning; without a token
there is no warning). CI commands
use the environment (and `server:` in `.leuchtfeuer.yml`) only. Every request sends
`User-Agent: leuchtfeuer-cli/<version>`; an error names the server's `code` (`invalid_token`,
`insufficient_scope`, `admin_required`, …) with a hint.

### `run`

```
leuchtfeuer run [--dir .] [--config .leuchtfeuer.yml] [--output-dir .leuchtfeuer]
                [--reports-dir .leuchtfeuer/reports]
                [--format sarif,json,text,gitlab-codequality,github-annotations]
                [--tools ruff,gitleaks] [--no-upload] [--dry-run] [--full-history]
                [--parallel 4] [--tool-timeout 15m] [--max-findings 20]
```

1. Reads and validates `.leuchtfeuer.yml` against the embedded JSON schema.
2. Detects the CI context (GitLab CI, GitHub Actions, otherwise `git`) and the stack.
3. Asks `GET /api/v1/ci/config` which tools are enabled. Precedence: `--tools` (explicit selection)
   > `tools.<id>.enabled` in `.leuchtfeuer.yml` > server profile > catalog default (offline).
   A tool runs only if one of its catalog languages is detected (`generic` tools always).
4. Per tool: if `--reports-dir` (default `.leuchtfeuer/reports`, relative to `--dir`) exists and
   holds `<tool>.<ext>`, that pipeline report is imported (same converters as below); otherwise the
   installed tool runs (in parallel, each with a timeout). In pipeline mode (the reports directory
   exists) a tool with neither a report nor a local binary is skipped, not failed. A missing or
   crashing tool never fails the run: it becomes a SARIF run with
   `invocations[0].executionSuccessful=false` and a `toolExecutionNotification`; exit codes that
   only mean "findings found" are not errors.
5. Normalizes every run (see below), adds `sarif_import` files, JUnit and coverage reports
   (`reports:` in the yml, raw content), the changed lines of MR/PR pipelines
   (`git diff -U0 <merge-base>`), a CycloneDX SBOM of the source tree (default branch,
   `sbom.enabled`) and `stats`.
6. Checks the version every tool ran against the catalog (`version_status` in `report.json`:
   `pinned`, `drift`, `unknown`, or `project` for ESLint and tsc, which use the repository's own
   installation). The version comes from the binary for local runs, and from the step's
   `<tool>.version` file (or a native SARIF report's driver) for imported reports; converted
   reports get that version as their driver version, as in a local run, and Grype's step also
   records its DB (`grype db status`, → `db_versions.grype`). A drifted tool is listed in the
   summary (`· catalog pins x`) and in the warnings; its results still count. Steps that recorded
   no version (pipelines generated before catalog 2026.11.4) get one warning naming them.
7. Uploads `POST /api/v1/ci/scans` with `trigger` (gzip, retries with exponential backoff capped at
   16× the first delay on network errors, 429 and 5xx; a busy server answering 429 with
   `Retry-After` is waited for as long as `wait.timeout_seconds`), polls `GET /api/v1/ci/scans/{id}` until the scan is done
   (`wait.timeout_seconds`, default 300; `0` = do not wait) and prints the summary.

Outputs in `--output-dir` (relative to `--dir`; the directory gets a `.gitignore`):

| File | Format flag |
| --- | --- |
| `leuchtfeuer.sarif` (all runs), `sarif/<tool>.sarif` | `sarif` |
| `report.json` (tools, findings, server verdict, exit code) | `json` |
| `summary.txt` (also printed to stdout) | `text` |
| `gl-code-quality-report.json` | `gitlab-codequality` (default in GitLab CI) |
| `::error file=…,line=…::…` lines on stdout + job summary | `github-annotations` (default in GitHub Actions) |
| `sbom.cdx.json` | written when syft ran |

Default formats: `sarif,json,text`, plus `gitlab-codequality` when `GITLAB_CI=true` and
`github-annotations` when `GITHUB_ACTIONS=true`. The Code Quality report lists all unsuppressed
findings (GitLab compares head and base itself) with the server's severity for new findings;
annotations only cover new findings when the server answered.

`--trigger push|merge_request|schedule` says what started the pipeline (default: `LEUCHTFEUER_TRIGGER`,
else `CI_PIPELINE_SOURCE` / `GITHUB_EVENT_NAME`); a scheduled scan of the default branch reports its new
findings as `findings_new` instead of failing on them. When the gate fails, the fix prompt of the
`gate_failed` event goes to `$GITHUB_STEP_SUMMARY` (else the job log); `report.json` records
`scan_id`, `trigger` and the raised `events`.

`--no-upload` is the offline mode: run and normalize, write the files, exit 0. Outside CI it skips the
scanners that are not installed and lists them once in the summary (`skipped: not installed`); CI
runs them in their images. `--dry-run` prints
the plan (CI metadata, stack, tools with skip reasons) without running anything.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success: quality gate passed or `not_evaluated`; `--no-upload`; `--dry-run`; `wait.timeout_seconds: 0` |
| 1 | quality gate or check failed (`doctor`: at least one check failed; `precommit`: findings on staged lines) |
| 2 | usage error (unknown flag or subcommand, missing argument) or another error: invalid config, upload failed, server `status: error`, wait timeout; `daily`: a check failed |
| 3 | not authenticated or not allowed: no token, the saved token not valid for this URL, HTTP 401 or 403 |
| 4 | not found: HTTP 404, an unknown id or prefix |
| 5 | the server is unreachable or did not answer in time |

With `--json` a failed command prints one JSON line on stderr instead of the text:
`{"error":{"code":"…","message":"…","hint":"…"}}`, with the codes `check_failed`, `usage`, `error`,
`unauthenticated`, `forbidden`, `not_found`, `unreachable`, `timeout` and `cancelled`.

### `precommit`

```
leuchtfeuer precommit [--dir .] [--config .leuchtfeuer.yml] [--tools gitleaks,ruff]
                      [--all-lines] [--parallel 4] [--tool-timeout 2m] [--max-findings 50]
```

Runs the catalog's pre-commit bundle (`precommit.tools` in `contracts/tool-catalog.json`,
implemented in `internal/precommit`) on the staged changes of the repository that contains
`--dir`. Nothing is written into the repository and nothing is uploaded.

1. Lists the staged files (`git diff --cached --diff-filter=ACMR`); nothing staged or a merge in
   progress (`MERGE_HEAD`) ends the check with exit 0.
2. Classifies only those files (same markers as `init`) and selects the bundle tools offline:
   catalog default > `tools.<id>.enabled` in `.leuchtfeuer.yml` > `--tools` (bundle tools only).
3. Gitleaks runs as `gitleaks git --pre-commit --staged` (exactly the staged diff); failing, it
   blocks the commit with exit 2. Not installed, the secret scan is skipped with a warning (a
   missing tool never blocks a commit; the pipeline still runs it). Every other tool gets only
   the staged files of its languages (`--force-exclude` for Ruff, `--no-warn-ignored` for ESLint,
   `--no-errors-on-unmatched --files-ignore-unknown=true` for Biome, `--force-exclude` for
   SwiftLint, so project excludes still apply) and is skipped when it has no files or is not installed.
4. Normalizes every run like `run` (secrets masked and hashed, suppressions applied, paths
   relative) and keeps the unsuppressed findings that overlap a changed line
   (`git diff -U0 HEAD`, the empty tree before the first commit), plus every Gitleaks finding.
   `--all-lines` keeps every finding in the staged files.

Findings go to stdout (`severity file:line tool:rule message`), progress and hints to stderr; with
`-v` per-tool progress and the tool command lines. Exit codes: 0 nothing found, 1 findings, 2
error. Outside a Git clone `precommit` and `hook` stop with "not inside a git repository (run it in a
clone, or pass -C <dir>)". Files with unstaged changes are checked as in the work tree (with a warning).

### `hook`

`leuchtfeuer hook init [--server URL] [--force]` (`--url` works too) writes the committed hook `.githooks/pre-commit`
(rendered from `contracts/githooks-pre-commit.sh`, embedded in `internal/precommit`; `leuchtfeuer
init` writes the same file when the server's profile asks for it). The server URL (`--server`, else `LEUCHTFEUER_URL`, else `server:` in
`.leuchtfeuer.yml`) must be `http(s)://…` without quotes, spaces or `$`, because it lands in a shell
string. The script runs `leuchtfeuer precommit`; it takes the CLI and Gitleaks from `PATH`, else
it downloads them into `<git common dir>/leuchtfeuer/bin`: the CLI from
`<server>/api/v1/downloads/cli/<os>/<arch>`, kept only when it matches the server's
`/api/v1/downloads/cli/SHA256SUMS` and runs (refreshed daily; a failed refresh keeps the cached copy
for another day), and Gitleaks from its official GitHub release (`LEUCHTFEUER_GITLEAKS_URL`: a mirror
of the release directory), kept only with the sha256 the hook pins (the catalog's `release` assets).
Without Gitleaks the secrets check is skipped with a warning; the pipeline still runs it.
`sh .githooks/pre-commit install` activates it without the CLI: it writes the wrapper
below into `<hooks dir>/pre-commit` and refuses foreign hooks and `core.hooksPath`.

`leuchtfeuer hook install [--force]` writes `<hooks dir>/pre-commit` (`git rev-parse --git-path
hooks`, shared by all worktrees). With a committed Leuchtfeuer hook in the work tree it writes the
same wrapper as `sh .githooks/pre-commit install`, which runs the committed file of the current work
tree with `sh` (no executable bit needed, each worktree runs its own branch's version). Otherwise it
is a POSIX `sh` script that runs this CLI by its absolute path at install time, falling back to
`leuchtfeuer`/`lfr` on `PATH`; without a CLI it blocks the commit with a hint to `--no-verify`. Installing again updates the hook. A foreign hook is never overwritten: the command
stops, or with `--force` renames it to `pre-commit.leuchtfeuer-backup`, which the hook runs after
a passing check. With `core.hooksPath` set (husky, lefthook) the command stops unless `--force` is
given. `leuchtfeuer hook uninstall` removes only a Leuchtfeuer hook and restores the backup.

For the [pre-commit framework](https://pre-commit.com) the repository root has
`.pre-commit-hooks.yaml` with the hooks `leuchtfeuer` (the bundle) and `leuchtfeuer-secrets`
(Gitleaks only); both call the CLI on `PATH` (`language: unsupported`, pre-commit ≥ 4.4.0).

### `doctor`

Prints ✓/✗/! per check with a hint: config validity (schema errors with JSON pointers), Git
checkout (shallow clones), CI provider, the client settings (config file, its permissions, where the
URL and token come from), `GET /api/health`, the token by its kind (CI: `GET /api/v1/ci/whoami` and
the profile `GET /api/v1/ci/config` with the catalog version match; personal and admin:
`GET /api/v1/whoami` with the logged-in user (admin, number of projects, a required password
change), the token kind, scopes, expiry and actor; ingest: an empty batch to `/v1/logs`),
`LEUCHTFEUER_INGEST_TOKEN` and the `logs arcane` variables when set, and every scanner: installed
version vs. pinned, marked "enabled" when the repository needs it. Outside CI a scanner that is not
installed is only noted (info: CI runs it in its image) and does not fail `doctor`; in CI a missing
scanner the run needs is a failure. When the people commands and the CI commands would use different
URLs, it shows both. `--offline` skips the server checks; `--json` prints the checks (`status` ok,
info, warn or fail; `name`, `detail`, `hint`). Exit 1 when a check failed.

### `init`

```
leuchtfeuer init [--project <name|id>] [--services a,b] [--ci github|gitlab] [-r|--repo owner/repo|URL]
                 [--remote origin] [--force] [--no-token] [--no-secrets] [--no-schedule] [--json]
leuchtfeuer init --offline [--force]     # only a commented .leuchtfeuer.yml
leuchtfeuer init --detect                # only the detection, as JSON; writes nothing, asks no server
```

`--json` alone still means `--detect` for now and warns that this is deprecated; `--json
--detect=false` prints the result of a real `init` as JSON. `--repo` takes a path (`owner/repo`,
`group/sub/repo`) or a pasted web or clone URL (`https://…`, `ssh://…`, `git@host:…`): the path and web
URL are taken from it, credentials dropped, and `github.com` or `gitlab.com` set the provider. Pages of
the repository (`/tree/main`, `/-/merge_requests`) are cut off as the server does, so the lookup finds a
repository registered from the same URL instead of registering it twice.

With a personal token of scope write (or admin):

1. Detects the stack (`internal/detect`, below).
2. Reads provider, path, web URL and default branch from the Git remote (`git@host:owner/repo.git`,
   `https://host/group/sub/repo.git`, `ssh://…`; credentials dropped). `github` in the host → GitHub,
   `gitlab` → GitLab, else `.gitlab-ci.yml` / `.github/workflows`, else `--ci`.
3. Finds the repository with `GET /api/v1/repositories?path=<path>&provider=<provider>`. Without
   `--project` a registered clone keeps its project; else it finds the project (`--project`, default
   the repository's name) or creates it and registers the repository there when it isn't
   (`provider`, `url`, `default_branch`, `languages`). `--services` sets the project's OTLP service
   names.
4. `POST /api/v1/repositories/{id}/pipeline` with `{"ci", "stack": <the detection>, "current":
   {"path", "content"} | null, "config": <.leuchtfeuer.yml> | omitted}` (the existing CI file:
   `.github/workflows/leuchtfeuer.yml` or `.gitlab-ci.yml`; a `dast.target` in the config adds the DAST
   job). It writes the returned `files` (inside the repository only, parent directories created) and
   `config` as `.leuchtfeuer.yml` (or the `.leuchtfeuer.yaml` the repository has), prints the
   `warnings`. With the profile's `developer_hooks.agent_skill` on (the default) the files include the
   agent skill for coding agents, the same Markdown at `.claude/skills/leuchtfeuer/SKILL.md` (Claude
   Code) and `.agents/skills/leuchtfeuer/SKILL.md` (other agents), from `contracts/agent-skill.md`. A 409
   (the CI file cannot be merged) stops with the server's reason. A file that differs locally:
   * the CI file is replaced by the server's merge (the team's jobs are in it);
   * `.githooks/pre-commit` is replaced when it is Leuchtfeuer's (marker `leuchtfeuer-hook v1`, any
     version); a foreign hook stays;
   * the agent skill is replaced while its YAML frontmatter has `metadata.generated-by: leuchtfeuer
     init` (only the frontmatter counts, not the body); without that line it is the team's own
     version and stays ("it is your own version: it has no generated-by line");
   * `.leuchtfeuer.yml` is replaced when it holds only what `init` generates: it starts with the
     generated header and every uncommented setting is in the new version or one of `init`'s
     defaults (tools with only `enabled`, the generated excludes, empty `ignore` and `reports`,
     `secrets.full_history: false`, …). Otherwise it stays and `init` names the settings that keep
     it (`server`, `dast.target`, `tools.ruff.args`, a switched tool, …);
   * any other file stays.

   `--force` replaces them all. Every file is listed with what happened to it: `created`,
   `updated` (with the reason and `+N -M lines`), `unchanged`, or `kept` with the reason.
5. Prettier: when the repository has a `.prettierignore`, or a Prettier config (`.prettierrc*`,
   `prettier.config.*`, `"prettier"` in `package.json`) and a `package.json` script that runs
   `prettier` or is named `format:check`, `init` appends `.github/workflows/leuchtfeuer.yml` (GitHub),
   `.leuchtfeuer.yml` and both agent skill paths (unless kept) to `.prettierignore` under the comment
   `# Generated by leuchtfeuer init: …`,
   once (paths already listed stay as they are). GitLab's `.gitlab-ci.yml` holds the team's jobs
   too, so it is not ignored.
6. Creates a CI token (`POST /api/v1/repositories/{id}/ci-tokens`, `--no-token` skips) and stores it:
   GitHub `gh secret set LEUCHTFEUER_TOKEN --repo <owner/repo>` (the token on stdin) and
   `gh variable set LEUCHTFEUER_URL --body <url>`; GitLab `glab variable set LEUCHTFEUER_TOKEN --masked
   --repo <web URL>` (stdin) and `glab variable set LEUCHTFEUER_URL --value <url>`. Programs run with
   explicit arguments, never through a shell. A stored token is not printed ("stored as
   LEUCHTFEUER_TOKEN"); without the tool (or with `--no-secrets`, or when it fails) `init` prints the
   token once, with the commands that store it.
7. GitLab only: creates the pipeline schedule "Leuchtfeuer daily checks" (cron from the repository's
   id, 02:00–05:59 UTC, the default branch, variable `LEUCHTFEUER_TRIGGER=schedule`) through the
   instance's API v4 with `GITLAB_TOKEN` (scope `api`; HTTPS only), unless it exists; without the token
   it prints how. GitHub's workflow carries its own `on: schedule`.
8. Prints the files and what to commit (`git add` of every created or updated file), and that coding
   agents find the skill once it is committed. It never commits or pushes.

`--detect` prints only the detection result:

```json
{"languages": {"go": 2, "dockerfile": 1}, "markers": ["Dockerfile", "go.mod"],
 "tools": ["checkov", "gitleaks", "golangci-lint", "gosec", "…"], "stats": {"files": 3, "loc": 42}}
```

Markers (base-name patterns, first match wins): `pyproject.toml`, `setup.py`, `setup.cfg`,
`requirements*.txt`, `Pipfile`, `*.py` → python · `package.json`, `*.js|jsx|mjs|cjs` → javascript ·
`tsconfig.json`, `tsconfig.*.json`, `*.ts|tsx|mts|cts` → typescript · `go.mod`, `*.go` → go ·
`Package.swift`, `*.swift` → swift (SwiftUI included) · `*.m`, `*.mm` → objective-c (`*.h` is not
counted: C and C++ use it too) ·
`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `Containerfile` → dockerfile · `Chart.yaml` → helm ·
`*.tf` → terraform · `*.sh`, `*.bash` → shell · `*.css` → css · `*.scss` → scss · YAML files outside
`templates/` with top-level `apiVersion:` and `kind:` → kubernetes. `*.dockerignore` files are not
Dockerfiles. Never descended into: hidden directories (`.git`, `.github`, `.venv`, …),
`node_modules`, `venv`, `__pycache__`, `vendor`, `Pods`, `Carthage`.

### `sbom <image>`

Runs `syft scan <image>` once with CycloneDX JSON, SPDX JSON and syft JSON outputs, writes
`<output-dir>/<image>.cdx.json` and `.spdx.json`, and resolves the digest (registry digest from
`repoDigests`, else the manifest digest, else the image id; `--digest` overrides). `<image>` may carry
syft's source scheme (`registry:`, `docker:`, `oci-archive:` …); the server gets the reference without
it. Without syft on `PATH` the anchore/syft image's `/syft` is used. `--upload` sends both documents
to `POST /api/v1/ci/sbom` (`{image_ref, digest, manifest_digest, format, content}`; `manifest_digest`
only when the platform manifest differs from an index digest).

### `daily`

```
leuchtfeuer daily [--reports-dir .leuchtfeuer/reports] [--output-dir .leuchtfeuer] [--scan <id>]
                  [--sbom <file>] [--skip vulnerabilities,dependencies,dast,pipeline,branches]
                  [--cooldown 72h] [--tool-timeout 20m] [--json]
```

Runs after `run` in the scheduled pipeline, with the CI token. Each check reports, is skipped with a
reason, or fails (exit 2); the others still run.

* **vulnerabilities**: the pipeline's Grype step leaves `<reports-dir>/daily/grype.json`; without it
  Grype runs here on `<output-dir>/sbom.cdx.json` (`sbom:`), else on the checkout (`dir:`). The JSON
  goes to `POST /api/v1/ci/vulnerabilities` with the `scan_id` of this pipeline's upload
  (`<output-dir>/report.json`, or `--scan`); a scan without SBOM (409 `no_sbom`) is a skip.
* **dependencies**: the direct dependencies locked in `package-lock.json` (next to `package.json`),
  `uv.lock` (next to `pyproject.toml`) and `go.mod`, outside `node_modules`, `vendor`, `.venv` and
  hidden directories (20 projects per ecosystem). Each is looked up once: the npm registry (never past
  the `latest` dist-tag), PyPI's JSON API (no yanked files, no pre-releases) and the Go module proxy
  (the newest five candidates' `.info`; the same major version only). A newer stable release counts
  when it is at least `--cooldown` (3 days) old. The repository's active dependency holds come from
  `GET /api/v1/ci/config` (`dependency_holds`; if that fails, a warning and the check goes on without
  them): a package held entirely is listed as held when a newer release exists; one held below a
  version is outdated with the newest release under that ceiling, and also held when a release at or
  above it exists. The lists go to `POST /api/v1/ci/dependencies` (`{branch, commit_sha, packages:
  [{ecosystem: npm|pypi|go, name, current, latest, manifest}], held: [...]}`, `latest` of a held item:
  the newest release; an empty `packages` says none are left). An index that cannot be read leaves its
  packages out with a warning.

  The same check reads the base images of the Dockerfiles (`Dockerfile`, `*.Dockerfile`, `Dockerfile.*`,
  same directories; every `FROM` of a multi-stage build; not `scratch`, earlier stages, `$ARG` references,
  digest-only pins or tags with fewer than three version numbers such as `24-alpine`, nor pre-releases).
  Each image's tags are listed once through the registry API (`/v2/<name>/tags/list`, Docker Hub as
  `registry-1.docker.io/library/…`, pages through the `Link` header, the anonymous token flow; the CI's
  credentials for the project's own registry: `CI_REGISTRY` with `CI_REGISTRY_USER`/`CI_REGISTRY_PASSWORD`
  or `CI_JOB_TOKEN`, `GITHUB_TOKEN` for ghcr.io). The newest tag with the same major and minor version,
  as many version numbers and the same variant is reported as `{ecosystem: docker, name: <image>, current,
  latest, manifest: <Dockerfile>}` (holds apply as above). With `LEUCHTFEUER_IMAGE_MIRROR`, else the
  server's `image_mirror`, the tags are read through the mirror. https only, redirects on the same host,
  the token realm on the registry's site; at most 50 images and 150 requests, 15 s each, 3 min in all; a
  registry that cannot be read leaves its images out with a warning.
* **dast**: with `dast.target` and ZAP or Nuclei installed (the DAST image), as `dast run`; otherwise
  skipped (the pipeline's DAST job runs it).
* **pipeline**: the committed CI file (the running workflow from `GITHUB_WORKFLOW_REF`, or
  `CI_CONFIG_PATH` / `.gitlab-ci.yml`), `.leuchtfeuer.yml` and the detected languages go to
  `POST /api/v1/ci/pipeline-check`; the server compares them with the pipeline it generates and raises
  `pipeline_standard` when they drift.
* **branches**: `git ls-remote --heads origin` with the checkout's credentials; the list goes to
  `POST /api/v1/ci/branches`, which closes the findings and gate problems of branches that ended. An
  unreachable remote, an empty list or one without the default branch is never sent (a skip).

### `report-failure`

Runs in the pipeline's last job when an earlier one failed (GitHub `if: failure()`, GitLab
`when: on_failure`). GitHub: the run attempt's jobs with conclusion `failure`/`timed_out` from the
Actions API (`GITHUB_TOKEN`, `actions: read`) and each one's log (the redirect to the storage host
gets no token). GitLab: the pipeline's failed jobs (with `allow_failure` too, marked) and their traces from the API
with `LEUCHTFEUER_GITLAB_TOKEN` (`read_api`); without it the names only, with `CI_JOB_TOKEN` where the
instance allows it; else `--job` / `LEUCHTFEUER_FAILED_JOBS`. Each log keeps its last `--tail` bytes
(16 kB), at most 50 jobs, read at most 64 MB per log. Values of secret-looking variables (`*TOKEN*`,
`*SECRET*`, `*PASSWORD*`, `*_KEY`, …), Leuchtfeuer, GitHub, GitLab, AWS and Slack tokens, JWTs,
private keys, `Bearer …`, URL credentials and `password=…` are replaced by `[masked]` in the logs and
the CI file. `POST /api/v1/ci/failures` gets `{system, branch, commit_sha, pipeline_id, pipeline_url,
ci_path, ci_content, scan_received, jobs: [{name, status, url, log_tail, allow_failure}]}` and answers each job's
diagnosis.

### `dast run`

Tests `dast.target` of `.leuchtfeuer.yml` (or `--target`) with the engine of `internal/dast`: logs
the test users in, runs ZAP, Nuclei and the authentication checks (`dast.scans`, default all three;
active scans only with `modes: [active]`, never on `production: true`), writes the SARIF runs to
`.leuchtfeuer/dast/` and uploads them (`POST /api/v1/ci/dast`, category `dast`, traffic masked). Every
connection goes to the target's host (plus `allow_hosts` / `allow_ranges`). Credentials come only
from CI variables named `LF_DAST_*` (`token_env`, `value_env`, `username_env`, `password_env`,
`totp_seed_env`). See `leuchtfeuer dast run --help` for the keys.

### Results and triage

`status`, `findings`, `triage`, `inbox`, `prompt` and `event` use a personal token (`read` for
reading, `write` for triage and event changes) and see the projects its user may see: admins every
project, other users the projects they are a member of (`viewer` reads, `maintainer` also
changes). Projects are named by name or id, repositories by
path or id, events and findings by id or a unique prefix of at least 6 characters (see Short ids).
`status --json` prints `{"total", "items"}` like `findings` and `inbox`; a grade or gate that does not
exist yet is `null`. `findings --state`, `--severity` and `--kpi` are checked (case does not matter)
and an unknown `--tool` gets a warning. `inbox --state open|closed|fixed|triaged|dismissed|all`
(default `open`; `--all` = `all`) and `--limit` (500) choose the events, `--type` ignores case.
`status` shows `waiting` instead of grades for a project none of whose repositories has a scan of
its default branch yet, and below the table names every repository still waiting (`path@branch`;
`waiting_repositories` in `--json`): the next pipeline run on the default branch fills the grades.
It reads `repositories[].default_branch_scanned` of `GET /api/v1/projects/{id}/kpis`; from a server
without that list it asks each repository's last scan (and the latest scan of its default branch). `findings --branch` lists the findings of the branch's latest scan. `triage --accept-risk
--until 2027-03-31` accepts the risk through that day; afterwards it counts again and raises
`accepted_risk_expired`. `inbox` lists the latest event of every open problem with its handoff and
the link to the problem's page in the web UI (`Open: <url>`, the event's `url`; `status --project`
shows it under each open problem); `prompt <id>` prints the full prompt (pipe it to a coding
agent), `prompt <id> --handoff` the handoff with the link, `event fixed|dismiss` closes a problem no
scan re-checks.

### Administration

* `project list|show <p>|create <name> [--owner --description --services]|services <p>
  [--set|--add|--remove|--clear]`
* `token create --name <n> [--scope read|write|admin] [--user <name>] [--kind personal|ingest|ci
  -r|--repo <r>] [--expires D]` (the value is printed once; `--user`: a personal token acting as that
  user, admins only), `token list [--kind --all]` (with a USER column), `token revoke <id|prefix>
  [--ci] [-r|--repo <r>]` (a token of any kind; `--ci` only narrows the search; `--repo` searches that
  repository's CI tokens, which maintainers may list, while the other searches need the admin scope)
* `subscribe webhook --url U [--format json|github-dispatch|gitlab-trigger] [--secret S|-]
  [--header K=V]… [--ref R] [--events a,b] [--project P]`, `subscribe email <address>|--to <address>
  [--events] [--project]`, `subscribe email --me --project P` (a personal subscription: the mails go to
  your user's own e-mail address; every member may, viewers too), `subscribe list [--project]`
  (personal ones are marked, with their OWNER), `subscribe delete <id|prefix>`. Without `--project` a
  subscription covers every project (admins only). `--secret -` reads stdin;
  `LEUCHTFEUER_WEBHOOK_SECRET` works too. Secrets and header values are write-only.

### `logs arcane`

Relays the error logs of every running container of an Arcane environment to `/v1/logs` (OTLP/HTTP
JSON) with an ingest token. Environment: `ARCANE_URL`, `ARCANE_API_KEY` (container list and logs
permissions only), `ARCANE_ENVIRONMENT` (default `0`), `LEUCHTFEUER_URL`, `LEUCHTFEUER_INGEST_TOKEN`;
it exits with 2 when one is missing.

* Lists the containers (`GET /api/agents/{env}/containers?limit=200`, header `X-API-Key`) every 60 s
  and follows each running one over the WebSocket
  `/api/agents/{env}/ws/containers/{id}/logs?follow=true&format=json&timestamps=true&tail=0[&since=…]`;
  it reconnects with capped, jittered backoff from the last timestamp it saw and drops repeats.
* Keeps stderr lines and lines with `ERROR`, `FATAL`, `CRITICAL`, `panic`, `Traceback` or `Exception`
  (stderr lines that declare a lower level are dropped), joins a stack trace's continuation lines
  (same container, within 1 s) into one record (16 kB at most).
* Sends batches (every 5 s or 500 records, about 3 MB at most) with `service.name` =
  `<com.docker.compose.project>/<com.docker.compose.service>` (else the container's name),
  `severityNumber` 17 (`ERROR`) or 21 (`FATAL`), and honours 429/503 `Retry-After`; it holds at most
  10 000 records while the server is unreachable (the oldest go first, counted in the log).
* Every request carries `User-Agent: leuchtfeuer-cli/<version>` (Arcane behind Cloudflare refuses
  default client names). Map the services to a project with
  `leuchtfeuer project services <p> --add '<compose project>/*'`.

### `deps update`

Updates the dependencies of a working copy in place. It runs no Git commands that change anything and
needs no credentials; the only request to the server reads the repository's dependency holds (below).

```
leuchtfeuer deps update --ecosystem npm|uv|go [--project-dir <project dir>]... [--allow-major] [--exclude <name>]...
  [--target <name>@<version>]... [-C|--root .] [--tool-timeout 20m] [--no-holds]
```

`--project-dir` (the older `--dir` still works) is a project directory relative to `--root` (repeatable; `.` is the root, the default). Each
directory's manifest and lock file are changed in place; stdout gets one JSON object with the changed
paths, not their contents (log lines go to stderr):

```json
{"ecosystem":"go","updates":[{"manifest":"go.mod","name":"github.com/spf13/cobra","from":"v1.9.0","to":"v1.10.2","type":"minor","direct":true,"source_url":"https://github.com/spf13/cobra"}],
 "files":["go.mod","go.sum"],"errors":[],"skipped":["…"],"tool_version":"go version go1.27.0 linux/amd64"}
```

It exits with 2 only when every directory failed (errors and no updates). Per ecosystem:

* **npm**: plain versions (`1.2.3`, `^1.2.3`, `~1.2.3`) of `dependencies`, `devDependencies` and
  `optionalDependencies` move to the newest stable version (`npm view`); ranges, tags, URLs, workspaces
  and aliases stay. `npm install --package-lock-only --ignore-scripts --no-audit --no-fund` regenerates
  the lock file; if it cannot resolve, the major updates are left out and it tries once more.
* **uv**: `==`, `~=`, `>=` and `>=…,<…` requirements of `[project] dependencies`, optional
  dependencies, `[dependency-groups]` and `[tool.uv] dev-dependencies` are relaxed, `uv lock --upgrade`
  resolves them with the project's indexes, the resolved versions are written back in the original
  style, then `uv lock` runs again. Source repositories are looked up on PyPI only for packages that
  come from PyPI.
* **go**: direct requirements move to their newest minor or patch version (`go get`, `go mod tidy`);
  major versions are new module paths and stay.

Without `--allow-major` npm and uv stay within the current major version (minor for
0.x). `--exclude` leaves a direct dependency as it is and `--target name@version` updates it to that version
instead of the newest allowed one (a way to hold back a package that breaks the build); a target
older than the current version, a pre-release, an unpublished npm version, a major update that is not allowed
or a new Go major version is reported in `errors`, and a name that matches no direct dependency in `skipped`. A directory that fails is restored and reported as an error; the others still count.

The repository's dependency holds apply as well: a package held entirely stays as it is, one held below a
version is updated at most to the newest version under it; both are named in `skipped`. They are read with
your personal token (`leuchtfeuer login`) for the repository of the root's Git remote `origin`; `--exclude`
and `--target` win over a hold of the same package. When they cannot be read (no personal token, server
unreachable, repository unknown) a note on stderr says why and the update goes on without them;
`--no-holds` skips the lookup.

### `deps hold`, `deps holds`, `deps unhold`

```
leuchtfeuer deps hold <ecosystem>:<name> --reason "<blocker>" [--below <version>] [--until YYYY-MM-DD] [-r|--repo <repo>] [--json]
leuchtfeuer deps holds [-r|--repo <repo>] [--all] [--json]
leuchtfeuer deps unhold <ecosystem>:<name> [-r|--repo <repo>] [--json]
```

A dependency hold records on the server that a direct dependency is held back, with a reason: entirely, or
with `--below` only from that version on (exclusive: `--below 7` allows `6.9.9`, not `7.0.0`). `leuchtfeuer
daily` lists the package as held instead of outdated (no `dependencies_outdated` event) and `deps update`
leaves it alone. `--until` ends the hold after that day; then the package counts as outdated again.
Holding a package again replaces its hold. Ecosystems: `npm`, `pypi` (`uv` is accepted), `go`, `docker`
(a base image without its tag); only the first colon separates, so `npm:@angular/core`,
`go:github.com/spf13/cobra` and `docker:registry.example.com:5050/group/base` work. The repository is
`--repo` (path or id), else the one of the current directory's Git remote `origin`. `hold` and `unhold`
need a maintainer of the project; `holds` shows the active holds with what the last daily check saw
(`--all`: expired ones too).

```bash
leuchtfeuer deps hold npm:typescript --below 7 --reason "typescript-eslint does not support TypeScript 7 yet" --until 2027-03-01
leuchtfeuer deps holds
leuchtfeuer deps unhold npm:typescript
```

### `version`

`leuchtfeuer version [--json]`: CLI version/commit/date (set with `-ldflags -X`), Go version,
catalog version, `LEUCHTFEUER_SCANNER_IMAGE` (when set), and per scanner the pinned and installed
version with status `ok | mismatch | missing | unknown`. Go-based scanners are identified from
their embedded module version, the others by `--version` output.

## Environment

| Variable | Meaning |
| --- | --- |
| `LEUCHTFEUER_URL` | server URL (overrides `url` in the config file, and `server:` in `.leuchtfeuer.yml` for the CI commands; see Client settings) |
| `LEUCHTFEUER_TOKEN` | CI: the repository's CI token (`lfci_…`); people and agents: a personal token (`lfp_…`, from `leuchtfeuer login` or the web UI); sent as `Authorization: Bearer` |
| `LEUCHTFEUER_ACTOR` | the person behind the token (`X-Leuchtfeuer-Actor`) |
| `LEUCHTFEUER_CONFIG` | the client config file `leuchtfeuer login` writes (default `~/.config/leuchtfeuer/config.toml`) |
| `LEUCHTFEUER_TIMEOUT` | people and agent commands: time limit of each request to the server, like `--timeout` (default 30 s); the CI commands ignore it (5 min unless `--timeout` is given) |
| `LEUCHTFEUER_NO_UPDATE_CHECK` | `1`: no notice of a newer CLI version after commands run in a terminal (`leuchtfeuer update` installs it) |
| `LEUCHTFEUER_TRIGGER` | what started the pipeline (`run --trigger` default; the GitLab schedule sets `schedule`) |
| `LEUCHTFEUER_INGEST_TOKEN`, `ARCANE_URL`, `ARCANE_API_KEY`, `ARCANE_ENVIRONMENT` | `logs arcane` |
| `GITHUB_TOKEN`, `LEUCHTFEUER_GITLAB_TOKEN`, `LEUCHTFEUER_FAILED_JOBS` | `report-failure` |
| `GITLAB_TOKEN` | `init`: the caller's GitLab token for the daily pipeline schedule |
| `LEUCHTFEUER_IMAGE_MIRROR`, `CI_REGISTRY`, `CI_REGISTRY_USER`, `CI_REGISTRY_PASSWORD`, `CI_JOB_TOKEN`, `GITHUB_TOKEN`, `GITHUB_ACTOR` | `daily`: the registry prefix base images are looked up through (wins over the server's `image_mirror`), the credentials for the project's own registry (GitLab) and ghcr.io (GitHub) |
| `LF_DAST_*`, `LEUCHTFEUER_DAST_ZAP`, `…_NUCLEI`, `…_NUCLEI_TEMPLATES`, `…_CHROMIUM`, `…_DENY_HOSTS` | `dast run`: test users' credentials and the tools |
| `LEUCHTFEUER_RULES_DIR` | local runs: directory with the Opengrep rules (unpack `GET /api/v1/downloads/rules/opengrep.tar.gz` or use `rules/opengrep/` of this repository); pipeline steps unpack them to `.leuchtfeuer/rules/opengrep` |
| `LEUCHTFEUER_CONFIGS_DIR` | local runs: fallback ESLint/Stylelint configs for repositories without their own |
| `LEUCHTFEUER_NODE_DIR` | local runs: directory with the pinned Node tools (SARIF formatter, Stylelint presets) |
| `LEUCHTFEUER_SCANNER_IMAGE` | optional image reference reported as `scanner_image` (the image the upload job ran in) |
| `LF_REPORTS` | pipeline steps: where each tool job writes its report (`.leuchtfeuer/reports`) |
| GitLab | `CI_COMMIT_SHA`, `CI_COMMIT_REF_NAME`, `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CI_MERGE_REQUEST_DIFF_BASE_SHA`, `CI_MERGE_REQUEST_IID`, `CI_PIPELINE_ID`, `CI_PIPELINE_URL`, `CI_DEFAULT_BRANCH` |
| GitHub | `GITHUB_SHA`, `GITHUB_HEAD_REF`/`GITHUB_REF_NAME`, `GITHUB_BASE_REF`, PR number and default branch from `GITHUB_EVENT_PATH`, `GITHUB_RUN_ID`, `GITHUB_SERVER_URL`/`GITHUB_REPOSITORY` |

Without CI variables the CLI uses `git rev-parse HEAD` / `--abbrev-ref HEAD`. The merge base is
`CI_MERGE_REQUEST_DIFF_BASE_SHA` or `git merge-base HEAD origin/<target>`; in CI a missing target
ref is fetched once (and a shallow clone deepened). If it stays unknown, `merge_base_sha` is `null`
and the server compares against the latest scan of the target branch.

## Scanners

Local invocations below; the pipeline step of each tool (image and script, writing the same output
format) is `tools[].ci` in `contracts/tool-catalog.json`. Gitleaks has no own step
(`ci.upload_job: true`): it always runs inside the `leuchtfeuer` job. Grype and Syft skip
`./.leuchtfeuer/**` (reports and, in pipelines, the downloaded CLI).

| Tool | Invocation (plus `tools.<id>.args`, `config`, `paths`) | Output |
| --- | --- | --- |
| opengrep | `scan --sarif --output F --quiet --config $LEUCHTFEUER_RULES_DIR` | SARIF; directory prefix stripped from rule ids |
| bandit | `-r -f sarif -o F -q --exit-zero -x ./.git,./node_modules,…` | SARIF |
| gosec | per Go module: `-fmt sarif -out F -no-fail -quiet ./...` | SARIF |
| mobsfscan | `--type ios --sarif --no-fail -o F -c <cfg>`; the project's `.mobsf` if present, else a config ignoring `Pods/`, `Carthage/`, `vendor/`, … Snippets and columns (file offsets for Objective-C rules) are dropped, as is missing-control advice without a code location | SARIF |
| ruff | `check --output-format sarif --exit-zero --no-cache --output-file F` | SARIF |
| eslint | `-f @microsoft/eslint-formatter-sarif -o F`; project config if present (project-local eslint when `node_modules` exists), else the fallback flat config in `LEUCHTFEUER_CONFIGS_DIR` | SARIF |
| biome | `lint --reporter=json --max-diagnostics=none` | converted |
| golangci-lint | per Go module: `run --output.sarif.path=F --issues-exit-code=0` | SARIF |
| swiftlint | `lint --quiet --no-cache --force-exclude --reporter sarif --output F <Swift files>`; the project's `.swiftlint.yml` if present, else default rules plus the SwiftUI rules `accessibility_label_for_image`, `accessibility_trait_for_button`, `private_swiftui_state` | SARIF |
| stylelint | `--formatter json --output-file F` (`stylelint-config-standard` without project config) | converted |
| mypy | `--output json --show-error-end …` (`--ignore-missing-imports` without project config) | converted (JSON lines or text) |
| pyright | `--outputjson` | converted |
| tsc | per `tsconfig.json`: `--noEmit --pretty false -p …` (skipped without tsconfig) | converted |
| gitleaks | `dir`, or `git` with `--log-opts=<merge-base>..HEAD` in MR pipelines, full history with `secrets.full_history`/`--full-history`; `--report-format sarif --redact` | SARIF |
| grype | `dir:. -o sarif`; DB version from `grype db status -o json` → `db_versions.grype` | SARIF |
| syft | `scan dir:. -o cyclonedx-json` (not on MR pipelines) | SBOM (`sbom`) |
| osv-scanner | `scan source -r --format sarif` | SARIF |
| checkov | `-d <path> -o sarif --soft-fail --skip-download` | SARIF |
| hadolint | `-f sarif --no-fail <Dockerfiles>` | SARIF |
| shellcheck | `-f json1 <scripts>` | converted |
| lizard | `--csv -l <detected languages>` (Python, JavaScript, TypeScript, Go, Swift, Objective-C), functions with CCN > 15 → `lizard:CCN` (note ≤ 20, warning ≤ 30, error above) | converted |
| jscpd | `--reporters json`, each duplicate → `jscpd:duplicate` (the fragment is not copied) | converted |
| `sarif_import` | SARIF files listed in the yml, category from the yml (default `import`) | SARIF |

## Normalization (reproducibility)

The same commit scanned with the same pinned tool versions produces byte-identical SARIF and the
same hash, whether the reports were imported from pipeline steps or produced by local runs.
`internal/normalize` applies, per run:

* **Volatile data removed**: invocation timestamps and every `*TimeUtc`, `automationDetails.guid`,
  `runGuid`, `correlationGuid`, machine/account/process ids, working directory, command line,
  environment, `artifacts`, `ruleIndex`, run `properties`; `executionSuccessful` and execution
  notifications stay. Absolute paths of the repository (and of the CLI's temp dir) are removed from
  messages and properties.
* **Paths**: every `artifactLocation.uri` (results and related locations) is relative to the
  repository root, `/`-separated, with `uriBaseId: "%SRCROOT%"`; `file://` URIs, `uriBaseId`
  mappings, percent-encoding and root-relative paths (`/requirements.txt`) are resolved.
  `originalUriBaseIds` = `{"%SRCROOT%": {"description": {"text": "The repository root."}}}` (no
  absolute path).
* **Exclusions**: results in `paths.exclude` (doublestar globs; a plain directory name matches
  everything below it) and in `.git/**`, `.leuchtfeuer/**`, `**/node_modules/**` are dropped.
* **Rules that do not apply to tests**: Bandit `B101` and Ruff `S101` (`assert` used) are dropped in
  test files: `test/`, `tests/`, `__tests__/` and `spec/` directories, `test_*.py`, `*_test.py`,
  `conftest.py`, `*_test.go`, `*.test.*`, `*.spec.*` and `*_spec.rb` (`normalize.TestFileRules`,
  `normalize.TestPatterns`). In production code they still count.
* **Secrets** (tool `gitleaks` or category `secrets`): snippets become `****`, `Secret`/`Match`
  properties are removed, the secret is masked in messages, gitleaks' author/e-mail/date/commit
  message fingerprints are dropped (the commit SHA stays), and
  `properties["leuchtfeuer/secretHash"]` = SHA-256 of the raw secret. Gitleaks runs with
  `--redact`; the raw secrets for hashing come from a second, unredacted JSON pass that is streamed
  into the CLI's memory only (never written to disk, never uploaded).
* **Suppressions**: `leuchtfeuer:ignore <rule> <reason>` in a comment (`#`, `//`, `/* */`, `--`,
  `<!-- -->`) on the flagged line or the line above suppresses results whose `<tool>:<ruleId>` or bare
  `ruleId` matches `<rule>` (`*` wildcard). The reason is mandatory: a comment without reason does
  not suppress and produces a warning. `ignore:` entries of `.leuchtfeuer.yml` (rule pattern,
  optional doublestar `paths`, reason) suppress as `external`. Suppressed results are kept and carry
  `suppressions: [{"kind": "inSource" | "external", "justification": "<reason>"}]`.
* **Sorting**: results by (ruleId, uri, startLine, startColumn, message text; ties by their canonical
  JSON), rules by id (only rules referenced by results are kept), notifications by text.
* **Level**: missing levels are filled from the rule's default configuration (else `warning`).
* **Canonical JSON**: object keys sorted, no insignificant whitespace, UTF-8 without HTML escaping.
  The SARIF set hash printed by `run` is the SHA-256 of the canonical JSON of one SARIF log that
  contains all runs ordered by tool id.

### Fingerprint

```
partialFingerprints["leuchtfeuer/v1"] =
  hex(sha256(tool + "\x00" + ruleId + "\x00" + uri + "\x00" + hex(sha256(region))))
```

* `tool` is the catalog tool id (`ruff`, …) or the `sarif_import` tool name.
* `region` is the text of lines `startLine..endLine` (at most 20 lines) read from the file, with every
  whitespace run collapsed to one space and trimmed. Moving code (line shifts, re-indentation) keeps
  the fingerprint.
* If the file cannot be read or the result has no region, the message text (whitespace collapsed)
  is used instead.
* For secrets with a secret hash, the region is the secret hash, so a secret keeps its identity when
  the surrounding line changes or the finding comes from Git history.
* If several results in a run produce the same fingerprint, the first one (in sorted order) keeps it
  and the n-th repeat gets `hex(sha256(<same input> + "\x00" + n))`.

## Development

```sh
cd cli
make test          # go test ./...
make lint          # go vet ./... + gofmt
make build         # static binaries (CGO_ENABLED=0) for linux/darwin × amd64/arm64 in dist/
make smoke         # host build + version, init --detect, run --no-upload on testdata/fixture-repo
go generate ./...  # refresh the embedded copies of contracts/tool-catalog.json and the config schema
```

The module needs Go 1.27 (`GOTOOLCHAIN=auto` downloads it). The embedded copies of the catalog
(`internal/catalog/tool-catalog.json`) and the schema (`internal/config/leuchtfeuer-config.schema.json`)
are committed; tests fail when they differ from `contracts/`. Converter fixtures in
`internal/sarif/testdata` are real outputs of the pinned tool versions; the normalization golden file
is regenerated with `go test ./internal/normalize -update`.
