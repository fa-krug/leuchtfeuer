# Leuchtfeuer user guide

For developers and their coding agents. Leuchtfeuer runs scanners in your pipeline, fails it only on
new problems and sends every problem as an event with a ready fix prompt. You work with it in the web UI
or through the `leuchtfeuer` CLI; everything they show is also in the [HTTP API](api.md).

## Concepts

| Term | Meaning |
| --- | --- |
| Project | A product or service. Groups repositories, carries the five KPIs, lists the OpenTelemetry service names whose error logs belong to it |
| Repository | A GitHub repository or GitLab project (`owner/repo`, `group/sub/repo`) registered with `leuchtfeuer init` |
| Scan | One pipeline upload for one commit: normalized SARIF with its hash, tool and profile versions, gate verdict |
| Finding | One problem at one place, identified by a fingerprint that survives line shifts |
| Baseline | The scan a new scan is compared with: the merge base on the target branch. Findings not in it are **new** |
| Legacy | Findings that existed at onboarding (or when a scanner was added). They count in the grades and never block |
| Gate | A rule of the profile that decides whether a pipeline passes. Only new findings count |
| Profile | The measurement rules on the server: enabled tools, severities, gates, thresholds. Versioned |
| Problem | Something to fix: a failed gate, a vulnerable package, a failed pipeline, an error pattern. Open until fixed, triaged or dismissed |
| Event | The notification of a problem with `summary`, `details`, `prompt`, `handoff` and `url` (the problem's page) |
| Prompt, handoff | The prompt is the full Markdown fix instruction of a problem (what is wrong, where, how to verify); the handoff is its short form, a few lines to pass to a person or a coding agent, naming `leuchtfeuer prompt <id>` |
| SBOM | Software bill of materials: the list of packages a build contains (CycloneDX). The daily check matches it against vulnerability databases |
| DAST | Dynamic application security testing: scans and attacks against a running staging deployment, on the daily schedule |

## The web UI

Open the server's address and log in with the user an admin created for you. At the first login you
replace the initial password; nothing else opens before that. A session lasts 30 days after its last use,
so a phone stays logged in for the notification links. The UI loads nothing from other hosts and follows
the system's light or dark mode. Times show in your browser's local time, recent ones relative ("5 minutes
ago"); hovering shows the exact time in UTC (without JavaScript, UTC is shown).

| Page | What you do there |
| --- | --- |
| Overview (`/`) | your projects: the grade of each KPI (security, reliability, maintainability, coverage, supply chain; A best, E worst), the last gate, the open problems; "Waiting for the first scan" until a pipeline uploaded; the newest open problems. With no project: "Add a project". Admins also see a first-run checklist (public URL, SMTP, users, first project, first scan) until everything on it is done or an admin chooses **Finish setup** |
| Project, Overview tab (`/projects/<id>`) | the KPIs, repositories (path, provider, default branch, last scan, gate), the five newest open problems and the new findings counted by severity (each count opens the Findings tab filtered by it). A project without repositories leads with "Add a repository" |
| Project, Problems tab (`/projects/<id>/problems`) | the project's open problems, newest first, 50 a page; the inbox (`/inbox?project=<id>`) acts on several at once and shows closed ones |
| Project, Findings tab (`/projects/<id>/findings`) | the findings on the default branches with search, filters (repository, new or all, status, severity, tool), links to the code and triage, 50 a page |
| Project, Settings tab (`/projects/<id>/settings`) | members, log services, subscriptions and gates |
| Add a repository (`/projects/<id>/repositories/new`) | maintainers register an existing repository and get its CI setup (below) |
| Repository (`/repositories/<id>`) | the latest scans and the [dependency holds](#holding-a-dependency-back); until the first scan arrives, the setup steps again. Maintainers regenerate the CI file, create or revoke CI tokens and add or remove holds |
| Problem (`/problems/<id>`) | the page every notification links to: summary, project, repository and branch, the handoff and the full prompt with Copy and Share (the phone's share sheet; Copy where sharing is not available), **Fixed**, **Dismiss** and, once closed, **Reopen**, and the history (admins also see where each event was sent) |
| Inbox (`/inbox`) | the problems you can see, by state (Open, Closed, Fixed, Dismissed, Triaged, All), project and type; select several to Mark fixed, Dismiss or Reopen them at once. The Inbox link in the menu shows how many problems are open |
| Profile (`/profile`) | your projects and roles, your password, your personal tokens, **My notifications** (e-mail subscriptions to your projects) and how to install and log in the CLI from this server |

Ids show their first 8 characters, the short id the CLI accepts; the full id is in the tooltip. Every
change you make in the UI goes through the same rules as the API and is recorded in the audit log with
your name.

**Findings in the UI.** The project's Findings tab lists its findings (new ones, or all); they can be
searched (rule, file, route or message) and filtered by repository, status (open, triaged, false positive, accepted risk, won't fix,
fixed), severity and tool; the list shows its range ("51–100 of 230") with Previous and Next. A finding's
location links to the line in the repository on GitHub or GitLab, at the commit it was last seen at.

Ids show their first 8 characters, the short id the CLI accepts; the full id is in the tooltip. Every
change you make in the UI goes through the same rules as the API and is recorded in the audit log with
your name.

**Triage in the UI.** Under each finding, Triage records false positive or won't fix (with a reason) or
accepts the risk (with a reason and an "Until" date, which accepting a risk requires); a triaged
finding has Reopen. Viewers may triage.

**Members.** Maintainers add a user by user name as `viewer` or `maintainer` and remove members under
the project's Settings tab; admins get the user names suggested as they type. Admins see every project
and are not listed.

**My notifications.** On your profile page, every user (viewers too) can subscribe to the events of
their own projects by e-mail: the mails go to your user's e-mail address, which only an admin can set. Pick a project and the event types; Pause, Enable and Delete manage them. The same from the CLI:
`leuchtfeuer subscribe email --me --project shop`. Other subscriptions (webhooks, other addresses) are
the maintainers' (project Settings tab) and admins' business.

### Adding a repository in the UI

Without a clone at hand, "Add a repository" does what `leuchtfeuer init` does, except writing files:
choose GitHub or GitLab, give the path (`owner/repo`, `group/sub/project`) or paste the repository's web
or clone URL (`https://…`, `ssh://…`, `git@host:group/repo.git`), the web URL (for GitHub Enterprise or a
self-hosted GitLab) and the default branch, and tick the languages the repository contains. From a
pasted URL the path and the web URL are derived and credentials dropped; `github.com` and `gitlab.com`
choose the provider. Paths with spaces, `:` or `..` and web URLs that can't be read as http(s) addresses
are refused. Optionally paste your current CI file (it comes back with the Leuchtfeuer jobs merged in) and
your `.leuchtfeuer.yml` (kept; a `dast.target` adds the DAST job). The result page shows, each with Copy
and Download (it first warns when the server address CI would get looks unreachable or insecure: no
public URL set, an `example.*` address, `localhost` or a loopback, private or plain `http://` address;
fix it under Admin, Settings or with `LEUCHTFEUER_PUBLIC_URL`):

1. the CI token, **shown once**, and where it goes: the secret (GitHub) or masked variable (GitLab)
   `LEUCHTFEUER_TOKEN` and the variable `LEUCHTFEUER_URL`, with the exact `gh secret set` /
   `gh variable set` or `glab variable set` commands (the token command asks for the value, so it stays
   out of your shell history);
2. the files to commit: `.github/workflows/leuchtfeuer.yml` (GitHub) or the jobs to merge into
   `.gitlab-ci.yml` (GitLab), `.leuchtfeuer.yml`, `.githooks/pre-commit` and the
   [agent skill](#agent-skill);
3. GitLab: the daily pipeline schedule to create (description, cron in UTC, target branch, variable
   `LEUCHTFEUER_TRIGGER=schedule`), with a ready `glab schedule create …` command, and the optional
   CI/CD variable `LEUCHTFEUER_GITLAB_TOKEN`, so failed pipelines report their job logs
   ([GitLab tokens](#gitlab-tokens));
4. the one-line alternative in a clone: `leuchtfeuer init --project <name> --no-token` (the CI token
   exists already, so `--no-token` keeps it from creating a second one).

The repository page repeats these steps until the first scan arrives.

Lost the token? Create a new one on the repository page and revoke the old one.

## Set up the CLI

`install.sh` (repository root, POSIX `sh`) installs the CLI with its alias `lfr`. It detects the
platform, checks every download against its sha256 and installs to `~/.local/bin` (`--dir` or
`LEUCHTFEUER_INSTALL_DIR`); it prints a hint when that directory is not on `PATH`. Pick a source:

```bash
# from your server, which also serves the script (your profile page shows both lines)
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com
# from your server, so the CLI matches the server's version (linux, darwin; amd64, arm64)
sh install.sh --from https://leuchtfeuer.example.com
# from the latest GitHub release (linux, darwin, windows in Git Bash; amd64, arm64)
curl -fsSL https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/install.sh | sh
# the same while the repository is private
gh api -H "Accept: application/vnd.github.raw" repos/fa-krug/leuchtfeuer/contents/install.sh | sh
# a fixed release, or the server option with the script piped in
curl -fsSL https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/install.sh | LEUCHTFEUER_VERSION=v0.1.0 sh
curl -fsSL https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/install.sh | sh -s -- --from https://leuchtfeuer.example.com
```

With `--from` the script downloads `/api/v1/downloads/cli/<os>/<arch>` and checks it against
`/api/v1/downloads/cli/SHA256SUMS`. Otherwise it reads the release's `checksums.txt` first and takes
the archive `leuchtfeuer_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) of that release. When `gh`
is installed and logged in, it downloads with `gh release download`, which also works for a private
repository; otherwise it uses curl or wget on the public release URLs (`LEUCHTFEUER_RELEASES_URL`
points at a mirror of `https://github.com/fa-krug/leuchtfeuer/releases` instead). Run it again to
update. `checksums.txt` is signed keyless with cosign; the release notes show the `cosign verify-blob`
command. At the end it prints the next step: `leuchtfeuer login --url <server>` (the `--from` server, if
given).

### Update the CLI

`leuchtfeuer update` replaces the CLI with the build its server serves (the server of the people
commands: `LEUCHTFEUER_URL`, else `url` in the config file; no token needed). It downloads
`/api/v1/downloads/cli/<os>/<arch>`, checks it against `/api/v1/downloads/cli/SHA256SUMS`, runs it once
and then renames it over the file the CLI was started from (the `lfr` link keeps working). Two
releases are compared by version, and an older server changes nothing. A server that follows a branch
reports the same version (`main`) for every build, so there the Git commits decide: the CLI is updated
whenever it was built from another commit than the server. A CLI built from a working tree is left alone.
`--check` only tells, `--force` installs the server's build in every case; `--json` prints `current`,
`current_revision`, `latest`, `latest_revision`, `server`, `update_available`, `updated` and `path`.
Without the right to write the CLI's directory it says so and names the installer
(`--dir ~/.local/bin`); on Windows update with `install.sh` from the GitHub release.

A command you run in a terminal ends with a notice when the server runs a newer build than the CLI:
`ℹ leuchtfeuer 0.5.0 is available (this CLI is 0.4.1): run leuchtfeuer update`. The CLI asks the
server's `GET /api/health` (without a token, at most once a day per server, remembered in
`leuchtfeuer/update-check.json` in the user cache directory) while the command runs. Never in CI, when
stderr is no terminal (agents, pipes), with `--quiet`, for the CI and git hook commands, or with
`LEUCHTFEUER_NO_UPDATE_CHECK=1`. `leuchtfeuer doctor` shows the server's build as well.

You need a user (an admin creates it, with an initial password you change at the first login) and a
membership in your projects: `viewer` sees a project, triages its findings and closes its problems;
`maintainer` also onboards repositories and manages the project. A user who is a member of no project
sees none; any user may create a project (scope `write`) and becomes its maintainer.

### Log in

```bash
leuchtfeuer login --url https://leuchtfeuer.example.com
```

`login` opens `<server>/cli/login` in your browser: you log in to the web UI if needed (the first login
asks for a new password first) and confirm "Allow the Leuchtfeuer CLI on cli@<host> to act as <you>?". The
browser hands a one-time code back to the CLI on your machine (`127.0.0.1`), which exchanges it for a
personal token named `cli@<host>` (scopes `read` and `write`, `admin` for admins). Without a browser on
that machine (a server over SSH, Linux without a display) or with `--device`, the CLI shows a code like
`WXYZ-2345` and the address `<server>/cli/device`: open it on any device where you are logged in, enter the
code and allow it. Deny if you did not just start a login. Logging in again on the same machine replaces
its token. The protocol is in the [API reference](api.md#browser-login-for-the-cli). `login` checks the
address first and says so when it is no Leuchtfeuer server (or one too old for the browser login: update
it, or use `--with-password`), and ends with a `Next:` hint.

The token, the URL, your user name and the actor go to `~/.config/leuchtfeuer/config.toml` (or
`$XDG_CONFIG_HOME/leuchtfeuer/config.toml`, or the file `LEUCHTFEUER_CONFIG` names), readable by you only
(mode 0600). Other keys in the file stay. Your profile page in the web UI lists the token, and
`leuchtfeuer logout` revokes it. `LEUCHTFEUER_URL` and `LEUCHTFEUER_TOKEN` in the environment win over the
file.

**Without the browser, and for scripts.** `leuchtfeuer login --with-password` asks for your user name and password
in the terminal (and for a new one when it has to be changed); `--username <name> --password-stdin` reads
the password from standard input and asks nothing; `--token-stdin` saves a token you already have (one
created on your profile page, by an admin, or `POST /api/v1/auth/token`, see the
[API reference](api.md#authentication)). The file then looks like this:

```toml
url   = "https://leuchtfeuer.example.com"
token = "lfp_example0000000000000000000000"
actor = "Jane Doe"   # optional: the person behind the token, recorded with every change
```

**Where URL and token come from.** People and agent commands (`status`, `inbox`, `init`, …, and shell
completion) take the URL from `LEUCHTFEUER_URL`, else `url` in the config file, and the token from
`LEUCHTFEUER_TOKEN`, else the config file. They never use `server:` in `.leuchtfeuer.yml`: it comes with
whatever repository is checked out, and your personal token must not go to a server a clone names. The
CI commands (`run`, `daily`, `report-failure`, `sbom`, `dast`) use only `LEUCHTFEUER_URL` (else
`server:`) and `LEUCHTFEUER_TOKEN`. The saved token is only sent to the URL it was saved with; against
another URL the command stops (exit 3) and tells you to log in there. A URL without a scheme gets
`https://` (`http://` for `localhost`); URLs are compared with scheme and host in lower case and without
a default port.

`leuchtfeuer doctor` checks the settings (and which URL each kind of command uses, when they differ),
the server, the token and the scanners; outside CI a scanner that is not installed is only noted, since
the pipeline runs each one in its image. `--json` prints its checks. A server that does not answer gives
`cannot reach <url> (<cause>): <Go's error text>` with where the URL came from; `--timeout 2m` (or
`LEUCHTFEUER_TIMEOUT`) gives a slow server more than the default 30 seconds per request. CI commands
ignore `LEUCHTFEUER_TIMEOUT` (their uploads wait up to 5 minutes unless `--timeout` is given).

Every command takes `--json`. Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | a quality gate or check failed (`run`, `precommit`, `doctor`) |
| 2 | a usage error (it ends with `see 'leuchtfeuer <command> --help'`) or another error |
| 3 | not logged in, or not allowed |
| 4 | not found (an unknown project, id or prefix) |
| 5 | the server is unreachable or did not answer in time |

With `--json`, a failed command prints one line on stderr: `{"error":{"code":"…","message":"…","hint":"…"}}`
(`code`: `check_failed`, `usage`, `error`, `unauthenticated`, `forbidden`, `not_found`, `unreachable`,
`timeout` or `cancelled`), so an agent can tell a missing login from a typo. A coding agent that works
for you can send `--actor` (or `LEUCHTFEUER_ACTOR`) so changes record who it acted for.
`leuchtfeuer completion bash|zsh|fish|powershell` prints shell completion, which also completes flag
values, project names and event ids.

## Onboarding a repository

In a clone, as a maintainer of the project (or to create it), with a token of scope `write`:

```bash
leuchtfeuer init                                   # project = the repository's name
leuchtfeuer init --project shop --services 'shop/*'
leuchtfeuer init --detect                          # only show the detected stack (JSON), change nothing
```

1. detects the stack (languages, package managers, Dockerfiles, IaC, test projects);
2. finds the repository by its provider and path (from the git remote, or `-r/--repo` with a path or a
   pasted web or clone URL; a registered clone keeps its project unless `--project` names another) or
   registers it, creating the project when missing;
3. asks the server for the pipeline and writes it: GitHub `.github/workflows/leuchtfeuer.yml` (with
   its daily schedule), GitLab your `.gitlab-ci.yml` with the Leuchtfeuer stage and jobs merged in
   (your jobs, comments and settings stay), plus `.leuchtfeuer.yml`, `.githooks/pre-commit` and the
   [agent skill](#agent-skill). An
   existing `.leuchtfeuer.yml` goes along: with a `dast.target` the pipeline gets the DAST job;
4. creates the repository's CI token (`lfci_…`) and stores it: GitHub with `gh` (secret
   `LEUCHTFEUER_TOKEN`, variable `LEUCHTFEUER_URL`), GitLab with `glab` (masked variables). Without the
   tool it prints the commands;
5. GitLab: creates the daily pipeline schedule (variable `LEUCHTFEUER_TRIGGER=schedule`) with your
   `GITLAB_TOKEN` (scope `api`), or prints how ([GitLab tokens](#gitlab-tokens)).

### GitLab tokens

A GitLab project uses two GitLab tokens, both optional, for different jobs. Neither goes to the
Leuchtfeuer server, which never calls GitLab.

| Token | Where | Scope | What for |
| --- | --- | --- | --- |
| `GITLAB_TOKEN` | your shell, when you run `leuchtfeuer init` | `api` | creates the daily pipeline schedule through GitLab's API, once. Without it `init` prints how to create the schedule by hand (or the web UI's "Add a repository" shows it) |
| `LEUCHTFEUER_GITLAB_TOKEN` | a masked CI/CD variable of the project (Settings, CI/CD, Variables) | `read_api` | lets `leuchtfeuer report-failure` read the failed jobs' logs, so `pipeline_failed` events carry a diagnosis from the log. Without it the report has the failed jobs' names only |

Use a project access token (scope `read_api`, role Reporter or higher) or a personal one; the CI/CD variable
is set with `glab variable set LEUCHTFEUER_GITLAB_TOKEN --masked` (the value on standard input). On
GitHub neither is needed: the workflow's own `GITHUB_TOKEN` reads the logs.

It never commits or pushes. Review the files, commit and push. The first pipeline marks everything it
finds as legacy. To check the whole git history for secrets once, set `secrets.full_history: true` for
one pipeline (or run `leuchtfeuer run --full-history --no-upload` locally).

Run `leuchtfeuer init` again after the stack or the profile changed: it regenerates only the
Leuchtfeuer jobs and keeps yours. An existing `.leuchtfeuer.yml` is kept (`--force` replaces it).
`--offline` only writes a commented `.leuchtfeuer.yml` from the local detection.

## The pipeline and the gate

Every pipeline runs:

* **one job per scanner image**: each tool runs in its vendor's public image at the version pinned
  in the tool catalog and leaves a raw report in `.leuchtfeuer/reports/`. The Node job installs the
  dependencies of every Node project (a monorepo's `server/`, `web/` … as well as the root), runs
  ESLint in each directory with its own ESLint config (one report per project, merged on upload) and
  tsc on every `tsconfig.json`, each with the project's own ESLint or TypeScript. Without any ESLint
  config, ESLint is skipped with that reason;
* **test jobs** (`lf-test-…` on GitHub, `leuchtfeuer:test:…` on GitLab): `init` copies a test job whose
  reports would not reach the `leuchtfeuer` job (and disables the original, so the tests run once and still
  fail the pipeline) or adds one for tests no job runs. They run your test command with coverage and a
  JUnit report written to `.leuchtfeuer/tests/<job>/junit/` (coverage to `…/<job>/<format>/`); the
  `leuchtfeuer` job downloads that directory and the CLI reads `.leuchtfeuer/tests/*/junit/*.xml` in CI
  even when `.leuchtfeuer.yml` does not list it. The JUnit report per runner:

  | Runner | JUnit report |
  | --- | --- |
  | pytest | `--junitxml` |
  | Vitest (`vitest` in the test script, or called directly) | `--reporter=junit --outputFile.junit=…`, plus `--reporter=default` unless the command names its own reporter |
  | Jest, `react-scripts test` | `--reporters=jest-junit` with `JEST_JUNIT_OUTPUT_FILE`, only when `jest-junit` is a dependency (else none, the job's outcome says so) |
  | `go test` | gotestsum runs the same `go test` and exits with its code; it is downloaded at the version and sha256 pinned in the tool catalog (through the download mirror). When the download or the check fails, `go test` runs as written without a report. `go test -json` stays as it is |
  | `swift test` | `--xunit-output` (XCTest results only with `--parallel`, Swift Testing results always) |
  | `xcodebuild test`, `ng test` | none: convert the `.xcresult` bundle or add a JUnit reporter to the Angular test target yourself and list the file under `reports.junit` |

  Vitest also gets `--coverage.reportOnFailure`, so a failing test still leaves its coverage report (the
  other runners write theirs anyway). A command that already writes a JUnit report keeps it. Test jobs an older
  Leuchtfeuer wrote get the JUnit options (and Vitest's `--coverage.reportOnFailure`) when the pipeline is regenerated (the daily standard check reports them as outdated until then);
  your own test jobs are never changed. With JUnit reports, "No failing tests" and "No skipped tests" are
  evaluated instead of "not evaluated (No test reports uploaded)";
* **the `leuchtfeuer` job**: downloads the CLI from your server (checked against its `SHA256SUMS`),
  runs Gitleaks itself, imports and normalizes the reports, uploads them with commit metadata and runs
  `leuchtfeuer run --trigger <push|merge_request|schedule>`. It waits for the gate and exits 0 or 1;
* **on the daily schedule**, after the scan: `leuchtfeuer daily`. It reports Grype's matches on the
  SBOM (`cve_new`), the outdated direct dependencies and [base images](#base-image-updates)
  (`dependencies_outdated`; packages held back by a [dependency hold](#holding-a-dependency-back) are
  listed apart and raise no event) and the committed CI file
  with `.leuchtfeuer.yml`, which the server compares with the pipeline it generates
  (`pipeline_standard`, with the diff), and the branches of the remote (`git ls-remote --heads origin`):
  findings and gate problems of branches that ended are closed. When `.leuchtfeuer.yml` has
  `dast.target`, the DAST job runs `leuchtfeuer dast run` in the Leuchtfeuer DAST image
  (`dast_findings`). On GitHub a manual run (Run workflow) runs like the scheduled one, so you can try
  the daily checks at any time;
* **when the pipeline failed**: `leuchtfeuer report-failure`. It sends the failed jobs with the
  masked end of their logs and the CI file; the server diagnoses them and raises `pipeline_failed`.
  GitHub reads the logs with `GITHUB_TOKEN` (`actions: read`), GitLab with `LEUCHTFEUER_GITLAB_TOKEN`
  (`read_api`, see [GitLab tokens](#gitlab-tokens)) when set, else it sends only the job names.

On GitLab the `leuchtfeuer` stage runs before your deploy stages, so a failed gate stops a deploy.

A newer pipeline cancels the running one only for the same pull or merge request. Pipelines of the
default branch, scheduled pipelines and manual runs always finish, so a push never cuts off the daily
checks or the gate of the default branch. GitHub: the workflow's `concurrency` cancels only pull
request runs (a workflow generated with an older `concurrency` gets the new one when it is
regenerated); GitLab: `rules:interruptible` marks only merge request pipelines interruptible for
auto-cancel (GitLab 16.10 or later).

### Base-image updates

The daily dependency check also reads the `FROM` lines of the repository's Dockerfiles (`Dockerfile`,
`<name>.Dockerfile`, `Dockerfile.<name>`; every stage of a multi-stage build) and asks each image's registry
for a newer tag of the same line. An outdated image is reported with the dependencies as ecosystem `docker`:
the image as the `FROM` line names it, the current and the newer tag, and the Dockerfile. The fix prompt says
to change the tag in the `FROM` line; the merge request's pipeline builds the image and so verifies the tag.

* **Which tags count.** Only patch-style tags are checked: at least three version numbers (`3.12.7`,
  `22.11.0-alpine3.20`, `v1.4.2`). The newer tag has the same major and minor version, the same number of
  version numbers and the same variant after the dash: `3.12.7-slim` becomes `3.12.9-slim`, never
  `3.13.1-slim` or `3.12.9-bookworm`. Pre-releases (`-rc1`, `-beta`, `3.13.0b1`) never count. Tags with
  fewer numbers (`24-alpine`, `3.12-slim`, `22.04`) already follow their line or would need a new major or
  minor version, so they are left alone, as are `latest` and named tags such as `bookworm`.
* **Left out:** `scratch`, references to an earlier stage (`FROM build`), references made of build
  arguments (`FROM $BASE`), images pinned only by digest (`image@sha256:…`). A tag with a digest next to it
  is checked; the prompt says to replace the digest with the new tag's.
* **Registries.** Docker Hub, ghcr.io, registry.gitlab.com and any registry with the OCI distribution API
  (`/v2/<name>/tags/list`, pages followed through the `Link` header). Requests are anonymous with the
  registry's token flow. The project's own registry is asked with the CI's credentials: on GitLab
  `CI_REGISTRY` with `CI_REGISTRY_USER` and `CI_REGISTRY_PASSWORD` (else the job token `CI_JOB_TOKEN`), on
  GitHub `GITHUB_TOKEN` for ghcr.io (add `GITHUB_TOKEN: ${{ github.token }}` and `packages: read` to the
  workflow for private images). Credentials go only to that registry and its token service.
* **Limits.** Only https; a redirect must stay on the registry's host, and the token service must be on the
  registry's host or its site (`registry.gitlab.com` → `gitlab.com`, `registry-1.docker.io` →
  `auth.docker.io`). At most 50 images and 150 requests per check, 15 seconds per request, three minutes in
  all. An image whose registry cannot be read counts as up to date, with one warning per registry; a
  private image without credentials is skipped silently.
* **Image mirror.** With an image mirror (`LEUCHTFEUER_IMAGE_MIRROR` in the job's environment, else the
  server's image mirror setting) the tags are read through it, the way the generated pipelines pull their
  images: `python` as `<mirror>/library/python`, `ghcr.io/astral-sh/uv` as `<mirror>/ghcr.io/astral-sh/uv`.
  A pull-through cache lists only the tags it has cached.
* **No cooldown.** The registry API has no publication dates, so the cooldown of the package check does not
  apply to base images.
* **Holds.** A base image is held back like a package: `leuchtfeuer deps hold docker:python --reason "…"`
  (entirely) or `--below 3.12.9` (newer tags from that version on are held).

### What fails the gate

Only **new** findings count: not in the baseline, not legacy, not suppressed, not triaged as false
positive, accepted risk or won't fix. The baseline of a merge request is the scan of the merge base
on the target branch. A branch without a merge request is compared with the default branch.

Default gates (an admin changes them in the profile):

| Gate | Passes when | On by default |
| --- | --- | --- |
| No new Critical or High findings | 0 new findings with severity ≥ high | yes |
| No new secrets | 0 new secret findings | yes |
| Coverage on changed lines at least 80% | from your coverage report (not evaluated without one) | yes |
| No failing tests | JUnit reports have no failures, no test job failed | yes |
| No new license violations | 0 new license findings | yes |
| At most 10 new findings on changed lines | ≤ 10 new findings ≥ low on the lines the change touches | yes |
| Overall coverage at least 60% | from your coverage report | yes |
| Overall coverage does not drop | at most 0.5 points below the latest earlier scan with complete coverage (no failing tests or failed test job, at least as many coverage reports); not evaluated without one | yes |
| No skipped tests | JUnit reports have no skipped tests | yes |
| No release image with a fixable Critical CVE | release images only | yes |
| No new Medium or higher security findings | | no |
| No new Medium or higher reliability issues | | no |
| No new vulnerable dependencies (High or higher) | | no |
| No new Medium or higher IaC misconfigurations | | no |
| Test reports are uploaded | at least one JUnit report | no |
| No release image with a fixable High CVE | release images only | no |

A gate with nothing to judge (no coverage report) is **not evaluated** and passes. An **advisory**
gate is shown but never fails.

When the gate fails, the job summary (`$GITHUB_STEP_SUMMARY`) or the job log shows the fix prompt of
the `gate_failed` event, and the server sends the event to the subscriptions. GitLab gets a Code
Quality report, GitHub annotations on the changed lines.

A **scheduled** scan of the default branch never fails on new findings: they are reported as
`findings_new` instead.

### Running it locally

```bash
leuchtfeuer run --no-upload                         # run the installed scanners, write .leuchtfeuer/
leuchtfeuer run --no-upload --changed-against main  # what the gate would weigh on your branch
```

Scanners that are not installed on your machine are skipped and listed once in the summary
(`skipped: not installed`); the pipeline runs each one in its own image.

## Findings and triage

```bash
leuchtfeuer findings --project shop                       # open and confirmed findings
leuchtfeuer findings --repo group/shop-api --branch feature/login --new
leuchtfeuer findings --project shop --severity critical,high --kpi security --json
```

`--state`, `--severity` and `--kpi` are checked (in any case) and an unknown value stops with the valid
ones; an unknown `--tool` only warns.

States: `open`, `confirmed`, `false_positive`, `accepted_risk`, `wont_fix` (set by triage), `fixed`
(gone from the default branch) and `branch_closed` (only seen on branches that ended), both set by
Leuchtfeuer.

A scanner that a repository no longer uses cannot show its findings gone, so the next scan of the default
branch closes them and says why: `fixed (no files)` when the repository has no file left that the scanner
checks, `fixed (tool disabled)` when it was switched off in `.leuchtfeuer.yml` or the profile. The second is
not a fix: the problem may still be in the code. Triaged findings of a disabled scanner keep their decision,
and a finding opens again when the scanner runs again and still reports it. The findings of a scanner that
failed or sent no report stay open.

Triage lives on the server and records the token's name, the actor and the reason:

```bash
leuchtfeuer triage 3f0c9a1b --false-positive --reason "test fixture, not a real key"
leuchtfeuer triage 3f0c9a1b 9a1b2c3d --wont-fix --reason "generated code"
leuchtfeuer triage 3f0c9a1b --accept-risk --until 2027-03-31 --reason "fixed with the next major"
leuchtfeuer triage 3f0c9a1b --reopen
```

An accepted risk needs a date. After it, the finding counts again and `accepted_risk_expired` is
raised. A triaged finding that comes back after a fix gets its decision back while it is still valid.

### Suppressions in the code

For decisions that belong to the code, suppress with a reason (mandatory, a directive without one
suppresses nothing):

```python
password = os.environ["DB_PASSWORD"]  # leuchtfeuer:ignore bandit:B105 read from env, not hard-coded
```

or in `.leuchtfeuer.yml` (`ignore:`, see below). Suppressed findings stay visible with their reason
and never count.

Asserts in tests need no suppression: the CLI drops Bandit `B101` and Ruff `S101` in test files
(`tests/`, `test/`, `__tests__/`, `spec/`, `test_*.py`, `*_test.py`, `conftest.py` and the like). In
production code they still count, because `python -O` strips asserts.

### Secrets

Secret findings never contain the secret: the CLI masks it before upload and sends only a SHA-256
hash. The fix for a leaked secret is to **rotate it** and remove it from the code. Suppressing does
not make it safe.

## Inbox, prompts and events

Every problem becomes an event. Subscriptions deliver events by webhook or email (a maintainer of the
project or an admin sets them up, see the [admin guide](admin-guide.md#subscriptions)). Clients without a
webhook read the inbox:

```bash
leuchtfeuer inbox                               # the latest event of every open problem
leuchtfeuer inbox --project shop --type gate_failed,bug
leuchtfeuer inbox --state closed --limit 20     # fixed, triaged or dismissed problems
leuchtfeuer inbox --all                         # every problem (--state all)
leuchtfeuer prompt 7d1e5a0c                     # the full fix prompt (Markdown)
leuchtfeuer prompt 7d1e5a0c --handoff           # the short version
leuchtfeuer prompt 7d1e5a0c | claude            # hand it to a coding agent
```

The **prompt** says what is wrong, where (files, lines, packages, jobs), the evidence, what done looks
like and how to verify it with the CLI. It never contains a secret value. The **handoff** is three
lines: the summary, where, and `leuchtfeuer prompt <id>` for the rest. `prompt` and `event` take an
event id, a problem id, a prefix of either, or the problem URL from a notification
(`leuchtfeuer prompt https://leuchtfeuer.example.com/problems/0b6f9a1e-…`). Only `prompt` takes a
shortened problem id: `event fixed|dismiss|reopen` need the event's id or prefix, the full problem id or
its URL (a mistyped prefix must not close another problem), and name the problem they change.

**Short ids.** Prompts and handoffs show event and finding ids by their first 8 characters
(`leuchtfeuer prompt 7d1e5a0c`, `leuchtfeuer triage 3f0c9a1b …`). Commands take such a prefix (at least 6
characters) or the full id; a prefix that matches more than one id is refused with the matches, so give more
characters. `--project` and `--repo` take a name or path, the full id, or the short id that
`project list` and `project show` print.

**Problem URL.** Every event and every notification carries `url`, the problem's page in the web UI
(`<public URL>/problems/<problem id>`): one stable link per problem, the same for all its events. It
opens for anyone who may see the project, after logging in, with Fixed, Dismiss and Reopen and the
handoff and prompt to copy or share. The API behind it is
`GET /api/v1/problems/{id}` (the latest event with its prompt) and `POST /api/v1/problems/{id}/state`
(`fixed`, `dismissed`, `open`), recorded in the audit log with your name.

**After the release.** While a problem is open, its page offers *Add the release step* above the prompt
(ticked by default). The prompt then ends with an *After the release* section: once the fix is merged and
deployed, the coding agent tells Leuchtfeuer that the problem is fixed, with `curl` or
`leuchtfeuer event fixed <problem URL> --token lfo_… --reason "released 1.4.2"`, and needs no login for it.
The page shows `<one-time-token>` there until you press Copy, Share or Download: then it creates a token
that can only mark this one problem fixed, works once and expires after 14 days, and puts it into the text
(further presses reuse it). Untick the box to copy the prompt without it. A problem that a scan closes first
stays closed; the token then changes nothing. The prompt of the event itself (`leuchtfeuer prompt`,
notifications) never carries a token.

**Repeat notifications.** A problem raised again within a few hours (6 by default) of a notification about it
is not sent to the same subscription again; it is still in the inbox. The first event of a problem is always
sent.

### When a problem closes

| Event | Closes by itself when |
| --- | --- |
| `gate_failed` | a later scan of the branch passes the gate |
| `findings_new` | its findings are fixed (triaged: when the rest is triaged) |
| `cve_new` | a later daily check matches nothing in the package (triaged: every match has a VEX decision) |
| `dependencies_outdated` | a later daily check reports nothing outdated (packages held back by a dependency hold do not count) |
| `pipeline_failed` | a later pipeline of the branch uploads its scan |
| `pipeline_standard` | a later check finds the CI file current |
| `dast_findings` | later staging scans don't find them |
| `bug` | the pattern is not seen for 24 hours after the service started logging with a new `service.version`, or for 7 days |
| `accepted_risk_expired` | its findings are fixed or triaged again |

A problem raises an event when it appears, when it comes back after a fix, and when something new
about it shows up (a new finding, vulnerability, package or failed job). Otherwise it only counts how
often it was seen. Close one by hand when no scan re-checks it (a bug fix is deployed), or when there
is nothing to do:

```bash
leuchtfeuer event fixed 7d1e5a0c --reason "fixed in 1.4.2"
leuchtfeuer event fixed https://leuchtfeuer.example.com/problems/0b6f9a1e-… --token lfo_… --reason "released 1.4.2"   # no login: the one-time token from the problem page
leuchtfeuer event dismiss 7d1e5a0c --reason "staging only"
leuchtfeuer event reopen 7d1e5a0c
```

A dismissed problem stays closed until something new about it is reported (a new finding, package,
vulnerability or failed job); being seen again does not reopen it. A dismissed `bug` never comes back by
itself: reopen it if the error matters again. Fixed problems come back when they are seen again. The
web UI's Inbox does the same for several problems at once (Mark fixed, Dismiss, Reopen).

### For coding agents

A typical loop for an agent with a `write` token in a clone of the repository:

1. `leuchtfeuer inbox --json` (or the event it was handed) and `leuchtfeuer prompt <id>`;
2. fix what the prompt names, run the verification it gives (`leuchtfeuer run --no-upload
   --changed-against <base>`, the project's tests);
3. commit and push; the next pipeline shows the fix and the problem leaves the inbox;
4. for a false positive: `leuchtfeuer triage <finding-id> --false-positive --reason "…"`, never a
   blanket suppression.

For `dependencies_outdated` the prompt names the update command per ecosystem, for example
`leuchtfeuer deps update --ecosystem npm --project-dir web`: it bumps the manifests and regenerates the
lock files in place (`--project-dir` is repeatable, `.` is the repository root; `--allow-major` also
takes new major versions). It applies the repository's dependency holds (below) and otherwise never talks
to the server. A dependency that cannot be upgraded yet gets a hold with the reason, not only a note in the
change description, so that the next agent does not try again. Base images (ecosystem `docker`) have no update command:
the prompt says to change the tag in each `FROM` line that names the image, and the merge request's pipeline
builds the image with it.

### Holding a dependency back

Some upgrades are blocked for a known reason: TypeScript stays below 7, say, because ESLint's TypeScript
plugin does not load under TypeScript 7 yet. A maintainer of the project records that on the server as a
**dependency hold** of the repository, with a reason (required), an optional ceiling and an optional end date:

```bash
leuchtfeuer deps hold npm:typescript --below 7 --reason "typescript-eslint does not support TypeScript 7 yet" --until 2027-03-01
leuchtfeuer deps hold pypi:sqlalchemy --below 2 --reason "the ORM layer still uses the 1.4 API"
leuchtfeuer deps hold go:github.com/spf13/cobra --reason "flag parsing changed, see #142"
leuchtfeuer deps hold docker:node --reason "the image is updated together with the frontend release"
leuchtfeuer deps holds                     # the active holds, with what the last daily check saw (--all: expired too)
leuchtfeuer deps unhold npm:typescript     # the package counts as outdated again
```

* The package is `<ecosystem>:<name>` with ecosystem `npm`, `pypi` (`uv` is accepted for it), `go` or
  `docker` (a [base image](#base-image-updates) as its `FROM` line names it, without the tag); only the first
  colon separates, so scoped npm packages, Go module paths and registry ports are written as they are.
  `pypi` names match however they are spelled. The repository is `--repo` (path or id), else the one of
  the current directory's Git remote `origin`.
* `--below 7` is an exclusive ceiling: `6.9.9` is still allowed, `7.0.0` and later are held. Without
  `--below` every newer version is held. Holding a package that has a hold already replaces it.
* `--until YYYY-MM-DD` ends the hold after that day (UTC). An expired hold no longer applies: the package
  is outdated again, and the fix prompt names the expired hold so that someone checks whether the blocker
  is gone. `deps holds --all` and the repository page still show it.
* `leuchtfeuer daily` reads the active holds from the server. A held package is listed as held, not
  outdated, and never raises `dependencies_outdated`; when only held packages are left, the problem closes.
  With a ceiling, the newest version under it is still proposed (TypeScript 6.x updates keep coming). The
  fix prompt lists held packages under "Held back" with their reason: leave them.
* `leuchtfeuer deps update` applies the holds when a personal token is configured (`leuchtfeuer login`) and
  the repository resolves from the root's Git remote: a package held entirely stays, one held below a version
  is updated at most to the newest version under it, both named in `skipped`. `--exclude` and `--target`
  win over a hold of the same package; `--no-holds` skips the lookup.
* The same on the repository page in the web UI (Dependency holds) and in the API
  (`/api/v1/repositories/{repo_id}/dependency-holds`). Viewers see the holds; adding, changing and removing
  one needs the maintainer role, and every change is recorded in the audit log.

## Status and KPIs

```bash
leuchtfeuer status                    # every project: grades, last gate, open problems
leuchtfeuer status --project shop     # one project, its open problems and latest scans
```

`status --json` prints `{"total": …, "items": […]}`, like `findings` and `inbox`; a grade or gate
that does not exist yet is `null`.

Each repository and project gets five grades from **A** (best) to **E**; `-` means no data. Only open,
unsuppressed findings on the default branch count, legacy included. Defaults (the admin may change
the thresholds):

| KPI | Measured as | A | B | C | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| Security | worst severity of open security findings, plus open dynamic findings of the staging target | ≤ info | low | medium | high | critical |
| Reliability | worst severity of bug-type findings; a failing test counts as high | ≤ info | low | medium | high | critical |
| Maintainability | debt points per 1,000 lines (critical 10, high 5, medium 2, low 1) | ≤ 5 | ≤ 10 | ≤ 20 | ≤ 50 | > 50 |
| Coverage | line coverage from Cobertura, LCOV or Go reports | ≥ 80% | ≥ 70% | ≥ 50% | ≥ 30% | < 30% |
| Supply chain | worst of license violations (high), dependencies with a fix available (low), CVEs in active release images | none | low | medium | high | critical |

A project's grade is the worst grade of its parts. The server keeps a daily history point per
project (`GET /api/v1/projects/{id}/kpis` returns the trend). Until a repository's default branch has a
finished pipeline scan, it has no grades: the same answer lists each repository with
`default_branch_scanned` and `last_default_branch_scan_at`.

## Agent skill

`leuchtfeuer init` also writes a skill for coding agents, the same file at
`.claude/skills/leuchtfeuer/SKILL.md` (Claude Code) and `.agents/skills/leuchtfeuer/SKILL.md` (other
agents). Commit it: agents working in the repository then know how Leuchtfeuer works and use the CLI
for it. They read a failed gate's new findings, get a problem's fix prompt (`leuchtfeuer prompt`), check
staged changes (`leuchtfeuer precommit`), suppress or triage a finding only with a reason, and hold back a
dependency that cannot be upgraded yet with `leuchtfeuer deps hold … --reason` instead of retrying it. Running
`init` again updates it while its frontmatter has the line `generated-by: leuchtfeuer init`. Delete that
line to keep your own edits. The profile's `developer_hooks.agent_skill` (on by default) decides
whether `init` writes it.

## Checks before commit

`leuchtfeuer init` writes `.githooks/pre-commit`. Git never runs hooks that arrive with a clone, so
every developer activates it once per clone:

```bash
sh .githooks/pre-commit install      # or: leuchtfeuer hook install; leuchtfeuer hook uninstall removes it
```

It covers every worktree, and pulls update the check. The hook takes the CLI and Gitleaks from `PATH`
or downloads them into the clone (`.git/leuchtfeuer/bin`): the CLI from your server (checked against its
`SHA256SUMS`, refreshed daily), Gitleaks from its official release (sha256 pinned in the hook;
`LEUCHTFEUER_GITLEAKS_URL` points to a mirror). Without `init`, `leuchtfeuer hook init --url <server>`
writes the file (`--server` works too). Outside a Git clone, `precommit` and `hook` stop with "not
inside a git repository (run it in a clone, or pass -C <dir>)".

`leuchtfeuer precommit` checks the staged changes offline and uploads nothing:

| Tool | Checks |
| --- | --- |
| Gitleaks | secrets in exactly the staged diff (skipped with a warning when not installed) |
| Bandit, Ruff | staged Python files |
| ESLint, Biome | staged JavaScript and TypeScript files |
| Stylelint | staged stylesheets |
| SwiftLint | staged Swift files |
| ShellCheck, Hadolint | staged shell scripts and Dockerfiles |

A tool runs when it is installed and enabled. Like the gate, only findings on changed lines block
(`--all-lines` shows the rest). Suppressions work as in CI. Exit codes: 0 nothing found, 1 findings,
2 error. With the [pre-commit framework](https://pre-commit.com) use the hook `leuchtfeuer` (or
`leuchtfeuer-secrets`) from `.pre-commit-hooks.yaml` in this repository, pinned to a commit. With
husky or lefthook call `sh .githooks/pre-commit` from there. Never bypass the check with
`git commit --no-verify` to get a secret in.

## `.leuchtfeuer.yml` reference

The file says what to scan and where the reports are. Policy (gates, thresholds, severities) lives on
the server. Schema: `contracts/leuchtfeuer-config.schema.json`.

```yaml
version: 1
server: https://leuchtfeuer.example.com   # LEUCHTFEUER_URL overrides it

tools:                                    # catalog tool id -> settings; unlisted tools follow the profile
  ruff:
    enabled: true
    config: pyproject.toml                # tool config file in the repository
    args: ["--extend-select", "S"]        # appended to the pinned command line
    paths: ["src/**"]                     # limit the tool to these paths
  mypy:
    enabled: false

paths:
  include: ["src/**", "tests/**"]
  exclude: ["**/node_modules/**", "**/dist/**", "**/.venv/**"]
  include_generated: false                # keep lint results in lockfiles, generated and vendored files

ignore:                                   # suppressions, a reason is mandatory
  - rule: "ruff:S105"                     # <tool>:<rule id>, wildcards allowed
    paths: ["tests/**"]
    reason: "fake passwords of test fixtures"

reports:                                  # the Leuchtfeuer test jobs' reports (.leuchtfeuer/tests) are read without being listed
  junit: ["reports/junit/*.xml"]
  coverage:
    - {format: cobertura, path: reports/coverage.xml}   # cobertura, lcov or go
    - {format: lcov, path: web/coverage/lcov.info}

sarif_import:                             # SARIF 2.1.0 from tools outside the catalog
  - {tool: my-scanner, path: reports/my-scanner.sarif, category: sast}

secrets:
  full_history: false                     # scan the whole git history, not only the changes

sbom:
  enabled: true                           # upload a source SBOM on default-branch scans

wait:
  timeout_seconds: 300                    # how long run waits for the gate

dast:                                     # dynamic test of a staging deployment (daily, advisory)
  target: https://staging.example.com
  modes: [passive]                        # passive (default); active also attacks, never on production
  production: false                       # true: only passive scans
  openapi: /openapi.json                  # a path on the target or a file in the repository
  include: ["/api/**"]
  exclude: ["/admin/**"]
  logout_path: /logout                    # never requested
  logged_in_path: /api/me                 # answers 2xx only with a session
  allow_hosts: ["staging.internal"]       # host names the run may reach on a private address
  allow_ranges: ["10.20.0.0/16"]          # private ranges it may reach
  rate_per_second: 10
  max_minutes: 60
  scans: [zap, nuclei, authcheck]         # default: all three
  identities:                             # test users; secrets only by CI variable name (LF_DAST_*)
    - name: user
      method: form                        # bearer, header, basic or form
      url: /login
      username: tester
      password_env: LF_DAST_USER_PASSWORD
    - name: api
      method: bearer
      token_env: LF_DAST_API_TOKEN
```

DAST notes:

* Every connection goes only to the target's host (plus `allow_hosts` / `allow_ranges`). A production
  target allows passive scans only.
* Credentials come only from CI variables named `LF_DAST_*` (`token_env`, `value_env`,
  `username_env`, `password_env`, `totp_seed_env`); the file never holds a secret.
* Results are advisory: they count in the security grade and raise `dast_findings`, never a gate.
* After adding `dast:`, the next daily run reports the missing DAST job as `pipeline_standard`; its
  prompt carries the change to your CI file.
  `leuchtfeuer dast run --no-upload --target <url>` tries it locally (needs ZAP and Nuclei, as in the
  DAST image).

## Container images and SBOMs

`leuchtfeuer sbom <image> --upload` writes CycloneDX and SPDX SBOMs of a container image with syft and
attaches them to the matching image of a release (created through the API, `POST
/api/v1/projects/{id}/releases`). Vulnerability matches of release images count in the supply chain
grade and the release CVE gates.
