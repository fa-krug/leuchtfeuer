# Problems, events and prompts

Code: `services/problems.py` (lifecycle, problem URLs, payload, dispatch), `services/sources.py` (one
function per source), `services/prompts.py` (texts), `services/otlp.py` (bug patterns),
`services/notifications.py` + `services/webhooks.py` (delivery), `api/events.py` (inbox, state, problems).

## Model

* A **problem** is something to fix, recognized by its **key** within the project (unique
  `(project_id, key)`). It has a type, a state (`open | fixed | triaged | dismissed`), its **items** (finding
  fingerprints, vulnerability ids, `ecosystem:name@latest`, `job:cause`, the bug fingerprint), the latest
  details, `occurrences`, `first_seen_at` / `last_seen_at`, and how and by whom it was resolved.
* An **event** is one notification of a problem: type, project, repository, branch, commit, `summary`,
  `details`, `prompt`, `handoff`. The problem points to its latest event. The inbox (`GET /events`) shows
  the latest event of every open problem.

## Lifecycle (`problems.report`)

Every source calls `report(Report(...))` whenever it sees the problem:

| Problem before | Result |
| --- | --- |
| unknown | created `open`, event raised (unless `silent`) |
| `fixed` | opens again, event raised: it came back |
| `open`, `triaged`, `dismissed` | counted (`occurrences`, `last_seen_at`, items and details replaced); an event is raised, and the problem opens again, only when the report has an item the problem did not have |

`silent=True` records a problem without an event: the first vulnerability check of a target is its
baseline, so what it finds is no news (later checks raise `cve_new` for new matches).

Closing:

* `problems.resolve(..., state="fixed")` closes an `open` or `triaged` problem when a source shows it gone;
  `state="triaged"` closes an `open` one whose remaining items are all decided. A dismissed problem stays
  dismissed.
* `problems.dismiss` (a person: the web UI's **Dismiss**, `leuchtfeuer event dismiss`, `POST /events/{id}/state`
  `dismissed`; or `gate_failed` of an ended branch): closed until a report brings a new item. Being seen again
  only counts, so a dismissed `bug` (one pattern, no items) never comes back by itself; reopen it by hand.
* `POST /events/{id}/state` `fixed` closes it by hand (a deployed bug fix, `problems.mark_fixed`), `open` takes
  a decision back. `POST /problems/{id}/state` does the same for the problem's latest event. Viewers of the
  project may; each change is audited (`problem.state_changed`) with the user (the token's name or the
  session's user name, and the actor) as who resolved it.
* Finding problems (`findings_new`, `dast_findings`, `accepted_risk_expired`) are re-judged after every scan
  and triage (`refresh_findings`): `fixed` when all their findings are gone, `triaged` when the rest is
  triaged or suppressed, `open` again when a decision is taken back.

## Per event type

| Event | Source | Key | Items | Closes when |
| --- | --- | --- | --- | --- |
| `gate_failed` | scan upload whose gate fails (not a scheduled default-branch scan) | `gate:<repo>:<branch>` | new fingerprints + `gate:<id>` | a later scan of the branch passes; dismissed when the branch ends (`/ci/branches`) |
| `findings_new` | scheduled scan of the default branch with new findings | `findings:<repo>` | fingerprints | its findings are fixed (triaged: triaged) |
| `cve_new` | `POST /ci/vulnerabilities` (Grype on a scan's or release image's SBOM), one problem per package | `cve:<img:id\|repo:id>:<type>/<package>` | vulnerability ids | a later check matches nothing in the package (triaged: every match VEX'd `not_affected`/`fixed`) |
| `dependencies_outdated` | `POST /ci/dependencies` | `dependencies:<repo>` | `ecosystem:name@latest` of the outdated packages (never held ones) | a later check reports nothing outdated (held back by a dependency hold does not count) |
| `pipeline_failed` | `POST /ci/failures`, diagnosed per job (`pipeline_check.diagnose`); nothing when only the gate or the failure job failed | `pipeline:<repo>:<branch>` | `job:cause` | a later pipeline of the branch uploads its scan |
| `pipeline_standard` | `POST /ci/pipeline-check` (`leuchtfeuer daily`) with a diverged CI file | `pipeline-standard:<repo>` | `job:kind` of each difference | a later check finds the file current or adapted |
| `dast_findings` | `POST /ci/dast` with new findings | `dast:<repo>:<target>` | fingerprints | later staging scans don't find them |
| `bug` | `POST /v1/logs`, a new error pattern (a plain error line: once 3 times within 24 hours) | `bug:<service>:<fingerprint>` | the fingerprint | not seen for 24 hours since its service's new `service.version`, or for 7 days (`bugs_quiet`), or a person marks it fixed |
| `accepted_risk_expired` | daily `risk_expiry` | `risk:<repo>` | fingerprints | its findings are fixed or triaged again |

Keep this table, the docstring of `services/sources.py` and the table in `docs/user-guide.md` identical.

## Dependency holds

`services/depholds.py`, `api/dependency_holds.py`, model `DependencyHold` (migration 0006). A maintainer
records that a direct dependency of a repository is held back (`leuchtfeuer deps hold <ecosystem>:<name>
--reason "…" [--below V] [--until D]`, `POST /repositories/{repo_id}/dependency-holds`, the repository page):
ecosystem `npm | pypi | go | docker` (`docker`: a base image as its `FROM` line names it), name (`pypi`
normalized per PEP 503, the others as given), a required reason,
an optional exclusive ceiling `below` (`^v?\d+(\.\d+)*$`, numeric compare, missing parts 0: below `7` holds
`7.0.0`, not `6.9.9`; without it every newer version) and an optional expiry. One hold per (repository,
ecosystem, name): posting it again replaces it. Active while `expires_at` is null or in the future. Every
change is audited (`dependency_hold.created|updated|deleted`, before/after).

* `GET /ci/config` hands the active holds to the CLI (`dependency_holds`). `leuchtfeuer daily` sends a held
  package in `held` of `POST /ci/dependencies` (`latest`: the newest release); with a ceiling, the newest
  release under it still goes to `packages`, so one package can be in both lists. `leuchtfeuer deps update`
  applies the holds too (personal token, repository from the Git remote; `--no-holds` skips, `--exclude` and
  `--target` win).
* The server decides again (`depholds.classify`, also for older CLIs without `held`): a `packages` item is held
  when an active hold has no `below` or its `latest` reaches it; a `held` item without an active hold is
  outdated. Held items carry `below`, `reason`, `expires_at`; an outdated item whose hold expired carries
  `hold_expired: {reason, below, expired_at}`. The matched hold rows record `current`, `latest`, `checked_at`.
* Only outdated packages are the problem's items: held ones never raise an event, and when only held ones
  are left the problem is fixed (the resolution counts them). Details: `packages`, `total`, `held`,
  `held_total`.
* The prompt lists held packages under *Held back* ("leave them as they are"), notes an expired hold on its
  outdated row (check whether the blocker is gone, else record the hold again), and in *Done when* tells the
  agent to record a hold (`leuchtfeuer deps hold … --reason "…"`, maintainer role) for a dependency that cannot
  be upgraded, the reason in the change description only without that role.

## Raising an event (`problems._raise`)

1. `prompts.build(type, target, details)` builds the texts.
2. The event row is stored and becomes the problem's latest.
3. `dispatch` queues one `deliver_notification` job per enabled subscription of the project or of every
   project whose `event_types` is empty or contains the type, each with a `Delivery` row (`queued`, then
   `delivered` or `skipped`). A **personal** subscription (`subscriptions.user_id`, migration 0005; created
   with `personal: true` by any member of the project, viewers too) is an e-mail to its owner's address as
   it is at delivery time, skipped while the owner lacks access to the project or has no address; only its
   owner manages it (name, event types, enabled), and `SubscriptionOut` shows `personal` and `owner`.
4. **Repeat cooldown**: a problem raised again (not its first event) skips every subscription that got a
   `queued`/`delivered` delivery of the same problem within the instance setting `notify_cooldown_hours`
   (default 6, `0` off; `LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS` overrides it); the skip is a `suppressed` delivery row (`GET /events/{id}` → `deliveries`). The event is still
   stored and in the inbox. The first event of a problem always delivers.

Delivery builds the body when it runs, with the subscription and the instance settings as they are then:
`json` (the payload, compact sorted JSON, signed with the secret), `github-dispatch` (`repository_dispatch`,
prompt cut at 40,000 characters), `gitlab-trigger` (form with the trigger token), or a plain-text mail
(summary, handoff, `Open:` and the problem URL; never the full prompt). The payload carries `problem_id` and
`url` (`problems.problem_url`). Up to 6 attempts with backoff. Webhook targets: http(s) only, no credentials in
the URL, never loopback, link-local, multicast, unspecified or metadata addresses (checked on every resolved
address at send time, the request pinned to the checked address, no redirects); private addresses are
allowed.

## Prompts

Plain string templates in English, one function per type in `services/prompts.py` (`BUILDERS`). No model is
involved. Each returns:

* `summary`: one line (`_line`: whitespace collapsed, at most 300 characters, masked);
* `prompt`: Markdown, `# <title>`, a context line (project, repository with provider and URL, branch, short
  commit), then sections such as *What is wrong*, *Findings* / *Packages* / *Jobs*, *Done when*, *Triage*,
  *Verify*, and one footer line: ``_Event 60146821 · `leuchtfeuer prompt 60146821` prints this again._``;
* `handoff`: the summary, `Where: …`, and ``Run `leuchtfeuer prompt 60146821` in the repository for the details.``

**Short ids**: prompts and handoffs show event and finding ids by their first 8 characters
(`prompts.short_id`), never the full UUID. The CLI resolves a prefix with `id_prefix` (`GET /events?id_prefix=…
&state=all`, `GET /findings?id_prefix=…`: at least 6 hex digits, hyphens ignored; every match is returned, so
the client sees ambiguity); `prompt` and `event fixed|dismiss|reopen` also take a problem id, its prefix or the
problem URL of a notification. `GET /events` `state`: `open` (default), `fixed`, `triaged`, `dismissed`,
`closed` (any of those three) or `all`. Each instruction appears once: `leuchtfeuer event fixed <id>` only where closing by
hand is the way (bugs), not in the footer.

Rules for prompts:

* Someone (or their coding agent) must be able to act without asking back: what, where (files and lines,
  routes, packages and versions, jobs), the evidence, what done looks like, how to verify.
* Name the CLI's exact commands and flags (`leuchtfeuer findings --project … --repo … --branch … --new`,
  `leuchtfeuer triage <finding-id> --false-positive --reason "…"`, `leuchtfeuer run --no-upload`,
  `leuchtfeuer status --project …`). When a command or flag changes, change the prompts and their tests.
* Everything from outside passes `masking.mask` and is cut (`TEXT` 1,500 characters per field, `BLOCK`
  12,000 per log tail, stack trace or diff, `MAX_ITEMS` 50 listed items, the rest counted with the command
  that lists them all). Fenced blocks use a fence their content cannot close (`_fence`).
* A prompt never contains a secret value. The one exception is the web UI's problem page: with *Add the
  release step* ticked it shows the prompt with an *After the release* section (`prompts.release_section`,
  inserted before the footer by `prompts.with_release`) holding the placeholder `<one-time-token>`, and the
  script replaces it with a new `lfo_` release token (`services/release_tokens.py`: one problem, single use,
  14 days, only its hash stored) when the prompt is copied, shared or downloaded. The stored `event.prompt`
  (notifications, `leuchtfeuer prompt`, the API) never carries a token.

## Bug patterns (OTLP)

`POST /v1/logs` keeps only errors (`severityNumber` ≥ 17, an error severity text, or `exception.*`
attributes), maps the resource's `service.name` to the project that lists it (exact or `<prefix>/*`), counts
records of unknown services per name, and groups the rest by fingerprint: service, exception type,
normalized message and the top 3 frames of the application's own code without line numbers. The message
(`otlp.normalize`): URLs keep scheme, host and port (`https://example.com/<path>`; path, query, fragment and
user info dropped), e-mail addresses become `<email>`, absolute file paths (two segments at least) `<path>`,
then UUIDs, timestamps, quoted values, IP addresses, hex ids and numbers are replaced. A multi-line body
without exception attributes is read as a stack trace (Python, Java, JavaScript, Go).

* An error with `exception.*` attributes or a stack trace (at least one parsed frame) is reported at once.
* A **plain error line** (neither) whose report would raise an event (no problem yet, or a `fixed` one) is
  counted silently in `log_patterns` (`LogPattern`: latest details, the times of the latest occurrences
  inside 24 hours) until the pattern occurred `PLAIN_THRESHOLD` (3) times within `PLAIN_WINDOW` (24 hours),
  across requests; then it is reported with all its occurrences and the row is deleted. At most 2,000
  pending patterns per project; `bugs_quiet` forgets those not seen for 24 hours.
* At most 20 new patterns per request raise events; the rest are dropped and counted (a pending pattern
  that reached the threshold stays counted for the next request).
* Every record of a known service with a `service.version` updates `log_service_versions` (`ServiceVersion`:
  current and previous version, since when). Once a version change was seen and a day passed since the
  first record of the new version, open bug patterns of that service last seen before it are fixed
  (`not seen since version X`), checked on ingest and by `bugs_quiet`. The first version ever seen fixes
  nothing. The 7-quiet-days rule stays as fallback.

The problem's repository is the project's repository when it has exactly one.

## Problem URL

Every problem has one stable URL, `<public URL>/problems/<problem id>` (`problems.problem_url`): the web UI's
page of the problem (`app/web/problems.py`: summary, handoff and prompt with Copy and Share, Fixed, Dismiss and
Reopen, the history; deliveries for admins; a login first, then back to it). Every event (`url` in `EventOut`/`EventDetail`) and every notification carries it, the
same for all events of the problem. The base is the public URL setting, else the request's origin, else
(the worker) the last origin the web UI was used at, else empty (a relative link).

In the API, `GET /api/v1/problems/{id}` returns the problem's latest event with its prompt (`EventDetail`)
and `POST /api/v1/problems/{id}/state` (`fixed`, `dismissed`, `open`) changes its state like
`POST /events/{id}/state`. Both need a session or a personal token of a user who may see the project
(viewer is enough); a project the user is no member of answers 404. No URL is a credential.
`POST /api/v1/problems/{id}/release-tokens` issues a release token for an open problem (409 `problem_closed`
otherwise); `POST /api/v1/problems/{id}/release` with `Bearer lfo_…` marks the problem fixed when open (a
closed one stays as it is), uses the token up and answers every failure with 401 `invalid_token`;
`leuchtfeuer event fixed <problem URL> --token lfo_…` calls it without a login. Retention deletes release
tokens 30 days after they expired.
