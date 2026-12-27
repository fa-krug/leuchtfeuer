# Leuchtfeuer admin guide

How to run Leuchtfeuer, configure it and keep it healthy. You administer it as an admin user with the
CLI (`leuchtfeuer`, a token with the admin scope) and the [HTTP API](api.md).

## Architecture and network

| Component | What it does |
| --- | --- |
| `db` | PostgreSQL 17: data, job queue and blobs (SARIF, SBOMs). No Redis, no object storage |
| `web` | `python -m app web`: the API under `/api`, OTLP log ingest at `/v1/logs`, the login (`POST /login`, `POST /logout`), CLI downloads. Runs the migrations on start |
| `worker` | `python -m app worker`: notification delivery with retries, KPI snapshots, retention, expired risks, quiet bugs |
| `logs` (optional) | the CLI image running `leuchtfeuer logs arcane`: relays a Docker host's container errors |

`web` and `worker` run from one image, `ghcr.io/fa-krug/leuchtfeuer/app`. CI publishes `:main` (the
newest tested commit) and `:sha-<commit>` (only for commits that changed the image), signed with cosign and
with an SBOM attestation. There is no `:latest`.

Inbound: CI runners (uploads, CLI downloads), people (web UI, CLI) and agents (CLI), OpenTelemetry
exporters. Outbound: only webhook targets and the SMTP server. The server never talks to a
git host, a registry or an AI model; every scanner runs in your CI.

Webhook targets may be private addresses (a Home Assistant on the LAN). Loopback, link-local,
multicast, unspecified and cloud metadata addresses are always refused, checked on every resolved
address when the request is sent. Redirects are not followed, and the request goes to the checked
address itself, never through an HTTP proxy (`HTTPS_PROXY` is ignored): the server needs a direct route
to its webhook targets and its SMTP server.

## Installation

| Where | Guide |
| --- | --- |
| One VM with Docker Compose | [deploy/compose/README.md](../deploy/compose/README.md): first deploy, TLS with Caddy or nginx, corporate CA, backup, restore, key rotation, upgrades |
| An [Arcane](https://getarcane.app) Docker host behind Traefik, optionally deployed from GitHub Actions | [deploy/arcane/README.md](../deploy/arcane/README.md) and the [home lab guide](home-lab.md) |
| Kubernetes or OpenShift | [deploy/helm/leuchtfeuer/README.md](../deploy/helm/leuchtfeuer/README.md) |

Requirements: 1 vCPU, 1 GB RAM and 10 GB disk to start with, Linux on amd64 or arm64 (a Raspberry Pi 4
or 5 works). The reverse proxy must allow request bodies of at least 50 MB (CI uploads).

### Helm, also as a subchart

```bash
helm upgrade --install leuchtfeuer oci://ghcr.io/fa-krug/leuchtfeuer/charts/leuchtfeuer \
  --version 0.1.0 -n leuchtfeuer --set existingSecret=leuchtfeuer-app \
  --set image.digest=sha256:<digest> \
  --set ingress.enabled=true --set ingress.hosts[0].host=leuchtfeuer.example.com
```

As a dependency of another chart:

```yaml
# Chart.yaml of the parent
dependencies:
  - name: leuchtfeuer
    version: 0.1.0
    repository: oci://ghcr.io/fa-krug/leuchtfeuer/charts
    condition: leuchtfeuer.enabled
```

```yaml
# values.yaml of the parent
leuchtfeuer:
  enabled: true
  fullnameOverride: leuchtfeuer
  existingSecret: my-app-leuchtfeuer
  existingSecretKeys:
    databaseUrl: LEUCHTFEUER_DATABASE_URL
    secretKey: LEUCHTFEUER_SECRET_KEY
    adminToken: LEUCHTFEUER_ADMIN_TOKEN       # optional key
    adminPassword: LEUCHTFEUER_ADMIN_PASSWORD # optional key
  publicUrl: https://leuchtfeuer.example.com
```

The parent reaches the API at `http://<fullname>.<namespace>.svc` with the admin token (it acts as the
bootstrap admin) or a personal token. The secret must
exist before the chart's pre-install migrate job runs. Values, NetworkPolicies and OpenShift notes are
in the [chart README](../deploy/helm/leuchtfeuer/README.md).

### Verify the image

```bash
cosign verify ghcr.io/fa-krug/leuchtfeuer/app@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/fa-krug/leuchtfeuer/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type cyclonedx ghcr.io/fa-krug/leuchtfeuer/app@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/fa-krug/leuchtfeuer/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Environment

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | yes | `postgresql+psycopg://leuchtfeuer:<password>@db:5432/leuchtfeuer` (`postgres://` works too). The compose files build it from `POSTGRES_PASSWORD` |
| `LEUCHTFEUER_SECRET_KEY` | yes | Encrypts stored secrets (webhook secrets and headers, the SMTP password) and signs the sessions' CSRF tokens. At least 16 characters, use `openssl rand -hex 32`; the placeholder `change-me` of the example files is refused. Back it up with the database |
| `LEUCHTFEUER_ADMIN_USERNAME` | no | The bootstrap admin's user name (`admin`), see [First login](#first-login) |
| `LEUCHTFEUER_ADMIN_PASSWORD` | no | The bootstrap admin's password; it follows the variable at every start. Unset: the first login is `admin` / `admin` with a forced change |
| `LEUCHTFEUER_ADMIN_TOKEN` | no | An API token for automation that acts as the bootstrap admin with every scope, see [Tokens](#tokens) |
| `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` | no | Old secret keys during a rotation, comma separated |
| `LEUCHTFEUER_FORWARDED_ALLOW_IPS` | no | Proxies whose `X-Forwarded-*` headers are trusted (`127.0.0.1`; `*` only when the port is reachable through the proxy alone) |
| `LEUCHTFEUER_WEB_WORKERS`, `LEUCHTFEUER_WORKER_THREADS` | no | Uvicorn processes (`2`), worker job threads (`4`) |
| `LEUCHTFEUER_LOG_LEVEL` | no | `info` |
| `LEUCHTFEUER_PORT`, `LEUCHTFEUER_HOST` | no | Listen port (`8000`) and address (`0.0.0.0`) of `web` inside the container |

An invalid configuration stops `web` and `worker` at the start with one line per variable and why
(`Leuchtfeuer cannot start, the configuration is invalid:` followed by, for example,
`LEUCHTFEUER_SECRET_KEY: is not set`); values never appear in it. A `LEUCHTFEUER_PUBLIC_URL` on
`example.com`, `example.org` or `example.net` (a copied example) starts, but logs a warning.

Compose adds `POSTGRES_PASSWORD`, `LEUCHTFEUER_HTTP_PORT`, `LEUCHTFEUER_IMAGE` and the log relay's
variables (with `HTTPS_PROXY`/`NO_PROXY` for its connection to Arcane), Arcane adds `LEUCHTFEUER_HOST` (the Traefik host name) and
`TRAEFIK_NETWORK`. See their READMEs.

### Instance settings

Admins edit these settings in the web UI (Admin, Settings) or with `GET`/`PATCH /api/v1/settings`
([API](api.md#instance-settings)). Each one also has a variable. A setting comes from:

1. its variable, when it is set and not empty: the environment manages it, the UI shows it read-only and
   the API refuses to change it (409 `setting_managed_by_env`);
2. else the value stored in the database (set in the UI or the API);
3. else the default.

| Variable | Default | Setting |
| --- | --- | --- |
| `LEUCHTFEUER_PUBLIC_URL` | empty | Where clients reach Leuchtfeuer (`https://leuchtfeuer.example.com`). Problem links in notifications point here; without it they use the address of the request, and the worker the last address the web UI was used at (none yet: relative links) |
| `LEUCHTFEUER_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM`, `_STARTTLS` | empty, `587`, empty, empty, `leuchtfeuer@localhost`, `true` | SMTP server for email. Port 465 with STARTTLS off uses implicit TLS. The password is write-only and stored encrypted |
| `LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS` | `6` | Repeat cooldown of notifications in hours (`0`: off): a problem raised again within it is not delivered again to a subscription that got it ([Subscriptions](#subscriptions)) |
| `LEUCHTFEUER_IMAGE_MIRROR` | empty | Registry prefix every image of generated pipelines is pulled through (`registry.internal/mirror`); the daily base-image check reads tags through it too |
| `LEUCHTFEUER_DOWNLOAD_MIRROR` | empty | https prefix that replaces `https://github.com` in the release downloads of generated pipelines (sha256 checks stay) |

```bash
curl -fsS -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" $LEUCHTFEUER_URL/api/v1/settings
curl -fsS -X PATCH -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"smtp_host": "smtp.example.com", "smtp_from": "Leuchtfeuer <leuchtfeuer@example.com>"}' \
  $LEUCHTFEUER_URL/api/v1/settings
```

The settings page shows every setting with where it comes from: a setting whose variable is set is
read-only there ("set by LEUCHTFEUER_…"); the SMTP password shows only "set" or "not set", an empty field
keeps it and "Remove the stored password" clears it. "Send test mail" sends a mail through the saved SMTP
settings.

Everything else (users, projects, profiles, tokens, subscriptions, the settings areas `scanners` and
`schedules`) lives in the database and is configured in the web UI or through the API.

## First login

Open the server's address in a browser. On a fresh installation the bootstrap admin is `admin` with the
password `admin` and must change the password at the first login: the web UI asks for a new one before
any other page opens. Until then every request except changing it, logging out and `GET /api/v1/whoami`
answers 403 `password_change_required`. The bootstrap admin is created only when no user exists. The
login page shows the `admin` / `admin` hint only while the bootstrap admin still has that built-in
password. A forced password change returns to the page that asked for it (a pending
`leuchtfeuer login`, for example).

After the first login the overview shows admins a first-run checklist: set the public URL (an
`example.*` address does not count), configure SMTP, add users, add the first project, and add a
repository and run its pipeline (the first scan). Each step links to its page and is ticked off when
done. SMTP and users are optional, and no step is mandatory: **Finish setup** hides the checklist for all
admins for good, whatever is still open (audited as `setup.finished`). It also disappears by itself once
every step is done.

**Log in before the server is reachable from the internet** (a reverse proxy, a port forward, a
Cloudflare tunnel): until the password is changed, anyone who reaches the server can log in as `admin`
and choose it. Where that order is not possible (a host with a public address, a cluster with an
ingress), set `LEUCHTFEUER_ADMIN_PASSWORD` before the first start. `web` logs a warning at every
start while the bootstrap admin still has the first-login password.

With `LEUCHTFEUER_ADMIN_PASSWORD` (and optionally `LEUCHTFEUER_ADMIN_USERNAME`) the bootstrap admin gets
that password and no forced change. Its password then follows the variable at every start: changing it in
the UI or the API is refused (409 `password_managed_by_env`), and admins can't reset it either. When that
user name is missing (renamed or deleted), the next start creates it again.

For the CLI, install it and log in through the browser; at the first login the browser asks for the new
password first:

```bash
curl -fsSL "$LEUCHTFEUER_URL/install.sh" | sh -s -- --from "$LEUCHTFEUER_URL"
leuchtfeuer login --url "$LEUCHTFEUER_URL"     # --device: a code to allow from another device
```

The server serves the installer at `GET /install.sh` (the repository's `install.sh`, no login); with
`--from` it installs the CLI build this server serves, checked against its `SHA256SUMS`. Every user's
profile page shows these two lines with the server's address. After a server upgrade, `leuchtfeuer update`
brings each CLI to the server's build (commands run in a terminal say so once a day; they read the
version and the commit from `GET /api/health`).

`login` saves a personal token named `cli@<host>` (scopes read and write, admin for admins) to
`~/.config/leuchtfeuer/config.toml`, readable by you only. Instead of the browser,
`leuchtfeuer login --with-password` asks for the user name and password, and for the new one when it
still has to be changed. For scripts and automation, `POST /api/v1/auth/token` returns a token for a user
name and password and changes a password that still has to be changed (`new_password`); keep the password
out of the command line and the shell history:

```bash
# body.json (chmod 600): {"username": "admin", "password": "…", "new_password": "…", "name": "ops"}
curl -fsS -X POST -H 'Content-Type: application/json' --data @body.json \
  $LEUCHTFEUER_URL/api/v1/auth/token        # {"token": "lfp_…", …}, shown once
```

## Users and roles

People log in with a user name and password (stored as Argon2id hashes; 12 to 256 characters, not the
user name). Five failed logins in a row lock an account for 15 minutes; a client address may try 10
logins a minute. Web sessions last 30 days after their last use; changing the password ends a user's
other sessions.

| Role | May |
| --- | --- |
| admin | everything: users, instance-wide subscriptions, ingest tokens, settings, the global profile, the audit log, schedules, deleting projects and repositories |
| `maintainer` of a project | manage the project (name, owner, description, log services, profile override, members), its repositories, pipeline generation, CI tokens, releases and subscriptions |
| `viewer` of a project | see the project (repositories, findings, scans, KPIs, releases, events, problems), triage findings, set VEX decisions, mark problems fixed, dismiss and reopen them, subscribe to its events by e-mail for themselves |

A user sees only the projects they are a member of; other projects answer 404. Any user with write
access may create a project and becomes its maintainer.

In the web UI, Admin, Users lists every user with their projects and roles, last login, lockout and
whether they still have to change the password. Add a user there with an initial password (at least 12
characters; they replace it at the first login), make or remove admins, disable or enable a user and set
a new password (the user changes it at the next login). A user's e-mail address, where their personal
subscriptions send mail, is set by an admin only: when adding the user here, later under the user's
"Name and e-mail" (display name too), or with `PATCH /api/v1/admin/users/{id}` and `{"email": "…"}`. Memberships are managed under each project's
Settings tab, by its maintainers and by admins (admins get user names suggested as they type). The same
with the API:

```bash
H="Authorization: Bearer $LEUCHTFEUER_TOKEN"
# a user who must change the initial password at the first login
curl -fsS -X POST -H "$H" -H 'Content-Type: application/json' \
  -d '{"username": "jane", "display_name": "Jane Doe", "email": "jane@example.com", "password": "<initial password>"}' \
  $LEUCHTFEUER_URL/api/v1/admin/users
# membership: viewer or maintainer
curl -fsS -X PUT -H "$H" -H 'Content-Type: application/json' -d '{"role": "maintainer"}' \
  $LEUCHTFEUER_URL/api/v1/projects/<project-id>/members/<user-id>
# reset a password (forced change, sessions end, a lockout is lifted), disable a user
curl -fsS -X POST -H "$H" -H 'Content-Type: application/json' -d '{"password": "<temporary password>"}' \
  $LEUCHTFEUER_URL/api/v1/admin/users/<user-id>/password
curl -fsS -X PATCH -H "$H" -H 'Content-Type: application/json' -d '{"disabled": true}' \
  $LEUCHTFEUER_URL/api/v1/admin/users/<user-id>
```

Disabling a user ends their sessions and stops their tokens; deleting removes their sessions, tokens and
memberships (the audit log keeps the name). The last enabled admin can't be demoted, disabled or deleted.

## Tokens

The CLI, agents and automation send `Authorization: Bearer <token>`. In the web UI, Admin, Tokens creates
and revokes ingest tokens and lists the personal tokens of all users with their owner (revocable);
users manage their own on their profile page, maintainers the CI tokens on the repository page.

| Token | Created by | May |
| --- | --- | --- |
| personal `lfp_…` | its user (`leuchtfeuer login`, the profile page, `POST /api/v1/tokens`, `POST /api/v1/auth/token`), or an admin for any user (`leuchtfeuer token create --user <name>`) | what its user may, narrowed by its scopes: `read`, `write` (includes read), `admin` (includes both; admins only) |
| CI `lfci_…` | `leuchtfeuer init`, or `token create --kind ci` (a maintainer) | the `/api/v1/ci` endpoints of its one repository |
| ingest `lfi_…` | `token create --kind ingest` (admin) | `POST /v1/logs` only |
| release `lfo_…` | the problem page, when its prompt is copied, shared or downloaded with *Add the release step* ticked (anyone who may change the problem's state) | mark that one problem fixed, once, within 14 days (`POST /api/v1/problems/{id}/release`); not listed under Admin, Tokens |
| admin token (`LEUCHTFEUER_ADMIN_TOKEN`) | you, in the environment (optional) | everything, as the bootstrap admin; recorded as `admin` |

```bash
leuchtfeuer token create --name ops --scope admin
leuchtfeuer token create --name claude --scope write --expires 2027-06-30
leuchtfeuer token create --name jane-laptop --user jane --scope write    # admin: a token acting as jane
leuchtfeuer token create --kind ingest --name pi-logs
leuchtfeuer token create --kind ci -r group/shop-api --name "GitLab CI"
leuchtfeuer token list [--kind personal|ingest|ci] [--all] [--full-ids]
leuchtfeuer token revoke <token-id or prefix>    # any kind; --ci only narrows the search
leuchtfeuer token revoke 4a7b8c -r group/shop-api   # a CI token of that repository (maintainers too)
```

`token list` shows short ids (8 characters) and a USER column (whom a personal token acts as);
`token revoke` takes a full id or a unique prefix of at least 6 characters. Finding a prefix lists every
token, which needs the admin scope; with `--repo` it searches only that repository's CI tokens, which its
maintainers may list.

A token's value is shown once. Only a hash is stored. Every change records the token's name (a web
session: the user name), and a client can name the person behind it with `X-Leuchtfeuer-Actor` (CLI:
`--actor`, `LEUCHTFEUER_ACTOR`); a personal token without it records its user.

The admin token is for automation, for example a parent chart that runs Leuchtfeuer as a Helm subchart.
It acts as the bootstrap admin user with every scope, is compared by its hash in constant time, is never
stored and needs no password change. Change it by changing the variable and restarting `web`.

## Projects and services

```bash
leuchtfeuer project create shop --owner team-web --description "Web shop" --services shop/web,shop/api
leuchtfeuer project list
leuchtfeuer project show shop
leuchtfeuer project services shop --add 'shop/*'
```

Repositories are added by `leuchtfeuer init` (or `POST /api/v1/projects/{id}/repositories`).
**Services** are the OpenTelemetry `service.name` values whose error logs belong to the project: exact,
or `<prefix>/*` for every service of a compose project (`leuchtfeuer logs arcane` sends
`<compose project>/<service>`). A name belongs to one project. Logs of names no project lists are
dropped and counted: `GET /api/v1/admin/ingest/unknown-services` lists them.

## Profiles and gates

The profile decides which tools are enabled, how SARIF levels and rules map to severities and KPIs, the
grade thresholds, the gates, the license policy and whether `init` writes the pre-commit hook
(`developer_hooks.pre_commit_hook`) and the agent skill for coding agents (`developer_hooks.agent_skill`;
both on by default). There is one global profile and an optional override per project,
deep-merged (gates by `id`). Every change creates a new version (`g3.p1` = global version 3, project
override version 1); every scan records the version it was judged with.

```bash
H="Authorization: Bearer $LEUCHTFEUER_TOKEN"
curl -fsS -H "$H" $LEUCHTFEUER_URL/api/v1/admin/profile > profile.json         # {"version", "content", ...}
# edit .content, then
jq '{content: .content}' profile.json | curl -fsS -X PUT -H "$H" -H 'Content-Type: application/json' \
  --data-binary @- $LEUCHTFEUER_URL/api/v1/admin/profile
```

A project override stores only differences:

```bash
curl -fsS -X PUT -H "$H" -H 'Content-Type: application/json' \
  -d '{"override": {"gates": [{"id": "no_new_medium_security", "enabled": true}, {"id": "coverage_overall", "advisory": true}]}}' \
  $LEUCHTFEUER_URL/api/v1/projects/<project-id>/profile
```

Gate types: `new_findings` (`min_severity`, `max_count`, optional `category`, `kpi`,
`changed_lines_only`), `coverage_changed_lines` and `coverage_overall` (`min`), `coverage_delta`
(`max_drop`), `failing_tests`, `skipped_tests` (`max_count`), `tests_present`, `release_cve`
(`min_severity`, `fixable_only`, `max_count`). Every gate has `id`, `name`, `type`, `enabled`,
`advisory`. The defaults are listed in the [user guide](user-guide.md#what-fails-the-gate).

Custom tools whose SARIF a repository imports (`sarif_import` in `.leuchtfeuer.yml`) are declared in the
settings area `scanners`: `{"custom_tools": [{"id", "name", "category", "kpi"}]}`.

## Subscriptions

A subscription sends events to a webhook or an email address. It belongs to one project (its
maintainers manage it) or, without `--project`, to every project (admins only; others get 403
`admin_required`). `--events` limits the types; without it every type is sent. In the web UI, project
subscriptions are under the project's Settings tab and the ones for every project under Admin,
Notifications, which also shows a Home Assistant example (webhook URL and automation). Each notification
links to the problem's page in the web UI.

**Personal subscriptions.** Every user, viewers included, may subscribe by e-mail to the projects they
are a member of (profile page, My notifications; `leuchtfeuer subscribe email --me --project shop`;
API: `"personal": true`). The mails go to the e-mail address of their user record, which only an admin
sets (in Admin, Users, or with `PATCH /api/v1/admin/users/{id}`); without one the request answers 422
`email_required`. A personal subscription shows its owner (`owner`, the OWNER column of
`subscribe list`; its address is shown to the owner and admins only); its owner manages it (only its name, event types and on/off change), while
maintainers and admins keep seeing every subscription of their projects. Its mails stop while the owner
has no access to the project.

```bash
leuchtfeuer subscribe webhook --name ops --url https://hooks.example.com/leuchtfeuer --secret - --events gate_failed,cve_new
leuchtfeuer subscribe email team@example.com --project shop --events gate_failed,cve_new,bug
leuchtfeuer subscribe email --me --project shop        # to your own address
leuchtfeuer subscribe list [--project shop]            # personal ones with their OWNER
leuchtfeuer subscribe delete <subscription-id or prefix>
```

Each event is one delivery job. A failed delivery (refused, unreachable, an answer of 300 or above) is
retried, up to six attempts in all, waiting 30 seconds, then 1, 2, 4 … minutes. The body is built when it is
sent, with the subscription as it is then; a deleted or disabled subscription gets nothing. Secrets and
custom header values are write-only and stored encrypted.

**Repeat cooldown.** When a problem is raised again (it came back after a fix, or has a new item) and the same
problem went to the same subscription within the notification cooldown (setting `notify_cooldown_hours`,
default 6 hours, `0` turns it off), that subscription gets nothing. The event is still stored and listed in the inbox. The first event of a
problem always goes out. Each event's deliveries show what happened to it, per subscription:
`GET /api/v1/events/{id}` → `deliveries[]` with `state` `queued`, `delivered`, `skipped` (subscription gone or
disabled, no SMTP host) or `suppressed` (held back by the cooldown).

### Webhook formats

| `--format` | Request |
| --- | --- |
| `json` (default) | `POST` of the event as JSON (below). What Home Assistant's webhook trigger reads |
| `github-dispatch` | GitHub's `repository_dispatch`: `{"event_type": "leuchtfeuer.<type>", "client_payload": {...}}` with `id`, `type`, `problem_id`, `project`, `repository`, `branch`, `commit`, `summary`, `prompt` (cut at 40,000 characters), `url` (the problem's page) |
| `gitlab-trigger` | GitLab's pipeline trigger API, form encoded: `token` (the subscription's secret is the trigger token), `ref` (`--ref`, default `main`), `variables[LEUCHTFEUER_EVENT]`, `variables[LEUCHTFEUER_EVENT_ID]`, `variables[LEUCHTFEUER_PROMPT_URL]` (the prompt in the API), `variables[LEUCHTFEUER_PROBLEM_URL]` (the problem's page) |

```bash
# start a GitHub Actions workflow (on: repository_dispatch) per event
leuchtfeuer subscribe webhook --project shop --format github-dispatch \
  --url https://api.github.com/repos/acme/shop/dispatches --header "Authorization=Bearer $GH_TOKEN"

# start a GitLab pipeline per event
leuchtfeuer subscribe webhook --project shop --format gitlab-trigger --ref main \
  --url https://gitlab.example.com/api/v4/projects/42/trigger/pipeline --secret "$TRIGGER_TOKEN"
```

A pipeline started by `gitlab-trigger` fetches the prompt with a read token:
`curl -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" "$LEUCHTFEUER_PROMPT_URL"`, or
`leuchtfeuer prompt "$LEUCHTFEUER_EVENT_ID"`.

Every request carries `User-Agent: Leuchtfeuer/<version>` and `X-Leuchtfeuer-Event: <type>`. The
event payload is described in the [API reference](api.md#the-event-payload).

### Verifying `X-Leuchtfeuer-Signature`

`json` and `github-dispatch` requests of a subscription with a secret carry
`X-Leuchtfeuer-Signature: sha256=<hex>`: the HMAC-SHA256 of the exact request body with the secret.
Verify it over the raw bytes, before parsing, in constant time:

```python
import hashlib
import hmac


def verified(secret: str, body: bytes, header: str | None) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header or "")
```

```js
import { createHmac, timingSafeEqual } from "node:crypto";

export function verified(secret, rawBody, header = "") {
  const expected = Buffer.from("sha256=" + createHmac("sha256", secret).update(rawBody).digest("hex"));
  const given = Buffer.from(header);
  return expected.length === given.length && timingSafeEqual(expected, given);
}
```

```bash
# by hand: body.json holds the exact bytes received
printf 'sha256=%s\n' "$(openssl dgst -sha256 -hmac "$SECRET" -r < body.json | cut -d' ' -f1)"
```

## Email

Set the SMTP server in the web UI or with `PATCH /api/v1/settings`, or with the `LEUCHTFEUER_SMTP_*`
variables ([Instance settings](#instance-settings)). Without a host, email subscriptions deliver nothing. A
mail is plain text: the summary, the handoff and `Open:` with the problem's URL, never the full prompt.
The subject is `[Leuchtfeuer] <project>: <summary>`. Test the effective settings:

```bash
curl -fsS -X POST -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"to": "you@example.com"}' $LEUCHTFEUER_URL/api/v1/admin/notifications/test-mail
```

## OTLP log ingest

`POST /v1/logs` accepts OTLP/HTTP **JSON** (`ExportLogsServiceRequest`, gzip allowed, 5 MB per request)
with an ingest token. Protobuf is refused with 415. Only errors are kept: `severityNumber` ≥ 17, a
severity text such as ERROR, FATAL or CRITICAL, or exception attributes. Each record maps to a project
by its resource's `service.name`. Messages and stack traces are masked before anything is stored.

Errors are grouped into patterns: service, exception type, normalized message and the top frames of the
application's own code (without line numbers). The message is normalized so that occurrences of the same
error match:

| In the message | Becomes |
| --- | --- |
| a URL | its scheme, host and port: `https://example.com/blog/x?y=1` → `https://example.com/<path>` (another host is another pattern) |
| an e-mail address | `<email>` |
| an absolute file path (two segments at least, outside stack frames) | `<path>` |
| UUIDs, timestamps, quoted values, IP addresses, hex ids, numbers | `<uuid>`, `<time>`, `<str>`, `<ip>`, `<hex>`, `<n>` |

An error with an exception (`exception.*` attributes) or a stack trace in its body raises a `bug` event as soon
as its pattern is new. A **plain error line** (neither) is counted silently until the same pattern occurred
**3 times within 24 hours**; only then it becomes a problem and an event (with all its occurrences counted). So
a single failing request to some external site makes no noise, a recurring one does. A known pattern only counts;
a fixed one that comes back raises an event again (a plain one again after 3 occurrences within 24 hours).

A pattern counts as fixed when its service logs with a new `service.version` and the pattern was not seen for 24
hours since the first record of that version (resolution `not seen since version <version>`), or, as a
fallback, when it was not seen for 7 days.

OpenTelemetry Collector:

```yaml
receivers:
  otlp:
    protocols:
      grpc:
      http:

processors:
  filter/errors:          # optional: send only errors
    error_mode: ignore
    logs:
      log_record:
        - severity_number < SEVERITY_NUMBER_ERROR and attributes["exception.type"] == nil
  batch:

exporters:
  otlphttp/leuchtfeuer:
    endpoint: https://leuchtfeuer.example.com     # the exporter appends /v1/logs
    encoding: json
    compression: gzip
    headers:
      Authorization: "Bearer ${env:LEUCHTFEUER_INGEST_TOKEN}"

service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [filter/errors, batch]
      exporters: [otlphttp/leuchtfeuer]
```

Use the exporter in a `logs` pipeline only. An SDK can send directly:
`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=https://leuchtfeuer.example.com/v1/logs`,
`OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=http/json`,
`OTEL_EXPORTER_OTLP_LOGS_HEADERS=Authorization=Bearer%20lfi_example…`.

The answer is `{}`, or `partialSuccess` with the number of records whose service no project lists.
Each ingest token may send 600 requests a minute.

## Arcane log relay

On a Docker host managed by Arcane, `leuchtfeuer logs arcane` follows every container's log through
Arcane's API and sends the error lines (stderr, and lines with ERROR, FATAL, CRITICAL, panic,
Traceback or Exception; stack traces joined) as OTLP logs with `service.name` =
`<compose project>/<service>`. Compose and Arcane run it as the optional service `logs` (profile `logs`).

1. In Arcane, create an API key with **only** the container list and container logs permissions. It
   cannot start, stop or change anything.
2. `leuchtfeuer token create --kind ingest --name docker-host`.
3. Set `COMPOSE_PROFILES=logs`, `ARCANE_URL`, `ARCANE_API_KEY`, `ARCANE_ENVIRONMENT` (`0` for the
   local environment) and `LEUCHTFEUER_INGEST_TOKEN`, and redeploy.
4. Map the services to projects: `leuchtfeuer project services shop --add 'shop/*'`.

The relay keeps no state, refreshes the container list every minute and resumes each stream from its
last timestamp. Outside Compose run it anywhere with the same variables plus `LEUCHTFEUER_URL`.

## Schedules and retention

The worker queues its daily jobs at `schedules.daily_time` (UTC, default `03:00`):

| Job | Does |
| --- | --- |
| `risk_expiry` | accepted risks past their date count again and raise `accepted_risk_expired` |
| `retention` | drops the stored report blobs (SARIF, JUnit, coverage, source SBOM) of scans older than `retention_days` (default 365, at least 30), finished jobs after 30 days, one-time release tokens 30 days after they expired, and the occurrences of findings fixed more than a month ago. Scan rows with their hashes and versions stay |
| `kpi_snapshots` | refreshes every project's KPI snapshot and writes the day's history point |
| `bugs_quiet` | bug patterns not seen for 24 hours since their service's new version, or for 7 days, count as fixed; plain error patterns that stayed below the threshold for 24 hours are forgotten |

```bash
curl -fsS -X PUT -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"daily_time": "02:30", "retention_days": 730}' $LEUCHTFEUER_URL/api/v1/admin/settings/schedules
curl -fsS -X POST -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" $LEUCHTFEUER_URL/api/v1/admin/schedules/retention/run
```

Keep `retention_days` at least as long as your audit cycle.

## Audit log

Everything that changes state writes an audit entry: the token's name, the actor, the action, the
object, before and after (secrets redacted), the client address.

```bash
curl -fsS -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" "$LEUCHTFEUER_URL/api/v1/admin/audit?action=triage.updated&since=2026-12-01T00:00:00Z"
curl -fsS -H "Authorization: Bearer $LEUCHTFEUER_TOKEN" -o audit.csv "$LEUCHTFEUER_URL/api/v1/admin/audit/export?format=csv"
```

## Backup and restore

Everything lives in PostgreSQL, plus `LEUCHTFEUER_SECRET_KEY` (without it the stored webhook secrets and
the SMTP password cannot be decrypted). Back up both, separately.

```bash
docker compose exec -T db pg_dump -U leuchtfeuer -d leuchtfeuer -Fc > leuchtfeuer-$(date +%F).dump
```

Kubernetes with an external database: use its backups (point-in-time recovery) or run `pg_dump` against
it. Restore into the same or a newer Leuchtfeuer version with the same secret key; the steps are in
[deploy/compose/README.md](../deploy/compose/README.md#restore). `GET /api/v1/system/info`
shows the version, the migration, the worker's heartbeat and the job queue.

## Upgrades

1. Read the release notes.
2. Back up.
3. Move the image to the new `:sha-<commit>` or digest (Compose and Arcane: `LEUCHTFEUER_IMAGE`, and
   `LEUCHTFEUER_CLI_IMAGE` with the `logs` profile; Helm: `image.digest`).
4. Deploy. `web` runs the migrations on start under a PostgreSQL advisory lock; the worker waits for
   them. Helm also runs a migrate job as a hook.
5. Check `GET /api/health` (version and revision) and `GET /api/ready`.

Pipelines download the CLI from the server, so they follow the upgrade by themselves. Generated
pipelines in repositories change only when someone runs `leuchtfeuer init` again.

## Rotating the secret key

1. Put the current key into `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` and a new one into
   `LEUCHTFEUER_SECRET_KEY`, restart.
2. Run `python -m app rotate-secrets` in the web container
   (`docker compose exec web /app/.venv/bin/python -m app rotate-secrets`). It re-encrypts the webhook
   secrets and headers and the SMTP password stored in the database.
3. Remove the old key and restart.

The sessions' CSRF tokens derive from the key, so open web UI pages need a reload after step 1.

## Troubleshooting

* `web` or `worker` stop right after the start with `Leuchtfeuer cannot start, the configuration is
  invalid:`: the lines below it name each variable to fix (not set, a placeholder, too short).
* The `web` log warns that `LEUCHTFEUER_PUBLIC_URL` is an example address: it still holds a copied
  example; set the server's address or remove the variable and set it in the web UI.
* `GET /api/ready` answers 503: the database or a migration. Check the `web` logs.
* Worker unhealthy: no heartbeat. Check the `worker` logs and `GET /api/v1/system/info`.
* Notifications do not arrive: the worker logs each failed delivery. The target must be reachable from
  the worker and must not resolve to a loopback or link-local address (use the LAN address of a service
  on the same host, not `localhost`).
* Problem links in notifications are relative or point to the wrong host: set the public URL (web UI,
  `PATCH /api/v1/settings` or `LEUCHTFEUER_PUBLIC_URL`).
* A setting is read-only in the web UI or answers 409 `setting_managed_by_env`: its variable is set; remove
  it from the environment to manage the setting in the UI.
* 403 `password_change_required`: the user must change the password first (`POST /api/v1/auth/password`).
  429 `account_locked`: wait 15 minutes, or an admin resets the password.
* Logs do not become events: the record's `service.name` must be listed by a project (see
  `GET /api/v1/admin/ingest/unknown-services`), and the record must be an error.
* CI answers 429: a CI token may make 120 requests a minute to the `/ci` endpoints.
