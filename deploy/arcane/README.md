# Deploy with Arcane

[Arcane](https://getarcane.app) manages Docker hosts through a web UI and an API. `deploy/arcane/compose.yml`
runs Leuchtfeuer on such a host behind Traefik: PostgreSQL (`db`), `web` and `worker`, plus the optional log
relay `logs` (profile `logs`). It is the same stack as `deploy/compose/docker-compose.yml`, but without a host
port: Traefik (docker provider) routes `Host(${LEUCHTFEUER_HOST})` to `web:8000` over your Traefik network,
and TLS is terminated in front of Traefik or by Traefik itself (for example behind a Cloudflare tunnel).

Optionally, GitHub Actions redeploys the project after every tested commit, without a stored secret
(workload identity federation, below). The [home lab guide](../../docs/home-lab.md) continues
from a running instance to repositories, Home Assistant and phone notifications.

## Requirements

* A Linux host (amd64 or arm64; a Raspberry Pi 4 or 5 works; 1 vCPU, 1 GB RAM, 10 GB disk to start with)
  with Docker, Arcane and Traefik (docker provider, an external network that Traefik watches).
* A host name for Leuchtfeuer that your users and CI runners reach (GitHub's hosted runners need a public
  one: a Cloudflare tunnel or a port forward to Traefik).
* Direct outbound connections to your webhook targets and SMTP server, if you use them.

## 1. The project in Arcane

Create a project in Arcane (in its UI, or through its API with an admin API key) with the content
of `deploy/arcane/compose.yml` as its compose file and this `.env` (each `<…>` its own
`openssl rand -hex 32`):

```dotenv
POSTGRES_PASSWORD=<openssl rand -hex 32>
LEUCHTFEUER_SECRET_KEY=<openssl rand -hex 32>
LEUCHTFEUER_ADMIN_PASSWORD=<openssl rand -hex 32>
LEUCHTFEUER_HOST=leuchtfeuer.example.com
TRAEFIK_NETWORK=traefik
```

**Set the admin password before the host name is public.** Without `LEUCHTFEUER_ADMIN_PASSWORD` the first
login is `admin` / `admin` and asks for a new password; whoever reaches the server first chooses it. Behind
a tunnel or a port forward that is anyone on the internet, so set it as above (its password then follows
the variable at every start and can't be changed in the web UI), or log in once from your LAN before you
publish the host name.

*Deploy* (or *Redeploy*), then check `https://<LEUCHTFEUER_HOST>/api/ready` and log in as `admin`. Install
the CLI on your workstation and log it in through the browser:

```bash
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com
leuchtfeuer login --url https://leuchtfeuer.example.com
```

The `.env` holds the only copy of the secrets: **back it up together with the `db-data` volume**. Without
the secret key the secrets stored in the database (webhook secrets and headers, the SMTP password) cannot
be decrypted.

### The `.env`

| Variable | Value |
| --- | --- |
| `POSTGRES_PASSWORD` | required, random, letters and digits only (`openssl rand -hex 32`); the compose file builds `DATABASE_URL` from it. Never the `change-me` of the example files |
| `LEUCHTFEUER_SECRET_KEY` | required, random (`openssl rand -hex 32`); encrypts the stored secrets. Leuchtfeuer refuses to start with a placeholder. Rotate it only with `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` ([deploy/compose/README.md](../compose/README.md#rotating-the-secret-key)) |
| `LEUCHTFEUER_HOST` | required: the host name Traefik routes to `web` (and the default of the public URL) |
| `TRAEFIK_NETWORK`, `TRAEFIK_ENTRYPOINT` | your Traefik network (`gitops_default`) and entrypoint (`web`) |
| `LEUCHTFEUER_ADMIN_USERNAME`, `LEUCHTFEUER_ADMIN_PASSWORD` | the bootstrap admin's name (`admin`) and password, kept in step at every start |
| `LEUCHTFEUER_ADMIN_TOKEN` | optional (`openssl rand -hex 32`): an API token for automation that acts as the bootstrap admin |
| `DATABASE_URL` | optional: another database instead of the bundled one |
| `LEUCHTFEUER_PUBLIC_URL` | optional: the public URL, default `https://<LEUCHTFEUER_HOST>` |
| `LEUCHTFEUER_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM`, `_STARTTLS` | optional, or in the web UI: SMTP server for email subscriptions (port `587`, STARTTLS `true` by default) |
| `LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS` | optional, or in the web UI: a problem raised again within it is not delivered again to the same subscription (`6` by default, `0` delivers every event) |
| `LEUCHTFEUER_IMAGE_MIRROR`, `LEUCHTFEUER_DOWNLOAD_MIRROR` | optional, or in the web UI: registry prefix for the images of generated pipelines, https prefix for their GitHub release downloads |
| `LEUCHTFEUER_IMAGE`, `LEUCHTFEUER_CLI_IMAGE` | optional: pin a commit instead of `:main` (`…/app:sha-<commit>` or `@sha256:<digest>`), or your own images |
| `LEUCHTFEUER_WORKER_THREADS`, `LEUCHTFEUER_WEB_WORKERS` | optional: `2`, `2` |
| `COMPOSE_PROFILES=logs`, `ARCANE_URL`, `ARCANE_API_KEY`, `ARCANE_ENVIRONMENT`, `LEUCHTFEUER_INGEST_TOKEN` | optional: the log relay, see below |

The public URL, SMTP, the cooldown and the mirrors are instance settings: a variable set in the `.env`
wins and makes the setting read-only in the web UI; unset, the value set in the UI applies, else the
default. `LEUCHTFEUER_PUBLIC_URL` always has a value here (the Traefik host by default), so it is read-only
in the UI.

Webhook targets in the LAN work: the worker reaches private addresses through the host's bridge, and
Leuchtfeuer allows them as targets (never link-local or cloud metadata addresses). A service on the Docker
host itself (for example Home Assistant with `network_mode: host`) is `http://host.docker.internal:<port>`:
web and worker map that name to the host's gateway.

### Changing the project

Change the project in Arcane whenever `deploy/arcane/compose.yml` or the `.env` changes, in the UI or
through Arcane's API with an admin API key:

| What | In Arcane | API (`/api/agents/{id}/projects/{projectId}`) |
| --- | --- | --- |
| Compose file = `deploy/arcane/compose.yml` | project → *Compose* | `PATCH` with `composeContent` |
| `.env` | project → *Environment* | `PATCH` with `envContent`; read it first from `GET …/compose`, it holds the secrets |
| Start or apply | *Redeploy* | `POST …/deploy?action=redeploy` with `{"pullPolicy":"always"}` |

`{id}` is the environment id (`0` for Arcane's local environment). Send a `User-Agent` other than Python's
default with API calls when Cloudflare is in front of Arcane: it refuses `Python-urllib`.

## 2. Continuous deployment from GitHub Actions (optional)

`.github/workflows/deploy.yml` runs after a successful `ci` run on `main` (or manually on `main`) and calls
`deploy/arcane/arcane_deploy.py deploy`:

```
push to main ──► ci: tests, then the changed images → ghcr.io/<owner>/leuchtfeuer/{app,cli,dast}:sha-<commit> (amd64+arm64)
                   ├─ publish: sign, attest SBOM, tag :main (same digest)
                   └─ success ──► deploy (no secrets)
                                    ├─ check: ghcr app:main == this commit's image (no new app or cli image: nothing to deploy)
                                    ├─ GitHub deployment "production" (in_progress)
                                    ├─ GitHub OIDC token ─► POST /api/auth/federated/token ─► Arcane bearer
                                    ├─ Arcane: up / redeploy the project, pullPolicy=always
                                    ├─ wait: project running, /api/health revision == the image's commit, /api/ready
                                    └─ GitHub deployment status success / failure (+ URL, log)
monitor (every 30 min, federated) ──► project status + /api/health + /api/ready ─► issue "production-down"
```

### Authentication: workload identity federation

The jobs authenticate without stored secrets. A job requests a GitHub OIDC token with your Arcane URL as
audience (`permissions: id-token: write`) and exchanges it at `POST /api/auth/federated/token` (RFC 8693,
form-encoded) for a short-lived Arcane token, sent as `Authorization: Bearer`. In Arcane, create a
federated credential:

| Field | Value |
| --- | --- |
| Issuer | `https://token.actions.githubusercontent.com` |
| Audience | your Arcane URL, e.g. `https://arcane.example.com` |
| Subject | `repo:<owner>@<owner id>/*:ref:refs/heads/main` (glob) |
| Role | `Deployer` |

The Deployer role can **pull, up and redeploy existing projects and read their state**. It cannot create
projects or change a project's compose file or `.env`, so an Arcane admin sets the project up once
(section 1). Hence:

* The deploy job has **no `environment:` key**. With one, GitHub sets the subject to
  `…:environment:production`, which the credential above does not match. The run still shows up under
  *Deployments*, because the workflow creates a GitHub deployment and its statuses through the API.
* Deploys only run from `main`, the only ref the subject allows.
* Every exchange needs a fresh GitHub token, because Arcane rejects replayed tokens.

### GitHub side

* *Settings → Secrets and variables → Actions*: the secrets `ARCANE_URL` and `LEUCHTFEUER_PUBLIC_URL`
  (addresses, not credentials; as secrets they stay out of the logs), the variable `DEPLOY_ENABLED` = `true`,
  which switches the `deploy` and `monitor` workflows on, and optionally the variables
  `ARCANE_ENVIRONMENT_ID` (`0`) and `ARCANE_PROJECT` (`leuchtfeuer`).
* After the first `ci` run on `main`, make the packages public so Arcane can pull them:
  *Packages → leuchtfeuer/app* (and *leuchtfeuer/cli* with the `logs` profile) *→ Package settings →
  Change visibility*. Or give Arcane registry credentials for `ghcr.io`.
* *Actions → deploy → Run workflow* (on `main`, optional `dry_run`) redeploys the current `:main`.
* `.github/workflows/monitor.yml` checks the project and `/api/health` and `/api/ready` every 30 minutes
  and opens an issue labelled `production-down` when they fail.

### The deploy script

`arcane_deploy.py` (Python standard library only) implements the Arcane v3 API:

* `POST /api/auth/federated/token` (not listed in Arcane's OpenAPI document, but served)
* `GET /api/agents/{id}`, `GET /api/agents/{id}/projects` (list by `name`)
* `GET /api/agents/{id}/projects/{projectId}` and `…/runtime`
* `POST /api/agents/{id}/projects/{projectId}/deploy?action=up|redeploy` (NDJSON stream)

```bash
python3 -m unittest -v deploy/arcane/test_arcane_deploy.py       # fake Arcane + fake GitHub OIDC endpoint
ARCANE_URL=https://arcane.example.com ARCANE_API_KEY=<key> python3 deploy/arcane/arcane_deploy.py status
```

Its docstring lists every variable (`ARCANE_URL`, `ARCANE_API_KEY`, `ARCANE_PROJECT`, `DRY_RUN`, …). After
an Arcane upgrade, the `monitor` workflow is the first to notice an API change: it reports
`HTTP 404 … API endpoint not found`.

## 3. Logs from this Docker host (optional)

The optional service `logs` (`ghcr.io/fa-krug/leuchtfeuer/cli`, `leuchtfeuer logs arcane`) reads the logs of
every container on this host through Arcane's API and relays error lines to Leuchtfeuer's OTLP endpoint as
`service.name` = `<compose project>/<service>`. Leuchtfeuer groups them into patterns and sends a `bug`
notification with a fix prompt for every new one.

1. In Arcane, create an API key with **only** the permissions to list containers and to read container
   logs. It cannot start, stop or change anything.
2. Create an ingest token (`lfi_…`) in Leuchtfeuer as an admin
   (`leuchtfeuer token create --kind ingest --name docker-host`).
3. Add to the project's `.env`: `COMPOSE_PROFILES=logs`, `ARCANE_URL` (your Arcane URL, or Arcane's
   container address when it shares the Traefik network), `ARCANE_API_KEY`, `ARCANE_ENVIRONMENT=0` and
   `LEUCHTFEUER_INGEST_TOKEN`. Pin `LEUCHTFEUER_CLI_IMAGE` to the same commit as `LEUCHTFEUER_IMAGE` when
   you pin.
4. *Redeploy*. The relay sends to `http://web:8000` on the project's internal network, refreshes the
   container list every minute and reconnects each log stream from its last timestamp.

The relay holds no state and no secret but its two keys; it runs as the CLI image (static binary, no shell,
non-root, read-only root, 128 MB). Without the profile nothing of it runs. Map each compose project to its
Leuchtfeuer project with `leuchtfeuer project services <project> --add '<compose project>/*'`.
