# Leuchtfeuer with Docker Compose (single VM)

This setup runs three containers on one host:

| Service | Image | Purpose |
| --- | --- | --- |
| `db` | `postgres:17.10` | Data, job queue and blob store (no Redis, no object storage needed) |
| `web` | `leuchtfeuer/app` (`web`) | REST API under `/api`, the OTLP log endpoint, login, CLI downloads; runs database migrations on start |
| `worker` | `leuchtfeuer/app` (`worker`) | Background jobs: notification delivery (webhook, email) with retries, KPI snapshots, retention, expired risks |

One more service is optional, behind the Compose profile `logs`: the log relay (image `leuchtfeuer/cli`,
`leuchtfeuer logs arcane`), see [Logs from this Docker host](#logs-from-this-docker-host).

Every check runs in your projects' CI: the CLI there uploads scans, SBOMs and pipeline results to `web`.
Leuchtfeuer itself only stores, judges and notifies. Its only outbound connections are webhook deliveries
and the SMTP server.

## Requirements

* Docker Engine 24+ with the Compose plugin (`docker compose version`)
* 1 vCPU, 1 GB RAM and 10 GB disk to start with (SARIF and SBOMs are stored in PostgreSQL); Linux on
  amd64 or arm64 (a Raspberry Pi 4 or 5 works)
* Direct outbound connections to your webhook targets and your SMTP server, if you use them: webhook
  deliveries go to the checked address of their target and never through an HTTP proxy

## First deploy

```bash
cd deploy/compose
sh init-env.sh                  # .env (mode 600) from .env.example with generated secrets
# Optional before the first start, in .env: LEUCHTFEUER_ADMIN_PASSWORD, LEUCHTFEUER_PUBLIC_URL, and a
# pinned image instead of the moving :main (recommended in production):
#   LEUCHTFEUER_IMAGE=ghcr.io/fa-krug/leuchtfeuer/app:sha-<commit>

docker compose config --quiet   # validates the file and your .env
docker compose up -d
docker compose ps               # web and worker become "healthy" after about a minute
curl -fsS localhost:8080/api/ready
```

`init-env.sh` (also `make compose-env` from the repository root) generates `POSTGRES_PASSWORD` and
`LEUCHTFEUER_SECRET_KEY` with `openssl rand -hex 32` and never overwrites an existing `.env`. To write
`.env` by hand, `cp .env.example .env`, replace each `change-me` with `openssl rand -hex 32` and
`chmod 600 .env`. The compose file builds `DATABASE_URL` from `POSTGRES_PASSWORD`, so the password is
written once (keep it URL-safe, as hex is). Leuchtfeuer refuses to start with the placeholder as
`LEUCHTFEUER_SECRET_KEY`; PostgreSQL would accept `change-me` as its password, so never start with it.

**Images.** CI publishes two tags: `:main` (moves to every tested commit of `main`, the default here) and
`:sha-<commit>` (only for commits that changed the image). There is no `:latest`. Pin by `:sha-<commit>` or by digest
(`ghcr.io/fa-krug/leuchtfeuer/app@sha256:<digest>`); every image is signed with cosign (keyless) and
carries an SBOM attestation.

**First login.** The bootstrap admin is `admin` with the password `admin`; the first login asks for a new
password, and until then every request except changing it answers 403 `password_change_required`. Log in
at `http://<host>:8080` **before** the server is reachable from the internet (the reverse proxy below):
until you have, anyone who reaches it can log in as `admin` and choose the password. Port 8080 of a host
with a public address is reachable already: there, set `LEUCHTFEUER_ADMIN_PASSWORD` (and optionally
`LEUCHTFEUER_ADMIN_USERNAME`) in `.env` before the first start, or bind the port to localhost
(`LEUCHTFEUER_HTTP_PORT=127.0.0.1:8080`) and log in through `ssh -L 8080:127.0.0.1:8080 <host>`. With
`LEUCHTFEUER_ADMIN_PASSWORD` the admin starts with that password, and its password follows the variable
at every start.

Then set the public URL (Admin, Settings), install the CLI on your workstation and log it in:

```bash
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com
leuchtfeuer login --url https://leuchtfeuer.example.com   # browser login; a device code over SSH
leuchtfeuer init                                          # in a repository: CI jobs, .leuchtfeuer.yml, CI token
```

`leuchtfeuer login` saves a personal token (`cli@<host>`) to `~/.config/leuchtfeuer/config.toml`, readable
by you only. For scripts, `POST /api/v1/auth/token` returns a token for a user name and password
([API reference](../../docs/api.md#authentication)).

Give every person their own user (Admin, Users in the web UI, or `POST /api/v1/admin/users`) and every
agent its own token, so every change records who made it. `LEUCHTFEUER_ADMIN_TOKEN` is optional: an API
token for automation that acts as the bootstrap admin.

## Environment

| Variable | Required | Purpose |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | yes | Password of the bundled PostgreSQL user `leuchtfeuer`, URL-safe (hex) |
| `DATABASE_URL` | no | Built from `POSTGRES_PASSWORD`: `postgresql+psycopg://leuchtfeuer:${POSTGRES_PASSWORD}@db:5432/leuchtfeuer`. Set it for another database |
| `LEUCHTFEUER_SECRET_KEY` | yes | Encrypts stored secrets; back it up with the database. At least 16 characters, not the placeholder |
| `LEUCHTFEUER_ADMIN_USERNAME` | no | The bootstrap admin's name (`admin`), created when no user exists |
| `LEUCHTFEUER_ADMIN_PASSWORD` | no | The bootstrap admin's password, kept in step at every start. Unset: the first login is `admin` / `admin` with a forced change |
| `LEUCHTFEUER_ADMIN_TOKEN` | no | API token for automation that acts as the bootstrap admin (compared by its hash, never stored) |
| `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` | no | Old secret keys during a rotation, comma separated |
| `LEUCHTFEUER_WEB_WORKERS`, `LEUCHTFEUER_WORKER_THREADS` | no | Uvicorn processes (2), worker job threads (4) |
| `LEUCHTFEUER_LOG_LEVEL` | no | `info` |
| `LEUCHTFEUER_HTTP_PORT` | no | Published port of `web` (`8080`; `127.0.0.1:8080` behind a local proxy) |
| `LEUCHTFEUER_FORWARDED_ALLOW_IPS` | no | Proxies whose `X-Forwarded-*` headers are trusted (`127.0.0.1`) |
| `LEUCHTFEUER_IMAGE` | no | App image (`ghcr.io/fa-krug/leuchtfeuer/app:main`) |
| `COMPOSE_PROFILES=logs`, `ARCANE_URL`, `ARCANE_API_KEY`, `ARCANE_ENVIRONMENT` (`0`), `LEUCHTFEUER_INGEST_TOKEN`, `LEUCHTFEUER_CLI_IMAGE` | for the log relay | See [Logs from this Docker host](#logs-from-this-docker-host) |
| `HTTPS_PROXY`, `NO_PROXY` | no | Outbound proxy for the log relay's connection to Arcane only; keep `db` and `web` in `NO_PROXY` |

The instance settings are edited in the web UI (or with `PATCH /api/v1/settings`). Each also has a
variable; one set in `.env` wins and makes that setting read-only in the UI. Leave it unset to manage the
setting in the UI; without a value there, the default applies.

| Variable | Default | Setting |
| --- | --- | --- |
| `LEUCHTFEUER_PUBLIC_URL` | empty | The address users and agents reach Leuchtfeuer at; problem links in notifications point here. `.env.example` leaves it commented out, so you set it in the UI; the server logs a warning for an `example.com` address |
| `LEUCHTFEUER_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM`, `_STARTTLS` | empty, `587`, empty, empty, `leuchtfeuer@localhost`, `true` | SMTP server for email subscriptions |
| `LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS` | `6` | A problem raised again within it is not delivered again to the same subscription; `0` delivers every event |
| `LEUCHTFEUER_IMAGE_MIRROR` | empty | Registry prefix every image of generated pipelines is pulled through (`registry.internal/mirror`) |
| `LEUCHTFEUER_DOWNLOAD_MIRROR` | empty | https prefix that replaces `https://github.com` in the release downloads of generated pipelines (sha256 checks stay) |

Webhook targets may live in your LAN (private addresses, e.g. a home automation server); link-local and
cloud metadata addresses are always refused.

## Logs from this Docker host

When Arcane manages this host, the optional service `logs` reads the logs of every container through
Arcane's API and relays error lines (stderr and lines with `ERROR`, `FATAL`, `CRITICAL`, `panic`,
`Traceback`, `Exception`; stack traces joined) to Leuchtfeuer's OTLP endpoint, with `service.name` =
`<compose project>/<service>`. Leuchtfeuer groups them into patterns and sends a `bug` notification with a
fix prompt for each new one.

1. In Arcane, create an API key with only the **container list** and **container logs** permissions.
2. Create an ingest token (`lfi_…`) with an admin's token
   (`leuchtfeuer token create --kind ingest --name docker-host`).
3. In `.env`: `COMPOSE_PROFILES=logs`, `ARCANE_URL` (as reached from the container), `ARCANE_API_KEY`,
   `ARCANE_ENVIRONMENT` (`0` for Arcane's local environment), `LEUCHTFEUER_INGEST_TOKEN`.
4. `docker compose up -d`, then `docker compose logs -f logs`.

The relay sends to `http://web:8000` inside the stack. It runs as the CLI image (a static binary, no shell,
non-root, read-only), keeps no state and picks up recreated containers within a minute. Leuchtfeuer maps
each `service.name` to the project that lists it among its services.

## TLS and reverse proxy

The web container speaks plain HTTP on port 8000 (published as `8080`). Put a reverse proxy in
front for TLS and bind the published port to localhost (`LEUCHTFEUER_HTTP_PORT=127.0.0.1:8080`).
The proxy must forward `Host`, `X-Forwarded-Proto` and `X-Forwarded-For` and allow request bodies of
at least 50 MB (CI uploads of SARIF and SBOMs).

Caddy example (`/etc/caddy/Caddyfile`):

```caddyfile
leuchtfeuer.example.com {
    request_body {
        max_size 100MB
    }
    reverse_proxy 127.0.0.1:8080
}
```

nginx example:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name leuchtfeuer.example.com;
    # ssl_certificate ...; ssl_certificate_key ...;
    client_max_body_size 100m;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 120s;
    }
}
```

## Corporate CA

Webhook deliveries and email connect directly (a webhook goes to the address its target's name was checked
against, so an HTTP proxy is never used for it). For an internal CA (webhook targets or an SMTP server with a
certificate from it), mount a bundle and point `SSL_CERT_FILE` at it with a `docker-compose.override.yml`:

```yaml
services:
  web:
    volumes:
      - /etc/ssl/certs/ca-certificates.crt:/etc/leuchtfeuer/ca.crt:ro
    environment:
      SSL_CERT_FILE: /etc/leuchtfeuer/ca.crt
  worker:
    volumes:
      - /etc/ssl/certs/ca-certificates.crt:/etc/leuchtfeuer/ca.crt:ro
    environment:
      SSL_CERT_FILE: /etc/leuchtfeuer/ca.crt
```

Mount a full bundle (the public CAs plus yours), as the host's `ca-certificates.crt` above is.

## Backup

Everything Leuchtfeuer knows lives in PostgreSQL, plus `LEUCHTFEUER_SECRET_KEY` from `.env`
(needed to decrypt stored secrets: webhook secrets and headers, the SMTP password). Back up both.

```bash
# Consistent online dump (custom format, compressed)
docker compose exec -T db pg_dump -U leuchtfeuer -d leuchtfeuer -Fc > leuchtfeuer-$(date +%F).dump

# Keep .env (or at least LEUCHTFEUER_SECRET_KEY) in your secret store, not next to the dump.
```

Schedule the dump with cron or a systemd timer and copy it off the host. Test restores regularly.

## Restore

```bash
docker compose stop web worker
docker compose exec -T db dropdb -U leuchtfeuer --if-exists leuchtfeuer
docker compose exec -T db createdb -U leuchtfeuer leuchtfeuer
docker compose exec -T db pg_restore -U leuchtfeuer -d leuchtfeuer --no-owner < leuchtfeuer-2026-12-13.dump
docker compose up -d web worker    # web applies newer migrations if the image is newer
```

Restore into the same or a newer Leuchtfeuer version, never an older one. Use the same
`LEUCHTFEUER_SECRET_KEY` as the source installation.

## Rotating the secret key

1. Put the current key into `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` and a new one into `LEUCHTFEUER_SECRET_KEY`.
2. `docker compose up -d`, then `docker compose exec web /app/.venv/bin/python -m app rotate-secrets`.
3. Remove the old key from `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` and run `docker compose up -d` again.

`rotate-secrets` re-encrypts the webhook secrets and headers and the SMTP password stored in the database.
The admin token and the admin password are independent of the secret key: change them in `.env` and run
`docker compose up -d` whenever you like.

## Upgrade

1. Read the release notes (breaking changes, minimum version for direct upgrades).
2. Take a backup (see above).
3. Change `LEUCHTFEUER_IMAGE` in `.env` to the new commit (`:sha-<commit>` or digest); with the default
   `:main`, `docker compose pull` fetches it. Move `LEUCHTFEUER_CLI_IMAGE` along with the `logs` profile.
4. `docker compose pull && docker compose up -d`. The web container runs the migrations on start
   (protected by a PostgreSQL advisory lock), the worker waits for them.
5. Check `curl -fsS localhost:8080/api/health` (version and revision) and `leuchtfeuer status`.

PostgreSQL major upgrades (17 → 18) need a dump and restore into a new volume; Renovate does not
propose them automatically.

## Troubleshooting

* web or worker exit right away: `docker compose logs web` names each invalid variable
  (`Leuchtfeuer cannot start, the configuration is invalid: LEUCHTFEUER_SECRET_KEY: is still the
  placeholder …`).
* `docker compose ps` shows `unhealthy` for web: `docker compose logs web` (usually the database password
  or a failed migration). `curl -fsS localhost:8080/api/ready` tells whether DB and migrations are ok.
* Worker unhealthy: no heartbeat in the database. Check `docker compose logs worker`.
* A setting is read-only in the web UI: its variable is set in `.env`. Remove it there and run
  `docker compose up -d` to manage it in the UI.
* Locked out after 5 failed logins: wait 15 minutes, or let another admin reset the password.
* Notifications do not arrive: `docker compose logs worker` shows each failed delivery; the worker retries
  them. Webhook targets must be reachable from the worker container.
* `logs` restarts: `docker compose logs logs` (usually `ARCANE_URL`, the API key's permissions or the
  ingest token).
