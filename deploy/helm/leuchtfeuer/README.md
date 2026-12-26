# Leuchtfeuer Helm chart

Deploys Leuchtfeuer on Kubernetes or OpenShift:

* `web` Deployment (API, OTLP log endpoint, login, CLI downloads; port 8000) with Service, optional
  Ingress, OpenShift Route or Gateway API HTTPRoute
* `worker` Deployment (background jobs: notification delivery by webhook and email, KPI snapshots,
  retention, expired risks)
* `migrate` Job as Helm hook (pre-install/pre-upgrade; post-install with the bundled database)
* Secret with `DATABASE_URL`, `LEUCHTFEUER_SECRET_KEY` and the optional `LEUCHTFEUER_ADMIN_PASSWORD`,
  `LEUCHTFEUER_ADMIN_TOKEN` and SMTP password, or your own `existingSecret`
* optional single-pod PostgreSQL 17 StatefulSet (`postgresql.enabled`, evaluation only)
* PodDisruptionBudgets, optional NetworkPolicies, a `helm test` readiness check

Every pod is compatible with the OpenShift `restricted-v2` SCC: no fixed UID, `runAsNonRoot`, all
capabilities dropped, `seccompProfile: RuntimeDefault`, read-only root filesystem with an `emptyDir` for
`/tmp`, no ServiceAccount token (Leuchtfeuer never calls the Kubernetes API).

## Requirements

* Kubernetes 1.27+ or OpenShift 4.14+, Helm 3.
* PostgreSQL 17 (managed or operator-run; the bundled one is for evaluation).
* For `httpRoute`: the Gateway API CRDs (`gateway.networking.k8s.io/v1`) and a Gateway.

## Install

```bash
kubectl create namespace leuchtfeuer
kubectl -n leuchtfeuer create secret generic leuchtfeuer-app \
  --from-literal=database-url='postgresql+psycopg://leuchtfeuer:<password>@<db-host>:5432/leuchtfeuer' \
  --from-literal=secret-key="$(openssl rand -hex 32)"
# optional: --from-literal=admin-password=<password> --from-literal=admin-token="$(openssl rand -hex 32)"
#           --from-literal=smtp-password=<password>

helm upgrade --install leuchtfeuer oci://ghcr.io/fa-krug/leuchtfeuer/charts/leuchtfeuer \
  --version 0.1.0 -n leuchtfeuer \
  --set existingSecret=leuchtfeuer-app \
  --set image.digest=sha256:<digest of the signed image> \
  --set ingress.enabled=true --set ingress.hosts[0].host=leuchtfeuer.example.com
# or: --set route.enabled=true --set route.host=leuchtfeuer.apps.example.com      (OpenShift)
# or: --set httpRoute.enabled=true --set httpRoute.parentRefs[0].name=<gateway> \
#     --set httpRoute.hostnames[0]=leuchtfeuer.example.com                         (Gateway API)
```

From a checkout use `deploy/helm/leuchtfeuer` instead of the OCI reference. Its `appVersion` names no
published image there: set `image.tag` to `main` or `sha-<commit>` (the tags CI publishes, the
latter only for commits that changed the image; there is no `latest`), or pin the digest.

Then log in as the bootstrap admin. Without an `admin-password`, the first login is `admin` / `admin` and
asks for a new password; until it is changed, anyone who reaches the server can log in and choose it. With
an ingress, route or httpRoute the server is reachable as soon as it starts, so set `admin-password` in the
Secret for any cluster reachable from outside, or log in first through
`kubectl -n leuchtfeuer port-forward svc/leuchtfeuer 8080:80` and `http://localhost:8080`. With an
`admin-password` the admin (`adminUsername`, default `admin`) has that password, which follows the Secret
at every start.

Create users and their project memberships (Admin, Users in the web UI), then install the CLI and log it
in through the browser, and register repositories:

```bash
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com
leuchtfeuer login --url https://leuchtfeuer.example.com   # browser login; --device for a code
leuchtfeuer init                                          # in a clone of a repository
```

For scripts, `POST /api/v1/auth/token` returns a token for a user name and password (see the
[API reference](../../../docs/api.md#authentication)).

The optional admin token (`admin-token`) is an API token for automation, e.g. a parent chart: it acts as
the bootstrap admin with every scope and is never stored by the application.

## Instance settings

The public URL, SMTP, the notification cooldown and the mirrors are instance settings that admins edit
in the web UI or with `PATCH /api/v1/settings`. The values `publicUrl`, `smtp.*`, `notifications.*` and
`mirrors.*` are the alternative: each one that is set becomes its environment variable, which wins and
makes that setting read-only in the UI. A value left empty (or `null`) is not set, so the database value
applies, else the built-in default. `publicUrl` falls back to the ingress, route or httpRoute host, so with
one of them the public URL is always set here.

## Evaluation with the bundled PostgreSQL

```bash
helm upgrade --install leuchtfeuer deploy/helm/leuchtfeuer -n leuchtfeuer \
  --set image.tag=main \
  --set postgresql.enabled=true \
  --set postgresql.auth.password="$(openssl rand -hex 24)" \
  --set secretKey="$(openssl rand -hex 32)"
```

The bundled database is a single pod without replication or backups. Use a managed or operator-run
PostgreSQL 17 (CloudNativePG, Crunchy, a cloud service) for production.

## As a subchart

The chart works as a dependency of another chart:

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
  fullnameOverride: leuchtfeuer        # Services and pods named leuchtfeuer, leuchtfeuer-web, …
  existingSecret: my-app-leuchtfeuer   # the parent's Secret
  existingSecretKeys:
    databaseUrl: LEUCHTFEUER_DATABASE_URL
    secretKey: LEUCHTFEUER_SECRET_KEY
    adminPassword: LEUCHTFEUER_ADMIN_PASSWORD   # optional key
    adminToken: LEUCHTFEUER_ADMIN_TOKEN         # optional key: the parent's automation token
  publicUrl: https://leuchtfeuer.example.com
```

* Names derive from the parent's release (`<release>-leuchtfeuer`) unless `fullnameOverride` is set; nothing
  is hard-coded. Selectors and NetworkPolicies match `app.kubernetes.io/name` too, so the parent's own pods
  with the same instance and component labels are never selected.
* The migrate Job is a `pre-install` hook (`post-install` with the bundled PostgreSQL), so the
  `existingSecret` must exist before it runs: create it outside the release or as a hook with a lower weight
  (the chart's own Secret uses `-10`).
* The parent reaches the API inside the cluster at `http://<fullname>.<namespace>.svc` (port `service.port`,
  80) with the admin token (it acts as the bootstrap admin, recorded as `admin`) or a personal token. With `networkPolicy.enabled`, allow the parent's pods in
  `networkPolicy.webIngressFrom` (and keep the CI runners' and the ingress controller's path open).
* With `postgresql.enabled`, `DATABASE_URL` is built from the bundled database's password, so the
  `existingSecret` needs no `database-url` key.

## Important values

| Value | Default | Notes |
| --- | --- | --- |
| `image.repository` / `image.tag` / `image.digest` | `ghcr.io/fa-krug/leuchtfeuer/app` / appVersion / empty | Pin the digest in production |
| `existingSecret` | empty | Keys `database-url`, `secret-key`, optional `admin-password`, `admin-token` and `smtp-password` (names in `existingSecretKeys`) |
| `database.url`, `secretKey` | empty | Only when `existingSecret` is empty; `secretKey` at least 32 characters |
| `adminUsername` | empty (= `admin`) | `LEUCHTFEUER_ADMIN_USERNAME`: the bootstrap admin, created when no user exists |
| `adminPassword` | empty | `LEUCHTFEUER_ADMIN_PASSWORD`, at least 12 characters, only when `existingSecret` is empty. Empty: the first login is `admin` / `admin` with a forced change |
| `adminToken` | empty | `LEUCHTFEUER_ADMIN_TOKEN`, at least 32 characters, only when `existingSecret` is empty: the automation token |
| `publicUrl` | empty (= the ingress, route or httpRoute host) | `LEUCHTFEUER_PUBLIC_URL`: problem links in notifications. Read-only in the UI when set |
| `smtp.host`, `smtp.port`, `smtp.username`, `smtp.password`, `smtp.from`, `smtp.starttls` | empty, `null`, empty, empty, empty, `null` | `LEUCHTFEUER_SMTP_*`; each one set is read-only in the UI. Unset: the UI's value, else port `587`, STARTTLS on, no host (no email) |
| `notifications.cooldownHours` | `null` | `LEUCHTFEUER_NOTIFY_COOLDOWN_HOURS`: a problem raised again within it is not delivered again to a subscription that got it; `0` delivers every event. Unset: the UI's value, else `6` |
| `web.replicaCount`, `web.workers` | 2, 2 | Pods and Uvicorn processes per pod |
| `worker.replicaCount`, `worker.threads` | 1, 4 | Workers can scale out (jobs are claimed with `SKIP LOCKED`) |
| `logLevel` | `info` | |
| `mirrors.image`, `mirrors.download` | empty | `LEUCHTFEUER_IMAGE_MIRROR`, `LEUCHTFEUER_DOWNLOAD_MIRROR`: registry prefix for the images of generated pipelines, https prefix for their GitHub release downloads. Read-only in the UI when set |
| `caBundle.configMapName` | empty | Corporate CA (a full bundle) for web, worker and migrate; exported as `SSL_CERT_FILE` |
| `extraEnv`, `extraEnvFrom` | `[]` | e.g. `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` during a key rotation |
| `ingress.*`, `route.*`, `httpRoute.*` | disabled | Enable one of them |
| `networkPolicy.enabled` | `false` | See below |
| `postgresql.enabled` | `false` | Evaluation only |
| `openshift.enabled` | `false` | Auto-detected via the Route API; affects only the bundled PostgreSQL |

See `values.yaml` for all options; `values.schema.json` validates them.

## NetworkPolicies

With `networkPolicy.enabled`:

* **web** accepts connections on its HTTP port from `networkPolicy.webIngressFrom` (empty: from anywhere,
  since CI runners upload from outside the cluster) and reaches DNS, PostgreSQL and the notification targets.
* **worker** accepts nothing and reaches DNS, PostgreSQL and the notification targets.
* **migrate** reaches DNS and PostgreSQL only; the bundled **PostgreSQL** accepts only web, worker and migrate.

Notification targets are webhook URLs (any port; private addresses are allowed as targets, for example a
home automation server in your LAN) and the SMTP server. `networkPolicy.notificationEgress` therefore
defaults to any address except link-local and the cloud metadata service (`169.254.0.0/16`, `fe80::/10`),
which Leuchtfeuer refuses as webhook targets anyway. Narrow it to what your subscriptions use, e.g. TCP 443
anywhere plus the SMTP server on 587 (see `ci/external-db-values.yaml`). An external database needs
`networkPolicy.databaseEgress`; `webExtraEgress` and `workerExtraEgress` add rules for one component only.
Webhook deliveries connect to their targets directly (never through an HTTP proxy), so the policy must allow
those targets themselves.

## Notes

* The chart-created Secret is a Helm hook (it must exist before the pre-install migrate Job), so
  `helm uninstall` leaves it behind. Prefer `existingSecret` in production.
* With the bundled PostgreSQL the password is embedded in `DATABASE_URL` at runtime; use URL-safe
  characters only (`openssl rand -hex 24`).
* The web process also applies migrations on start under a PostgreSQL advisory lock, so
  `migrations.job.enabled=false` is safe for GitOps tools that do not support hooks.
* Ingress controllers and gateways must allow request bodies of at least 50 MB for CI uploads
  (`nginx.ingress.kubernetes.io/proxy-body-size: 100m`).
* Rotating `secretKey`: set the old key in `LEUCHTFEUER_PREVIOUS_SECRET_KEYS` (`extraEnv`), the new one as
  `secretKey`, upgrade, run `kubectl exec deploy/<fullname>-web -- /app/.venv/bin/python -m app rotate-secrets`,
  then drop the old key. It re-encrypts the stored webhook secrets and headers and the SMTP password set in
  the UI.

## Development

```bash
make helm-lint    # helm lint --strict + helm template with every file in ci/
```
