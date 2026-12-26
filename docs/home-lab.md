# Home lab: from a daily check to a fix on your phone

The reference setup end to end. Leuchtfeuer runs on a small Docker host managed by
[Arcane](https://getarcane.app) behind Traefik, the code lives on GitHub, and every problem ends up as a
notification on your phone that hands the fix to Claude.

```
GitHub Actions (push, daily schedule)          containers on the Docker host
   leuchtfeuer run / daily / report-failure       leuchtfeuer logs arcane (OTLP)
                  \                              /
                   ---------> Leuchtfeuer <------
                                  |
                          webhook (json), LAN
                                  v
                           Home Assistant
                                  |
                 notify.mobile_app_<device>: title, summary
                                  v
             tap -> problem page -> Claude -> Claude Code fixes it
                                  |
                       git push -> CI -> upload shows it fixed -> problem closes
```

What you need:

* a Linux host (a Raspberry Pi 4 or 5 works) with Docker, Arcane and Traefik;
* a host name for Leuchtfeuer that GitHub's runners can reach (`leuchtfeuer.example.com`, for example
  through a Cloudflare tunnel or a port forward to Traefik; set the admin password before it is public,
  see below);
* Home Assistant with the Companion app on your phone;
* a workstation (or a Claude Code session) with a clone of your repositories and the CLI.

## 1. Leuchtfeuer on Arcane behind Traefik

`deploy/arcane/compose.yml` runs `db`, `web` and `worker` and lets Traefik route
`Host(${LEUCHTFEUER_HOST})` to `web:8000` on your Traefik network. Create a project in Arcane with that
compose file and this `.env` (each `<…>` its own `openssl rand -hex 32`):

```dotenv
POSTGRES_PASSWORD=<openssl rand -hex 32>
LEUCHTFEUER_SECRET_KEY=<openssl rand -hex 32>
LEUCHTFEUER_ADMIN_PASSWORD=<openssl rand -hex 32>
LEUCHTFEUER_HOST=leuchtfeuer.example.com
TRAEFIK_NETWORK=traefik
```

The compose file builds `DATABASE_URL` from `POSTGRES_PASSWORD` and the public URL from the host
(`https://<LEUCHTFEUER_HOST>`; set `LEUCHTFEUER_PUBLIC_URL` for another one). The public URL matters here:
the problem links in the notifications point to it, and your phone opens them. Set in the `.env`, it is
read-only in the web UI's settings. Use your own host name: the server warns about `example.com`.

**The admin password comes first.** Without `LEUCHTFEUER_ADMIN_PASSWORD` the first login is `admin` /
`admin`, and whoever reaches the server first chooses the password. Behind a Cloudflare tunnel or a port
forward the server is public as soon as it starts, so set the variable as above (its password then follows
the variable at every start and can't be changed in the web UI), or log in once from your LAN before you
add the public host name to the tunnel.

Deploy it, then check `https://leuchtfeuer.example.com/api/ready`. Back up the `.env` together with the
database: without the secret key the stored webhook secrets and the SMTP password can't be decrypted.
[deploy/arcane/README.md](../deploy/arcane/README.md) has the details, and continuous deployment from
GitHub Actions with workload identity federation (no stored secrets) and the health monitor.

Open `https://leuchtfeuer.example.com` in a browser and log in as `admin`. Log in on your phone too, once:
the session lasts 30 days after its last use, so the notification links open straight away. On your
workstation, install the CLI from your server (checked against the server's checksums, installed to
`~/.local/bin`) and log it in through the browser:

```bash
curl -fsSL https://leuchtfeuer.example.com/install.sh | sh -s -- --from https://leuchtfeuer.example.com
leuchtfeuer login --url https://leuchtfeuer.example.com
leuchtfeuer doctor
```

`login` saves a personal token (`cli@<host>`) and the URL in `~/.config/leuchtfeuer/config.toml`,
readable by you only. Over SSH it shows a code to allow on another device instead.

## 2. Repositories on GitHub

In each repository, with `gh` logged in:

```bash
leuchtfeuer init --services 'shop/*'     # the compose project the app runs as on the host
git add .github/workflows/leuchtfeuer.yml .leuchtfeuer.yml .githooks/pre-commit .claude/skills .agents/skills
git commit -m "Add Leuchtfeuer" && git push
sh .githooks/pre-commit install          # once per clone
```

`init` stores the CI token as the secret `LEUCHTFEUER_TOKEN` and the URL as the variable
`LEUCHTFEUER_URL`. The workflow runs on every push to the default branch and every pull request, and
once a day (between 02:00 and
05:59 UTC, a fixed minute per repository) for the daily checks: Grype on the SBOM (`cve_new`), outdated
dependencies (`dependencies_outdated`), new findings on the default branch (`findings_new`), drift of
the workflow from the standard (`pipeline_standard`) and, with a `dast.target`, the staging test
(`dast_findings`). A failed pipeline reports itself
(`pipeline_failed`).

## 3. Home Assistant

### The automation

Leuchtfeuer posts the event as JSON to a Home Assistant webhook. The automation turns it into a phone
notification whose tap opens the problem's page. Add it in *Settings → Automations → Create → Edit in
YAML*, or to `automations.yaml`:

```yaml
alias: Leuchtfeuer
description: A phone notification for every Leuchtfeuer event
mode: queued
max: 25
triggers:
  - trigger: webhook
    # The id is the only protection of the webhook: use a long random one (openssl rand -hex 24).
    webhook_id: "leuchtfeuer-9f4c2a7e1b6d3f8a0c5e2b7d4a1f6c3e8b0d5a2f7c4e9b1d"
    allowed_methods: [POST]
    local_only: true
actions:
  - action: notify.mobile_app_<device>
    data:
      title: >-
        {{ trigger.json.project.name }}: {{ trigger.json.type | replace('_', ' ') }}
      message: "{{ trigger.json.summary }}"
      data:
        # iOS: tapping the notification opens this URL
        url: "{{ trigger.json.url }}"
        # Android: the same
        clickAction: "{{ trigger.json.url }}"
        # one notification per event; a later delivery of the same event replaces it
        tag: "leuchtfeuer-{{ trigger.json.id }}"
        group: leuchtfeuer
```

Replace `<device>` with your phone's notify service (*Developer tools → Actions*, search
`notify.mobile_app`). `trigger.json` carries every field of the
[event payload](api.md#the-event-payload): `id`, `type`, `summary`, `handoff`, `project.name`,
`project.repository`, `branch`, `url` (the problem's page) and more. To notify only some types, filter on the
Leuchtfeuer side with `--events` (below) or add a condition on `trigger.json.type`.

Home Assistant webhooks are protected only by their id: anyone who knows it can trigger the
automation. Use a long random id, keep `local_only: true` so only addresses in your network may call
it, and never expose the webhook through a public URL.

### The subscription

Leuchtfeuer refuses loopback addresses as webhook targets, so use Home Assistant's LAN address even
when it runs on the same host (`localhost` and `127.0.0.1` don't work, and `homeassistant.local` is
usually not resolvable inside a container):

```bash
leuchtfeuer subscribe webhook --name home-assistant \
  --url http://192.168.1.20:8123/api/webhook/leuchtfeuer-9f4c2a7e1b6d3f8a0c5e2b7d4a1f6c3e8b0d5a2f7c4e9b1d \
  --events gate_failed,findings_new,cve_new,pipeline_failed,dast_findings,bug,accepted_risk_expired
```

Without `--project` it covers every project (admins only). The web UI does the same under Admin,
Notifications (JSON format, the URL above, the event types ticked), and shows this example. Home Assistant can't check
`X-Leuchtfeuer-Signature`, so a secret adds nothing here. Test the chain without waiting for a real
problem: `curl -X POST -H 'Content-Type: application/json' -d '{"id": "test", "type": "bug",
"summary": "Test", "project": {"name": "test"}, "url": "https://leuchtfeuer.example.com/"}'
http://192.168.1.20:8123/api/webhook/<id>` from a machine on the LAN.

## 4. From the notification to the fix

1. The notification shows the project, the event type and the summary. Tap it.
2. The problem's page opens in the web UI (log in once on the phone): one stable link per problem, with
   the **handoff** (what is wrong, where, and `leuchtfeuer prompt <id>`) and the full **prompt**, each with
   Copy and Share. A false alarm is closed with **Dismiss**, a deployed fix with **Fixed** (both on the
   page; also `leuchtfeuer event dismiss|fixed <id>`, where `<id>` may be the problem URL itself).
3. Tap **Share** on the handoff (or the prompt) and pick the Claude app in the phone's share sheet.
4. Claude passes it to a Claude Code session that works in a clone of the repository on your
   workstation, with the CLI configured. Give that session its own token, so its changes show its
   name: `leuchtfeuer token create --name claude --scope write`.
5. Claude Code runs `leuchtfeuer prompt <id>`, fixes what it names, runs the verification the prompt
   gives (`leuchtfeuer run --no-upload --changed-against <base>`, the tests), commits and pushes. The
   pre-commit hook checks the commit first.
6. CI runs. The upload shows the problem fixed and Leuchtfeuer closes it; it leaves the inbox.

How each type closes:

* `gate_failed`, `findings_new`, `pipeline_failed`: with the next pipeline that shows the fix;
* `cve_new`, `dependencies_outdated`: with the next daily check;
* `bug`: when the error is not seen for 24 hours after a new version of the service started logging, or
  for 7 days, or right after the deploy with `leuchtfeuer event fixed <id> --reason "deployed 1.4.2"`.

A prompt copied or shared from the problem page carries an *After the release* section with a one-time
token (keep *Add the release step* ticked): the agent that released the fix marks the problem fixed with it,
by `curl` or `leuchtfeuer event fixed <problem URL> --token lfo_…`, without a Leuchtfeuer login.

Without the phone, the same loop starts from `leuchtfeuer inbox`.

## 5. Logs of the running apps

The apps on the host become part of the loop through Arcane's API: the optional `logs` service of the
compose file runs `leuchtfeuer logs arcane`, reads the log of every container and sends the error lines
to Leuchtfeuer. A new error pattern with a stack trace raises a `bug` event with the trace in its prompt,
and it reaches your phone like everything else. A plain error line without a stack trace (an external site
that failed once) becomes a `bug` only when the same pattern occurs 3 times within 24 hours; URLs count by
their host only, so one flaky site is one pattern, not one per page.

1. In Arcane, create an API key with **only** the container list and container logs permissions.
2. `leuchtfeuer token create --kind ingest --name pi-logs`.
3. Add to the project's `.env` and redeploy:

   ```dotenv
   COMPOSE_PROFILES=logs
   ARCANE_URL=https://arcane.example.com
   ARCANE_API_KEY=<the key from step 1>
   ARCANE_ENVIRONMENT=0
   LEUCHTFEUER_INGEST_TOKEN=lfi_example…
   ```

4. Map each compose project to its Leuchtfeuer project:
   `leuchtfeuer project services shop --add 'shop/*'` (or `init --services` as above).

The relay names each container's logs `<compose project>/<service>`. Logs of services no project lists
are dropped and counted (`GET /api/v1/admin/ingest/unknown-services`).
