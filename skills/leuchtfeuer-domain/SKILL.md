---
name: leuchtfeuer-domain
description: Domain rules of Leuchtfeuer, the self-hosted code quality and security service (HTTP API and Go CLI) in this repository. Use for any change to the backend, CLI, tool catalog and generated pipelines, or docs that touches SARIF ingestion or normalization, finding fingerprints, baselines and new-vs-existing findings, quality gates, KPIs and grades, triage and suppressions, secret handling, measurement profiles, problems, events, fix prompts and notifications (webhooks, email, inbox, problem URLs), users, sessions, tokens and project roles, instance settings, OTLP log ingest, SBOM/VEX/releases, or the HTTP API contract (contracts/openapi.json, docs/api.md).
---

# Leuchtfeuer domain rules

Leuchtfeuer collects SARIF from scanners that run in CI, turns it into tracked findings, grades projects
on five KPIs, fails pipelines only on *new* problems and turns every problem into an event with a ready
fix prompt. These rules are contracts between the Go CLI, the generated pipelines and the FastAPI
backend. Breaking one silently creates duplicate findings, false gate failures, repeated notifications or
leaked secrets, so treat them as invariants and test them.

## Architecture in one paragraph

One application image runs as `web` (the API under `/api/v1`, OTLP log ingest at `/v1/logs`, the login
forms `/login` and `/logout`, public CLI and rule downloads under `/api/v1/downloads`, the installer at `/install.sh`) and `worker` (job queue in
PostgreSQL with `SKIP LOCKED`: notification delivery with retries, KPI snapshots, retention, expired
risks, quiet bugs). PostgreSQL holds data, blobs and the queue; there is no Redis. **The server never talks
to a git host, a registry or an AI model**; its only outbound connections are webhooks and SMTP. Every check
runs in the project's CI: `leuchtfeuer init` writes a pipeline that runs each tool in its public image,
pinned by version in the catalog (`tools[].ci: {image, job, script, version, cache}`), one job per image
(`ci.job` groups tools sharing one: installs in turn, scans in parallel), writing raw reports to
`.leuchtfeuer/reports/<tool>.<ext>` and the version that ran to `<tool>.version`. The final `leuchtfeuer`
job (Gitleaks image) downloads the CLI from the server (checked against `SHA256SUMS`) and runs
`leuchtfeuer run --reports-dir .leuchtfeuer/reports --trigger <push|merge_request|schedule>`: Gitleaks
itself (raw secrets never leave that job), import through the same converters as local runs, version
check against the catalog, normalization, upload, gate. The scheduled pipeline adds `leuchtfeuer daily`
(Grype on the SBOM, outdated dependencies and Dockerfile base images, DAST) and a failed pipeline `leuchtfeuer report-failure`. CI
uses only its repository's CI token. Auth: users (Argon2id passwords, server-side sessions with a CSRF
token for the web UI), personal `lfp_` tokens that act as their user (scopes read, write, admin only narrow
its access), `lfci_` (one repository's `/ci`), `lfi_` (OTLP only), `lfo_` (one-time: marks its one problem fixed, `POST /problems/{id}/release`), the optional `LEUCHTFEUER_ADMIN_TOKEN`
(automation, acts as the bootstrap admin), plus the informational `X-Leuchtfeuer-Actor` header. Admins see
everything; per project a user is `viewer` or `maintainer`, and a project they are no member of does not
exist for them (404). Instance settings (public URL, SMTP, cooldown, mirrors) live in the database; a set
environment variable wins and makes the setting read-only.

## Invariants (must hold in every change)

1. **SARIF 2.1.0, exactly one run per tool.** Every upload entry is `{tool, category, sarif}` with one
   `runs[0]`.
2. **Normalization before hashing** (CLI does it, backend re-validates): volatile data removed, URIs
   relative to `%SRCROOT%`, results sorted, canonical JSON; `sarif_hash` = SHA-256 over the canonical set
   of runs. Same commit + same tool versions + same profile ⇒ same `sarif_hash`. See
   [references/sarif-normalization.md](references/sarif-normalization.md).
3. **Fingerprint `leuchtfeuer/v1`** = hex SHA-256 of `tool \0 ruleId \0 uri \0 sha256(normalized region)`;
   line numbers are not part of it. Continuity keys (`leuchtfeuer/moved`, `leuchtfeuer/scope`) carry a
   finding over when its code moved to another file or its function changed. Never change the algorithm in
   place: add `v2` with a data migration. See
   [references/fingerprints-and-baselines.md](references/fingerprints-and-baselines.md).
4. **Baseline = scan of the merge base on the target branch** (fallback: latest scan of the target branch;
   a branch without a merge request: the latest default-branch scan, never its own). "New" = fingerprint
   not in the baseline, from a tool the baseline ran. **Gates evaluate new findings only.** The first scan
   marks everything **legacy**: counted in KPIs, never blocking.
5. **Secrets are never stored, logged or sent raw.** Gitleaks results are masked by the CLI and carry
   `properties["leuchtfeuer/secretHash"]`. The backend re-masks anything that looks unmasked. Messages, log
   lines, stack traces and job logs pass `core/masking.py` before they are stored or put into a prompt.
   Webhook secrets and headers and the SMTP password are encrypted and write-only; tokens and session
   cookies are stored as SHA-256 hashes, passwords as Argon2id hashes.
6. **Suppressions need a reason and are audited.** Inline `leuchtfeuer:ignore <tool>:<rule> <reason>` or
   `.leuchtfeuer.yml` `ignore:`. Suppressed findings stay visible and never count. Triage lives on the
   server; `accepted_risk` needs a justification and an expiry date. See
   [references/triage-suppressions-secrets.md](references/triage-suppressions-secrets.md).
7. **Severity scale** `critical | high | medium | low | info`; **KPIs** `security | reliability |
   maintainability | coverage | supply_chain`, each graded `A` to `E` (`null` = no data). See
   [references/kpis-gates-profiles.md](references/kpis-gates-profiles.md).
8. **Profiles are versioned.** Every scan stores the profile version it was judged with (`g3.p1`) plus tool
   and database versions, so any historic result can be explained and reproduced.
9. **Problems raise events only for news.** A problem is keyed per project; a source reports it whenever it
   sees it, and an event is raised only when it is new, came back after a fix, or has an item it did not
   have. Each type has exactly one rule that closes it. Prompts are plain templates. A package an active
   **dependency hold** keeps back (`services/depholds.py`: recorded with a reason by a maintainer, optional
   exclusive ceiling `below` and expiry) is held, not outdated: it never raises `dependencies_outdated`, and
   an expired hold no longer applies. See
   [references/problems-events-prompts.md](references/problems-events-prompts.md).
10. **The API contract is generated.** `contracts/openapi.json` comes from the backend (`make openapi`) and
    CI diffs it. The CLI follows it; `docs/api.md` explains conventions. Files in `contracts/` are copied
    byte-identically into the apps that embed them. See
    [references/api-contracts.md](references/api-contracts.md).
11. **Everything that changes state is audited** (`services/audit.py`): token name, actor, action, object,
    before/after without secrets.
12. **Dynamic testing of the staging target** runs in CI (`leuchtfeuer dast run`, DAST image) on the daily
    schedule. Every connection goes only to the target's host and the allowed hosts and ranges; a
    production target allows passive scans only; credentials come only from `LF_DAST_*` CI variables;
    recorded traffic is masked before upload. Dynamic findings (category `dast`) have a route instead of a
    file, the target is their reference, and staging scans are advisory (no gate).

## Checklist for a change

* Touching SARIF handling? Add a golden test: same input twice ⇒ same canonical bytes and hash; shifted
  lines ⇒ same fingerprints; absolute path in input ⇒ relative `%SRCROOT%` URI out.
* Touching gates? Test with a baseline containing the finding (must pass) and without (must fail), and
  with a legacy or suppressed finding (must pass). A clean baseline must still contain the tool's (empty)
  run; a baseline without the tool's run means "not compared".
* Touching problems or events? Test that a repeated report raises nothing, a new item raises an event, a
  fixed problem that comes back raises one, and the closing rule closes it. Keep the table in
  `services/sources.py`, `docs/user-guide.md` and the reference in sync.
* Anything that logs, stores or sends finding or log data? Make sure a secret cannot leak (test with a fake
  secret and assert it appears nowhere in rows, logs, prompts, webhook bodies or mails).
* New setting, triage action or state change? It must write an audit entry.
* API change? Regenerate `contracts/openapi.json`, update `docs/api.md` when conventions change, adjust the
  CLI in the same change.
* Version numbers are pinned exactly everywhere (tools, their pipeline images and installs in
  `contracts/tool-catalog.json`, images by digest, Python and Go dependencies); Renovate updates them.
* New tool? Add it to a pack (`packs[]` in the catalog). Its pipeline step (`ci.image`, `ci.script`) must
  write the report format the CLI's importer expects to `$LF_REPORTS/<tool>.<ext>`, an imported report
  must give the same normalized run as a local run of the same version, it needs a `ci.version` command,
  and tools on the same base image share a `ci.job`.
* Pre-commit bundle (`precommit.tools` in the catalog, `cli/internal/precommit`): only tools that are fast,
  offline and judge single files; findings count only on changed lines; Gitleaks scans exactly the staged
  diff. The committed hook (`contracts/githooks-pre-commit.sh`, copied into CLI and backend) is what
  `init` writes to `.githooks/pre-commit`; its server URL must stay shell-safe.
* Agent skill (`contracts/agent-skill.md`, copied into the backend): static, written by `init` to
  `.claude/skills/leuchtfeuer/SKILL.md` and `.agents/skills/leuchtfeuer/SKILL.md` (profile
  `developer_hooks.agent_skill`); `init` replaces it only while its frontmatter has
  `generated-by: leuchtfeuer init`. Every command and flag it names must exist exactly in the CLI.
* Anything that would make the server reach a git host, a registry or a model? Put it in the CLI, which
  runs in CI with the repository's own credentials, and report the result to a `/ci` endpoint.
