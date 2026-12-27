# Triage, suppressions and secret handling

## Finding status

`open | confirmed | false_positive | accepted_risk | wont_fix | fixed | branch_closed`

| Status | Meaning | Counts in KPIs | Can fail a gate |
| --- | --- | --- | --- |
| `open` | new or not yet looked at | yes | yes, if new |
| `confirmed` | real problem, to be fixed | yes | yes, if new |
| `accepted_risk` | consciously accepted; needs `justification` + `expires_at` in the future; counts again when it expires (daily job `risk_expiry`, event `accepted_risk_expired`) | no | no |
| `false_positive` | the tool is wrong; justification required | no | no |
| `wont_fix` | real but not worth fixing; justification required | no | no |
| `fixed` | gone from the default branch; with a `fixed_reason`, closed because its tool no longer runs (`no_files`, `tool_disabled`) | no | no |
| `branch_closed` | only branches other than the default one had it, and all of them ended (`POST /ci/branches`); opens again when a scan shows it | no | no |

`fixed` and `branch_closed` are set by Leuchtfeuer, never by triage (422 `invalid_status`).

Triage is `POST /api/v1/findings/triage` (`leuchtfeuer triage`, scope `write`, viewers of the project may): a
list of finding ids with one decision, labels to add or remove, a justification and, for `accepted_risk`,
`expires_at`. Every decision writes a `TriageDecision` row (token name or the session's user name, actor from
`X-Leuchtfeuer-Actor` or the personal token's user, previous status, justification, expiry) and an audit
entry (`triage.updated`). A finding that comes back after `fixed` or `branch_closed`
gets its latest still valid decision back. After a triage the finding problems of the repository are
re-judged (`problems.refresh_findings`): a problem whose remaining findings are all triaged becomes
`triaged`, and taking a decision back opens it again.

## Suppressions (in the repository)

* Inline: `# leuchtfeuer:ignore <tool>:<rule> <reason>` (comment syntax of the language) on the flagged line
  or the line above (`#`, `//`, `/*`, `--` and `<!--` comments are recognized). The reason is mandatory: a
  directive without one suppresses nothing and the CLI prints a warning.
* Repository: `.leuchtfeuer.yml`
  ```yaml
  ignore:
    - rule: "ruff:S101"          # <tool>:<rule id>, wildcards allowed
      paths: ["tests/**"]
      reason: "asserts are fine in tests"
  ```
* The CLI writes SARIF `suppressions: [{"kind": "inSource" | "external", "justification": reason}]`. The
  backend stores `suppressed=true`, `suppression_kind` and `suppression_reason`, lists them (filter
  `suppressed`) and records them in the audit log (`suppression.recorded`).
* Suppressed findings do not count in KPIs and never fail gates. Prefer narrow rules and paths; a leaked
  secret must be rotated, not suppressed.

## Secrets

1. The CLI masks every result of category `secrets` before upload: `region.snippet.text = "****"`,
   `contextRegion` snippets removed, message rewritten so it does not contain the match,
   `properties["leuchtfeuer/secretHash"] = hex(sha256(secret))`.
2. The backend re-checks on ingest (an unmasked snippet is re-masked and a raw `Secret` in message text or
   Markdown is masked) and never stores the raw value in rows, blobs, logs, prompts, webhook bodies, mails,
   exports or audit entries.
3. Matching across scans and repositories uses the secret hash.
4. Text from outside (finding messages, rule help, snippets, job log tails, OTLP messages and stack traces,
   recorded DAST traffic) passes `core/masking.py` before it is stored or put into a prompt. The CLI masks
   job log tails (`report-failure`) and DAST traffic before they leave the runner.
5. What Leuchtfeuer itself stores: webhook secrets, custom headers and the SMTP password setting are
   encrypted with a key derived from `LEUCHTFEUER_SECRET_KEY` (HKDF) and write-only through the API
   (`secret_set`, `header_names`, the setting's `set` on read; `***` in the audit log); tokens and session
   cookies are stored as SHA-256 hashes, user passwords as Argon2id hashes; the admin token is compared by
   its hash in constant time and never stored. The server refuses to start without a real
   `LEUCHTFEUER_SECRET_KEY` (unset, a `change-me` placeholder or shorter than 16 characters):
   `core/config.py` turns validation errors into one line per variable (`ConfigError`) and never prints a
   value, since start-up errors end up in container logs.
6. Webhook URLs can carry credentials, so `httpx` request logging stays at WARNING; URLs with user info are
   refused (use a custom header).
