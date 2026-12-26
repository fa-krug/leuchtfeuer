# SARIF normalization and hashing

Goal: the same commit scanned with the same tool versions and the same profile produces
byte-identical normalized SARIF and therefore the same `sarif_hash`. This is what makes scans
reproducible evidence (ISO 9001/27001) and what keeps fingerprints stable.

## Input

* SARIF 2.1.0 (`"version": "2.1.0"`), produced natively by the tool or converted by the CLI
  (`sarif: native | converted` in `contracts/tool-catalog.json`).
* Exactly **one run per tool**. A tool that emits several runs is split or merged by the CLI so
  that the upload entry `{tool, category, sarif}` holds one run.
* External SARIF (`sarif_import` in `.leuchtfeuer.yml`) gets the tool id from the config and goes
  through the same normalization.

## Steps (in this order)

1. **Drop volatile data**
   * `runs[].invocations[].startTimeUtc`, `endTimeUtc`, `machine`, `account`, `processId`,
     `workingDirectory`, `environmentVariables`, `commandLine` (may contain paths or tokens)
   * `runs[].automationDetails.guid`, `runs[].automationDetails.correlationGuid`, any `runGuid`
   * `properties` keys that hold timestamps or durations (tool specific, listed in the CLI)
2. **Relativize paths**
   * every `artifactLocation.uri` becomes relative to the repository root, POSIX separators, no
     leading `./`, percent-encoding per RFC 3986, and gets `uriBaseId: "%SRCROOT%"`
   * `originalUriBaseIds` contains only `%SRCROOT%` without a concrete `uri`
   * absolute paths anywhere else (messages, snippets) are rewritten relative or removed
   * results in excluded paths (`paths.exclude`, `.git/**`, `.leuchtfeuer/**`, `**/node_modules/**`)
     are dropped, and so are rules that do not apply to tests in test files (Bandit `B101`, Ruff
     `S101`: `normalize.TestFileRules`, test files by `normalize.TestPatterns`)
3. **Secrets** (category `secrets`): mask before anything else is persisted, see
   `triage-suppressions-secrets.md`.
4. **Suppressions**: apply inline `leuchtfeuer:ignore` and `.leuchtfeuer.yml` `ignore:` entries
   as `suppressions[]` (results are kept, not removed).
5. **Fingerprints**: add `partialFingerprints["leuchtfeuer/v1"]` to every result, and the continuity
   keys `leuchtfeuer/moved` / `leuchtfeuer/scope` where they apply (`fingerprints-and-baselines.md`). Keep tool-provided fingerprints, they are not used for
   identity.
6. **Sort**
   * `results` by `(ruleId, uri, startLine, startColumn, message.text)`; missing values sort first
   * `tool.driver.rules` by `id`; `artifacts` by `location.uri`
   * arrays whose order is semantic (code flows, thread flows, stacks) are left as they are
7. **Canonical JSON**: UTF-8, object keys sorted, separators `,` and `:` without spaces, no
   trailing newline, numbers as emitted by the JSON encoder (no float reformatting), `ensure_ascii`
   off. Backend: `app.core.canonical.canonical_json`; CLI: `normalize.Canonical`. Both must produce
   identical bytes for the same input (shared golden files).
8. **Hash**: the scan's `sarif_hash` is the SHA-256 of the canonical JSON of one SARIF log that
   contains all normalized runs ordered by tool id (`normalize.SetHash` in the CLI; the backend
   recomputes it on ingest with `app.core.canonical`).

## What is stored with a scan

`sarif_hash`, the normalized SARIF (blob in PostgreSQL), `tool_versions`, `db_versions` (e.g.
Grype DB schema and build time), `catalog_version` (pins every tool's version and pipeline
image), `scanner_image` (optional: the image the upload job ran in), `cli_version`,
`profile_version`, commit SHA, branch, target branch, merge-base SHA, MR/PR id and pipeline URL.

## Tests that must exist

* normalizing twice is idempotent
* two runs of the same tool on the same commit give the same hash (golden files per tool)
* absolute paths and Windows separators are relativized
* reordering results in the input does not change the output
