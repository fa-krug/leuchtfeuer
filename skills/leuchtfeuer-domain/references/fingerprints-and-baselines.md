# Fingerprints, baselines, new findings and legacy

## Fingerprint `leuchtfeuer/v1`

Reference implementation: `cli/internal/normalize/normalize.go` (`fingerprintPreimage`, `RegionText`); the
backend recomputes nothing but validates the key is present.

```
region      = source lines startLine..endLine (at most 20 lines) of the scanned file,
              joined, then every whitespace run (including newlines) collapsed to one space
              and trimmed
            | for secrets with a secret hash: the secret hash itself
            | for a whole-file result (starts at line 1, reaches the last non-empty line, file
              longer than one line): the constant "\0whole-file"
            | if the file/region is not available: the collapsed message text
            | for dynamic results (category dast) with a route: route + "\0" + parameterIn + "\0"
              + parameter, with uri ""
preimage    = tool + "\0" + ruleId + "\0" + uri + "\0" + hex(sha256(region))
fingerprint = hex(sha256(preimage))
duplicates  = the k-th further result with the same preimage (k = 1, 2, … in sorted result
              order) gets hex(sha256(preimage + "\0" + k))
```

* `tool` is the catalog tool id (`ruff`, `gitleaks`, …), not the SARIF driver name.
* `uri` is the normalized `%SRCROOT%`-relative path.
* Line numbers are **not** part of the fingerprint: inserting code above a finding does not make it new.
  Changing the flagged code itself does (intended: it is a different piece of code).
* Secrets use the secret hash as region, so a secret keeps its identity when the surrounding line changes
  or when it is found in git history; a rotated secret is a new finding.
* The occurrence index does not depend on input order (results are sorted first).
* Whole-file results (a Checkov check on a document's root) use a constant region, so editing any line of
  the file does not make the old finding new.
* Dynamic results have no file: their route (`properties["leuchtfeuer/route"]` = `"<METHOD> <route
  template>"`, also the logical location of kind `resource`) and parameter (`leuchtfeuer/parameter`,
  `leuchtfeuer/parameterIn`) are the region, the uri is empty. Host, port, payload, evidence and responses
  are not part of it, so a finding survives redeploys and a new host name. The importer
  (`cli/internal/dynamic`) keeps one result per rule, route and parameter.
* The algorithm is versioned by its key. A change means a new key (`leuchtfeuer/v2`), a data migration that
  maps old to new, and both keys during the transition.

## Continuity keys and carried-over findings

The file is part of the fingerprint, so code moved into another file gets new fingerprints, and a
function-level result (lizard's complexity spans the function) gets one whenever its body changes. Neither
is a new problem. The CLI therefore sends two more keys in `partialFingerprints` (the fingerprint itself is
unchanged):

```
leuchtfeuer/moved = hex(sha256(tool + "\0" + ruleId + "\0" + hex(sha256(region))))   only for a code region
leuchtfeuer/scope = hex(sha256(tool + "\0" + ruleId + "\0" + uri + "\0" + function)) only with a function
                                                                                     logical location
```

Secrets get neither (a secret in another file is a new finding), nor do whole-file and message regions.
Ingest stores them in `findings.continuity`. A finding of the scan that the baseline did not have is
**carried over** when it shares a key with a baseline finding of the same tool that the scan does not
report (each old finding matched once, scope before moved): it is not new, it stays legacy if the old one
was, and `summary.carried` maps the new fingerprint to the old one. A baseline without the keys matches
nothing.

The finding identity in the database is `(repository_id, fingerprint)`. Occurrences link a finding to every
scan that saw it.

## Baseline

* For a merge request scan the baseline is the scan of the **merge base** on the **target branch**
  (`merge_base_sha` from the CLI).
* If that commit was never scanned: the latest finished scan of the target branch.
* Default-branch pipelines compare with the previous scan of the same branch.
* Any other branch scanned without a merge request compares with the latest default-branch scan, never with
  its own earlier scan (a second run would otherwise take the first run's new findings as existing).
* The scan stores `baseline_scan_id`, so the comparison can be reproduced.
* **Staging scans** (`scans.kind = staging`) are never a baseline of a pipeline scan; a staging scan's
  baseline is the previous staging scan of the same target.

New finding = fingerprint present in this scan and absent in the baseline, **from a tool the baseline ran**
(the baseline has a SARIF run of it, even an empty one). A tool the baseline did not run has nothing to
compare with: its findings are never new (see below).

Fixed finding = present in the baseline, absent in this scan (status `fixed`, `fixed_at` set when the scan is on the
default branch). Only the default branch's scans fix findings. A finding only other branches showed gets
`branch_closed` once all of them ended (reported by `POST /ci/branches`), and opens again when seen. For
dynamic findings the staging target takes the default branch's place: its staging scans fix them (only for
tools that ran successfully), pipeline scans never fix or count them, and `branch_closed` does not apply.

Only a successful run of its tool shows a finding gone: a tool that failed or sent no report fixes nothing. A
tool the repository **no longer uses** never runs again, so the CLI names it in the upload's `inactive_tools`
(`scanners.Selection.Inactive`; nothing with `--tools`) and a default-branch scan closes its findings
(`ingest.close_inactive`): status `fixed` with a `fixed_reason`. `no_files` (no file in the tool's languages):
all of them, the flagged code is gone. `tool_disabled`: only `open` and `confirmed` ones, and it is **no
evidence of a fix**: never present it as one (VEX, problem resolutions, summaries). Never list a tool that is
enabled but failed; tools outside the catalog and tools with a run in the upload are never inactive.

A baseline's fingerprints are its scan's occurrences (`occurrences.baseline_fingerprints`). The occurrences of
a finding fixed more than a month ago are removed by the daily retention job; the finding keeps the span it
existed in (`occurrences_pruned_from`, `occurrences_pruned_until`), and a baseline scan inside that span still
counts it as present, so a branch from before the fix never meets it as new. Never read a baseline's
fingerprints from the occurrences alone.

## Gates

Gates run on **new findings only** (plus scan-level facts such as failing tests or changed-line coverage).
Legacy, suppressed and triaged findings (`false_positive`, `accepted_risk` within its expiry, `wont_fix`)
never fail a gate. A scheduled scan of the default branch never fails on new findings: it reports them as a
`findings_new` problem.

## Legacy marking

The first scan of a repository marks all findings found as `is_legacy=true` and records `legacy_marked_at` on
the repository (audit `repository.legacy_marked` with the count). Legacy findings count in KPIs, are marked
in lists and filters, never fail gates and stay legacy until fixed.

## Scanners added later

When a repository gets a new scanner (the profile enables it and `leuchtfeuer init` regenerates the
pipeline), existing debt must not become new findings:

* In the merge request that adds the scanner, the baseline did not run it, so none of its findings are new.
* The first default-branch scan whose baseline did not run a tool marks that tool's findings
  `is_legacy=true` (audit `repository.legacy_marked` with the tools and the count).
* From then on the tool is in the baseline and its findings are compared as usual.

A tool whose run is missing from a baseline (its job failed) is treated the same way: without a comparison,
its findings in that scan do not block.
