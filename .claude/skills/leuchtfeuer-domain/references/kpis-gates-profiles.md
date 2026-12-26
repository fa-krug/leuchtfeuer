# KPIs, grades, gates and measurement profiles

## Severity

`critical > high > medium > low > info`. A finding's severity comes from the measurement profile:
`severity_mapping.rules` (`"<tool>:<rule glob>": severity`) wins over
`category_defaults` (e.g. secrets ⇒ high) which wins over the SARIF level mapping
(`error ⇒ high`, `warning ⇒ medium`, `note ⇒ low`, `none ⇒ info`). Tool-provided security
severities (e.g. CVSS from Grype) are used when present.

## KPI of a finding

From the tool catalog (`contracts/tool-catalog.json`, field `kpi`) unless the profile's
`kpi_mapping` (`"<tool>:<rule glob>": kpi`) says otherwise, e.g. `ruff:S*` ⇒ security,
`ruff:F*` ⇒ reliability.

## Grades (default profile, admins can change thresholds)

Only open, unsuppressed findings on the default branch count (legacy included).

| KPI | Value | A | B | C | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| security | worst open severity | none above info | low | medium | high | critical |
| reliability | worst severity; each failing test counts as high | none above info | low | medium | high | critical |
| maintainability | weighted points per 1,000 LOC (critical 10, high 5, medium 2, low 1) | ≤ 5 | ≤ 10 | ≤ 20 | ≤ 50 | > 50 |
| coverage | line coverage % | ≥ 80 | ≥ 70 | ≥ 50 | ≥ 30 | < 30 |
| supply_chain | worst of: license violation (high), dependency with a fixed version available (low; from the daily match of the default-branch SBOM, decided by an `sca` finding of the same vulnerability when one exists: triaged or suppressed, it does not count), CVEs in active release images (their severity) | none | low | medium | high | critical |

No data (no scan, no coverage report, no release images) ⇒ `null`, shown as "-", never as A.
Coverage comes from the reports under `reports.coverage` in `.leuchtfeuer.yml`; `leuchtfeuer init` arranges
the test jobs that write them (use, copy and disable, or create; `services/testjobs.py`). Copies and new test
jobs also write JUnit reports to `.leuchtfeuer/tests/<job>/junit/` (pytest, Vitest, Jest with jest-junit, go test
through the catalog's pinned gotestsum, swift test), which the CLI uploads in CI without a `reports.junit` entry;
older generated test jobs get the JUnit options on regeneration (`testjobs.add_junit`). Vitest gets
`--coverage.reportOnFailure` (it writes no coverage when a test fails; Jest, pytest-cov, Go and llvm-cov do), also
added to older generated jobs on regeneration.
Open dynamic findings of the staging target count for the project's security once it has a finished staging
scan (`dynamic_kpi`), next to its repositories' static findings.
Project grade per KPI = worst grade of its parts (repositories, the staging target, active releases for
supply chain).
Each project has one stored KPI snapshot (`kpi_states`): every commit that changes a KPI input
(default-branch findings and their triage, default-branch scans, SBOM packages, vulnerability matches,
releases, repositories, profiles) marks its projects through the session hook in `services/kpichanges.py`;
the worker's KPI lane (`services/kpistate.py`) refreshes them and writes the day's history point (the
trend). Readers use the snapshot and compute live only while a refresh is pending. Never compute KPIs in a
request or job yourself: change the inputs and let the snapshot follow. Changes outside the ORM must call
`kpichanges.request`. The daily job `kpi_snapshots` refreshes every project.

## Gates (default profile)

Enabled by default except `no_new_medium_security`, `no_new_reliability_issues`,
`no_new_vulnerable_dependencies`, `no_new_iac_misconfigurations`, `no_fixable_high_cve`
(Medium/High thresholds) and `test_reports_required` (opt-in). Admins or projects switch gates
on or off.

| Gate id | Rule |
| --- | --- |
| `no_new_critical_high` | 0 new findings with severity ≥ high |
| `no_secrets` | 0 new findings of category secrets |
| `coverage_changed_lines` | coverage of changed lines ≥ 80 % (skipped without coverage data) |
| `no_failing_tests` | JUnit reports contain no failures |
| `no_fixable_critical_cve` | no release image with a critical CVE that has a fix |
| `no_new_medium_security` | 0 new security-KPI findings ≥ medium |
| `no_new_reliability_issues` | 0 new reliability-KPI findings ≥ medium |
| `no_new_vulnerable_dependencies` | 0 new `sca` findings ≥ high |
| `no_new_license_violations` | 0 new `license` findings |
| `no_new_iac_misconfigurations` | 0 new `iac` findings ≥ medium |
| `limit_new_findings` | at most 10 new findings ≥ low on changed lines (`changed_lines_only`) |
| `coverage_overall` | overall line coverage ≥ 60 % (skipped without coverage data) |
| `no_coverage_drop` | overall coverage drops at most 0.5 points vs. the coverage baseline (skipped without coverage on either side) |
| `test_reports_required` | the upload contains JUnit reports |
| `no_skipped_tests` | JUnit reports contain no skipped tests (skipped without reports) |
| `no_fixable_high_cve` | no release image with a high-or-worse CVE that has a fix |

Gate types and their parameters (`services/gates.py`, validated in `api/admin.py`):

| Type | Parameters |
| --- | --- |
| `new_findings` | `min_severity`, `max_count`, optional `category`, optional `kpi`, optional `changed_lines_only` (only findings with a place on the changed lines count when the upload has changed lines; any copy of a duplicate) |
| `coverage_changed_lines`, `coverage_overall` | `min` (percent) |
| `coverage_delta` | `max_drop` (percentage points vs. the coverage baseline: the latest of the scans the findings baseline is chosen from whose coverage is complete, i.e. no failing tests, no failed test job, at least as many coverage reports as the scan judged; `ingest.find_coverage_baseline`, the latest 20 looked at) |
| `failing_tests` | – |
| `skipped_tests` | `max_count` |
| `tests_present` | – |
| `release_cve` | `min_severity`, `fixable_only`, `max_count` (evaluated on release images) |

Every gate has `id`, `name`, `type`, `enabled` and `advisory`. Advisory gates are reported but
never fail the scan. A gate with no data is *not evaluated* and passes. Leuchtfeuer test jobs
record how they ended (`.leuchtfeuer/tests/<job>/status`) and the CLI uploads it as `test_jobs`
(CI runs only): a failed one fails `failing_tests` ("Test job X failed") and leaves the coverage
gates not evaluated ("Coverage incomplete"); a job allowed to fail only does the latter; a job that
did not run records nothing. Gate results: `passed | failed | not_evaluated`; each result has `advisory`.
CLI exit codes: 0 passed, 1 gate failed, 2 usage or other error, 3 not authenticated or forbidden, 4 not
found, 5 server unreachable or timed out (`cli/cmd/leuchtfeuer/errors.go`; with `--json` one error line on
stderr, `{"error":{"code","message","hint"}}`). A failed gate on a non-scheduled scan raises `gate_failed`; a
scheduled default-branch scan reports new findings as `findings_new` instead of failing.

## Profiles

* One global default profile (versioned `g<N>`) and optional per-project overrides (`p<M>`),
  deep-merged (gates merged by `id`). `GET /projects/{id}/profile` returns default, override,
  effective and the overridden paths.
* Every change creates a new version with author and timestamp (audit log).
* Every scan stores `profile_version` (`g3.p1`). Reports and evidence exports show it.
* Besides tools, severities, KPI mapping, thresholds and gates the profile holds the license policy
  (`licenses.allow` / `deny`) and `developer_hooks.pre_commit_hook` / `developer_hooks.agent_skill`
  (whether `init` writes the hook and the agent skill; both on by default).
* `.leuchtfeuer.yml` in the repository only decides *what to scan* (tools, paths, reports,
  ignores, the DAST target); policy (severities, gates, thresholds) lives on the server.
