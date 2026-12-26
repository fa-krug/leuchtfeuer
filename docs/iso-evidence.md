# Using Leuchtfeuer as audit evidence (ISO 9001, ISO/IEC 27001)

Leuchtfeuer is not a certification tool, but the data it keeps answers many questions auditors ask
about software quality and secure development. This page maps that data to typical requirements and
explains how to export it.

## What Leuchtfeuer records

| Record | Content | Where |
| --- | --- | --- |
| Scans | commit SHA, branch, target branch, merge base, merge request id, pipeline URL, trigger, time; `sarif_hash` of the normalized results; tool versions; vulnerability database versions; tool catalog version (pins every tool's version and pipeline image); CLI version; profile version; baseline scan; gate results | `GET /api/v1/scans/{id}`, `GET /api/v1/repositories/{id}/scans` |
| Normalized SARIF | the exact results a decision was based on, reproducible (same commit and versions give the same hash) | `GET /api/v1/scans/{id}/sarif` |
| Findings | first seen, last seen, fixed, occurrences (scan, commit, branch), legacy flag, suppression and its reason | `GET /api/v1/findings` |
| Triage decisions | status, token name (a web session: the user name) and actor, time, justification, expiry of accepted risks, labels | `GET /api/v1/findings/{id}/triage-history` |
| Measurement profiles | every version of the global profile and of each project override, with author and time | `GET /api/v1/admin/profile/versions`, `GET /api/v1/projects/{id}/profile/versions` |
| Problems and events | every problem with its events (what was found, when, how often), how it closed and who closed it | `GET /api/v1/events?state=all` |
| Releases | images by digest, SBOMs (CycloneDX, SPDX), vulnerability matches, VEX decisions with justification | `GET /api/v1/projects/{id}/releases`, `GET /api/v1/releases/{id}/vex` |
| Audit log | logins, lockouts and password changes, users and project memberships, token creation and revocation, settings and profile changes, projects, repositories, subscriptions, scans and reports from CI, triage and VEX decisions, suppressions, problem state changes, exports, retention runs; before and after with secrets redacted, token name, actor and client address | `GET /api/v1/admin/audit`, export as CSV or JSON |
| Leuchtfeuer's own images | cosign signature and SBOM attestation of every published image | the registry |

## Mapping to ISO/IEC 27001:2022 Annex A

| Control | How Leuchtfeuer supports it |
| --- | --- |
| A.5.15 to 5.18 Access control and access rights | personal users with Argon2id passwords, lockout after failed logins and a forced change of initial passwords; roles per project (viewer, maintainer) and admins, projects invisible to non-members; personal tokens that act as their user and can only narrow its access, with expiry; CI and ingest tokens limited to their endpoints; audit log of logins, users, memberships and tokens |
| A.5.19 to 5.23 Supplier relationships, cloud services | SBOMs and license policy of delivered images; daily CVE check of the SBOM |
| A.8.8 Management of technical vulnerabilities | daily Grype check with `cve_new` events, VEX decisions with justification, release CVE gates, first seen and fixed dates |
| A.8.9 Configuration management | versioned measurement profiles; every scan records the profile version and tool versions; pinned scanner images |
| A.8.12 Data leakage prevention | secrets are masked before upload and never stored; the pre-commit hook stops secrets before the commit |
| A.8.15 Logging | audit log with export; scan records with hashes |
| A.8.16 Monitoring activities | error patterns from production logs become `bug` events |
| A.8.25 Secure development life cycle | a gate on every pipeline; legacy handling; triage with justification |
| A.8.26 Application security requirements | gate definitions as written, versioned policy |
| A.8.28 Secure coding | SAST, secret detection, dependency and IaC results per commit; suppressions require a reason |
| A.8.29 Security testing in development and acceptance | scan per merge request; dynamic tests of the staging deployment |
| A.8.32 Change management | gate results per merge request, linked to the pipeline |

## Mapping to ISO 9001:2015

| Clause | How Leuchtfeuer supports it |
| --- | --- |
| 7.5 Documented information | profiles, scans, triage and the audit log are retained and exportable; retention is configurable |
| 8.3.4 Design and development controls | gates as defined review criteria for every change |
| 8.5.2 Identification and traceability | commit, scan, findings; release, images by digest, SBOM, vulnerabilities |
| 8.7 Control of nonconforming outputs | failing gates stop the pipeline; accepted risks need a justification and an expiry date |
| 9.1 Monitoring, measurement, analysis | five KPIs with grades and a daily history per project |
| 10.2 Nonconformity and corrective action | each problem becomes an event with a fix prompt and closes when a later pipeline shows it fixed; expired risks are raised again |
| 10.3 Continual improvement | grade trends, legacy debt over time, time from first seen to fixed |

## Evidence export

`GET /api/v1/projects/{id}/evidence` produces a ZIP with:

* `scans.json`: every scan with commit, `sarif_hash`, tool and database versions, profile version and
  gate results;
* `triage.json`: every triage decision with token, actor, justification and expiry;
* `suppressions.json`: findings suppressed inline or in `.leuchtfeuer.yml`, with their reason;
* `profiles.json`: the effective measurement profile and the project override;
* `audit.json`: the audit entries of the project and its repositories.

Auditors can verify a scan by re-running the pipeline of the recorded commit with the recorded catalog
version (tool images pinned by version, the CLI of the matching Leuchtfeuer version from
`/api/v1/downloads`): the normalized SARIF hash must match. The recorded tool and database versions
show whether a re-run used the same versions.

## Practical tips

* Define the profile (gates, thresholds) as part of your development policy and reference its version
  in the policy document.
* Give every person their own user and every agent its own named token, and let clients send the actor,
  so every decision names who made it. Grant project roles by need: `viewer` to look and triage,
  `maintainer` to change the project.
* Review accepted risks before they expire; an expired one counts again and raises
  `accepted_risk_expired`.
* Keep `retention_days` at least as long as your audit cycle. Scan rows with their hashes and versions
  stay after the stored reports expire.
* Export the audit log regularly (`GET /api/v1/admin/audit/export`) into your archive if your ISMS
  requires tamper-evident logs.
