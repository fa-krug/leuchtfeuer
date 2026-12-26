# Contributing to Leuchtfeuer

Thanks for helping. This file covers developing Leuchtfeuer itself; using it is in the
[README](README.md) and [docs/](docs/). The conventions every change follows (pinned versions,
contracts, secrets, audit, docs in sync) are in [AGENTS.md](AGENTS.md), which coding agents read too.

## Repository layout

| Path | What | Tooling |
| --- | --- | --- |
| `backend/` | FastAPI web and worker (Python 3.12), Alembic migrations | uv, pytest, ruff |
| `cli/` | Go CLI `leuchtfeuer` (alias `lfr`) | Go, cobra |
| `install.sh` | CLI installer (GitHub release or a server); tests in `tests/` | POSIX sh, shellcheck |
| `contracts/` | `openapi.json` (generated), tool catalog, `.leuchtfeuer.yml` schema, pre-commit hook | shared by backend and CLI |
| `images/` | `app` (web, worker, migrate, CLI downloads), `cli`, `dast` | Docker, BuildKit |
| `rules/opengrep/` | vendored Opengrep rules, served to pipelines | YAML |
| `deploy/` | `compose`, `arcane`, `helm/leuchtfeuer` | Docker, Helm |
| `.github/workflows/` | `ci`, `release`, `deploy`, `monitor` | GitHub Actions |
| `docs/` | guides, API, home lab, ISO evidence | Markdown |
| `skills/leuchtfeuer-domain/` | domain skill for coding agents (copied to `.claude/skills/` and `.agents/skills/`) | Markdown |

## Development setup

You need uv, Go (the version in `cli/go.mod`), Docker, Python 3, and for the full check Helm and
shellcheck.

```bash
make install                      # backend dependencies (uv sync --frozen)
make test-db                      # throwaway PostgreSQL 17 on localhost:5432
make check                        # lint, contract checks, skills check and tests: what CI runs before images
sh .githooks/pre-commit install   # the pre-commit hook, once per clone
```

To run it locally: `make backend-run` starts the web process (needs `DATABASE_URL` and
`LEUCHTFEUER_SECRET_KEY`), `make compose-up` / `make compose-down` the whole stack with
`deploy/compose/.env`. `make -C cli build-host` builds the CLI for your machine into
`cli/dist/leuchtfeuer`.

## Commands

`make help` lists every target; the [Commands table in AGENTS.md](AGENTS.md#commands) groups them by
area. The ones you need most:

| Command | What |
| --- | --- |
| `make check` | everything CI runs before building images |
| `make lint`, `make test` | all linters, all tests |
| `make backend-test`, `make backend-format` | pytest in parallel (`TEST_DATABASE_URL`, default the local test-db), ruff format and fix |
| `make cli-test`, `make -C cli smoke` | Go tests; the CLI offline against a fixture repository |
| `make install-test` | `install.sh`: `sh -n`, shellcheck, tests against fake releases |
| `make arcane-test`, `make helm-lint`, `make compose-config` | deploy script tests, chart and compose checks |
| `make openapi`, `make contracts-check` | regenerate `contracts/openapi.json`; compare it and the contract copies |
| `make image-app`, `make image-cli`, `make image-dast` | build the images (context: repository root) |

## Tests

Every change comes with tests, and a bug fix with a regression test. Backend tests need PostgreSQL
(`make test-db`). Changes to SARIF normalization, fingerprints, gates, KPIs or events follow
`skills/leuchtfeuer-domain/SKILL.md` and need golden-file tests.

## Contracts

The OpenAPI document is the source of truth: change the backend, run `make openapi`, commit
`contracts/openapi.json` and adapt the CLI in the same pull request (and `docs/api.md` when
conventions change). Never hand-edit the generated file. Files in `contracts/` are copied
byte-identically into the apps that embed them; `make contracts-check` compares them.

## Pre-commit hook

`.githooks/pre-commit` runs `leuchtfeuer precommit` on the staged changes: Gitleaks on the staged diff
plus the fast linters of the pre-commit bundle; only findings on changed lines block. Fix a finding or
suppress it on (or above) the line with a reason: `leuchtfeuer:ignore <tool>:<rule> <reason>`. Never
bypass it with `git commit --no-verify`. The hook is generated from `contracts/githooks-pre-commit.sh`:
change the contract, not the copy.

## Agent skills

`.claude/skills/` and `.agents/skills/` contain skills for coding agents (FastAPI, Go and our own
`leuchtfeuer-domain`). Edit the domain skill in `skills/leuchtfeuer-domain/` and run
`make skills-sync`; CI checks that the copies are identical. How to update the others:
[AGENTS.md](AGENTS.md#skills-always-apply).

## CI

| Workflow | Runs on | Does |
| --- | --- | --- |
| `ci` | pull requests, pushes to `main`, `v*.*.*` tags | backend, contracts, CLI and deploy checks; once every test passed, builds those of the images `app`, `cli` and `dast` whose inputs changed (`.github/scripts/plan_ci.py`; keep its paths in sync with the Dockerfiles) natively for amd64 and arm64, pull requests for amd64 only. On pushes it joins them into `:sha-<commit>`, signs them with cosign, attests an SBOM and tags `:main` (or the version). Version tags build every image, skip the tests if they passed for the commit on `main`, and push the Helm chart |
| `release` | `v*.*.*` tags | the CLI's GitHub release (below) |
| `deploy` | a successful `ci` run on `main` | with the variable `DEPLOY_ENABLED=true`: deploys an instance through Arcane ([deploy/arcane/README.md](deploy/arcane/README.md)) |
| `monitor` | every 30 minutes, with `DEPLOY_ENABLED=true` | checks that instance's health and opens or closes an issue labelled `production-down` |

Actions are pinned by commit SHA; Renovate keeps them and every other dependency current.

## Releases

Tag a commit of `main` with `vX.Y.Z` (`vX.Y.Z-rc.N` for a prerelease) and push the tag:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

* The `release` workflow tests the CLI, builds it for linux, darwin and windows (amd64, arm64),
  packages `leuchtfeuer_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) with the binary, `LICENSE`
  and `cli/README.md`, writes `checksums.txt` signed keyless with cosign
  (`checksums.txt.cosign.bundle`) and creates the GitHub release with install instructions and
  generated notes. `install.sh` installs from these assets.
* The `ci` workflow of the same tag publishes the images `ghcr.io/fa-krug/leuchtfeuer/{app,cli,dast}:<version>`
  and the Helm chart `oci://ghcr.io/fa-krug/leuchtfeuer/charts/leuchtfeuer` with chart and app
  version `<version>`.

## Rules

* Small, focused pull requests with tests.
* Pin every dependency to an exact version; Renovate handles updates.
* The server never talks to git hosts, registries or AI models. Work that needs them belongs in the
  CLI, which runs in CI.
* Never commit secrets. Test fixtures that look like secrets must be obviously fake and suppressed
  with a reason.
* Keep the docs in sync with what you change: commands, endpoints and environment variables in the
  docs must exist exactly.
* Commit messages: imperative mood, explain why. Sign off if your organisation requires it.

The full list is in [AGENTS.md](AGENTS.md#conventions).

## Code of conduct

Be respectful and constructive. Harassment of any kind is not tolerated; report problems to the
maintainers (see `CODEOWNERS`).

## License

Leuchtfeuer is not open source: all rights are reserved ([LICENSE](LICENSE)). Ask the maintainer before you
contribute; a contribution needs a written agreement on its rights.
