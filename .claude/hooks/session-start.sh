#!/bin/bash
# Claude Code SessionStart hook: every commit in a Claude Code session is checked by the committed
# pre-commit hook (.githooks/pre-commit runs `leuchtfeuer precommit`, see docs/user-guide.md).
#
# Cloud sessions: build the CLI from this checkout and Gitleaks at the version pinned in
# contracts/tool-catalog.json into the cache the hook uses (<git common dir>/leuchtfeuer/bin),
# only when one of their inputs changed. Every session: activate the hook (idempotent; it never
# replaces a hook it did not write).
set -euo pipefail

cd "${CLAUDE_PROJECT_DIR:-.}"

if [ "${CLAUDE_CODE_REMOTE:-}" = "true" ]; then
  cache="$(git rev-parse --path-format=absolute --git-common-dir)/leuchtfeuer/bin"
  hashes="$cache/.session-start.sha256"
  # Inputs: this script, the catalog (Gitleaks version) and every file the CLI is built from.
  list_inputs() {
    {
      echo .claude/hooks/session-start.sh
      echo contracts/tool-catalog.json
      git ls-files cli | grep -E '\.(go|json|sh)$|(^|/)go\.(mod|sum)$|Makefile$'
    } | sort
  }
  if ! sha256sum --check --status "$hashes" 2>/dev/null; then
    rm -f "$hashes"
    mkdir -p "$cache"
    make -C cli build-host >/dev/null
    install -m 0755 cli/dist/leuchtfeuer "$cache/leuchtfeuer"
    version="$(sed -n 's/.*"id": "gitleaks",[^}]*"version": "\([^"]*\)".*/\1/p' contracts/tool-catalog.json)"
    test -n "$version"
    (cd cli && GOBIN="$cache" CGO_ENABLED=0 go install \
      -ldflags "-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=${version}" \
      "github.com/zricethezav/gitleaks/v8@v${version}")
    list_inputs | xargs sha256sum > "$hashes" || rm -f "$hashes"
  fi
fi

sh .githooks/pre-commit install --quiet || true
