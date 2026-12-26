package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitRepo creates a repository with app/main.py committed and returns its root. Git ignores the
// developer's global configuration.
func gitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for _, k := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(k, "Test")
	}
	for _, k := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(k, "test@example.com")
	}
	root := t.TempDir()
	writeLines(t, root, "app/main.py", 12, 0)
	gitIn(t, root, "init", "-q")
	gitIn(t, root, "add", ".")
	gitIn(t, root, "commit", "-qm", "init")
	return root
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// writeLines writes n numbered lines; line `changed` (1-based, 0 = none) gets another text.
func writeLines(t *testing.T, root, rel string, n, changed int) {
	t.Helper()
	var b strings.Builder
	for i := 1; i <= n; i++ {
		if i == changed {
			b.WriteString("changed = True\n")
			continue
		}
		b.WriteString("line_" + string(rune('a'+i)) + " = 1\n")
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeGitleaks installs a gitleaks stand-in that finds nothing (next to fakeRuff on PATH).
func fakeGitleaks(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
if [ "$1" = "version" ]; then echo 8.30.1; exit 0; fi
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--report-path" ]; then shift; out="$1"; fi
  shift
done
if [ "$out" = "-" ]; then echo '[]'; exit 0; fi
echo '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","version":"8.30.1"}},"results":[]}]}' > "$out"
`
	if err := os.WriteFile(filepath.Join(bin, "gitleaks"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestPrecommitExitCodes(t *testing.T) {
	clearCI(t)
	root := gitRepo(t)
	fakeRuff(t) // always reports S602 at app/main.py:9
	fakeGitleaks(t)

	// Nothing staged: passes quietly.
	if _, _, err := execCLI(t, "precommit", "-C", root, "--tools", "gitleaks,ruff"); exitCode(err) != ExitOK {
		t.Fatalf("nothing staged: %v", err)
	}

	// The finding is on an unchanged line: legacy, the commit passes.
	writeLines(t, root, "app/main.py", 12, 3)
	gitIn(t, root, "add", ".")
	stdout, stderr, err := execCLI(t, "precommit", "-C", filepath.Join(root, "app"), "--tools", "gitleaks,ruff")
	if exitCode(err) != ExitOK || stdout != "" || !strings.Contains(stderr, "no findings on changed lines") {
		t.Fatalf("legacy finding: code=%d stdout=%q stderr=%q", exitCode(err), stdout, stderr)
	}

	// Line 9 changes: the finding is new and blocks.
	writeLines(t, root, "app/main.py", 12, 9)
	gitIn(t, root, "add", ".")
	stdout, stderr, err = execCLI(t, "precommit", "-C", root, "--tools", "gitleaks,ruff")
	if exitCode(err) != ExitGateFailed || !strings.Contains(stdout, "app/main.py:9  ruff:S602") || !strings.Contains(stderr, "1 finding on staged lines") {
		t.Fatalf("new finding: code=%d stdout=%q stderr=%q", exitCode(err), stdout, stderr)
	}

	// Usage errors.
	if _, _, err := execCLI(t, "precommit", "-C", root, "--tools", "grype"); exitCode(err) != ExitError {
		t.Fatalf("grype is not in the bundle: %v", err)
	}
	if _, _, err := execCLI(t, "precommit", "-C", t.TempDir()); exitCode(err) != ExitError {
		t.Fatalf("outside a repository: %v", err)
	}
}

func TestHookCommands(t *testing.T) {
	root := gitRepo(t)
	hook := filepath.Join(root, ".git", "hooks", "pre-commit")
	if _, stderr, err := execCLI(t, "hook", "install", "-C", root); err != nil || !strings.Contains(stderr, "Installed "+hook) {
		t.Fatalf("install: %v %s", err, stderr)
	}
	b, err := os.ReadFile(hook)
	if err != nil || !strings.Contains(string(b), `"$lf" precommit`) {
		t.Fatalf("hook: %v\n%s", err, b)
	}
	if _, stderr, err := execCLI(t, "hook", "install", "-C", root); err != nil || !strings.Contains(stderr, "Updated") {
		t.Fatalf("reinstall: %v %s", err, stderr)
	}
	if _, stderr, err := execCLI(t, "hook", "uninstall", "-C", root); err != nil || !strings.Contains(stderr, "Removed") {
		t.Fatalf("uninstall: %v %s", err, stderr)
	}
	if _, err := os.Stat(hook); !os.IsNotExist(err) {
		t.Fatalf("hook still there: %v", err)
	}

	// The committed hook for the whole team; install then wraps it.
	t.Setenv("LEUCHTFEUER_URL", "")
	if _, _, err := execCLI(t, "hook", "init", "-C", root, "--server", "https://lf/$(id)"); exitCode(err) != ExitError {
		t.Fatalf("unsafe URL: %v", err)
	}
	if _, stderr, err := execCLI(t, "hook", "init", "-C", root, "--server", "https://lf.example.com"); err != nil || !strings.Contains(stderr, "Wrote ") {
		t.Fatalf("init: %v %s", err, stderr)
	}
	committed, _ := os.ReadFile(filepath.Join(root, ".githooks", "pre-commit"))
	if !strings.Contains(string(committed), "default_server='https://lf.example.com'") {
		t.Fatalf("committed hook:\n%s", committed)
	}
	if _, stderr, err := execCLI(t, "hook", "install", "-C", root); err != nil || !strings.Contains(stderr, "runs the committed .githooks/pre-commit") {
		t.Fatalf("install with committed hook: %v %s", err, stderr)
	}
}
