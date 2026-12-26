package precommit

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
)

// isolateGit makes Git ignore the developer's global and system configuration (a global
// core.hooksPath would change where hooks go) and sets a commit identity.
func isolateGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	for _, k := range []string{"GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	for _, k := range []string{"GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"} {
		t.Setenv(k, "Test")
	}
	for _, k := range []string{"GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"} {
		t.Setenv(k, "test@example.com")
	}
}

func run(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newRepo returns an empty repository opened from a sub-directory.
func newRepo(t *testing.T) *Repo {
	t.Helper()
	isolateGit(t)
	root := t.TempDir()
	run(t, root, "init", "-q")
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := Open(context.Background(), filepath.Join(root, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := filepath.EvalSymlinks(root); r.Root != root && r.Root != want {
		t.Fatalf("root = %s, want %s", r.Root, root)
	}
	return r
}

func TestOnChangedLines(t *testing.T) {
	ranges := [][2]int{{3, 5}, {10, 10}}
	for _, tc := range []struct {
		start, end int
		want       bool
	}{
		{3, 3, true}, {5, 0, true}, {1, 3, true}, {6, 9, false}, {9, 12, true}, {2, 2, false}, {0, 0, false}, {11, 11, false},
	} {
		if got := OnChangedLines(tc.start, tc.end, ranges); got != tc.want {
			t.Errorf("OnChangedLines(%d, %d) = %v, want %v", tc.start, tc.end, got, tc.want)
		}
	}
	if OnChangedLines(1, 1, nil) {
		t.Error("no ranges, no match")
	}
}

func TestOpenOutsideARepository(t *testing.T) {
	isolateGit(t)
	if _, err := Open(context.Background(), t.TempDir()); err == nil {
		t.Fatal("expected an error outside a work tree")
	}
}

func TestStagedFilesAndChangedLines(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)

	// Before the first commit everything staged is new.
	write(t, r.Root, "a.py", "one\ntwo\n")
	run(t, r.Root, "add", "a.py")
	staged, err := r.StagedFiles(ctx)
	if err != nil || !reflect.DeepEqual(staged, []string{"a.py"}) {
		t.Fatalf("staged = %v, %v", staged, err)
	}
	changed, err := r.ChangedLines(ctx)
	if err != nil || !reflect.DeepEqual(changed["a.py"], [][2]int{{1, 2}}) {
		t.Fatalf("changed = %v, %v", changed, err)
	}
	run(t, r.Root, "commit", "-qm", "init")

	write(t, r.Root, "a.py", "one\nTWO\nthree\n")
	write(t, r.Root, "dir with space/b.sh", "echo hi\n")
	write(t, r.Root, "untracked.py", "x\n")
	run(t, r.Root, "add", "a.py", "dir with space/b.sh")
	staged, _ = r.StagedFiles(ctx)
	if !reflect.DeepEqual(staged, []string{"a.py", "dir with space/b.sh"}) {
		t.Fatalf("staged = %v", staged)
	}
	if partial, _ := r.PartiallyStaged(ctx, staged); len(partial) != 0 {
		t.Fatalf("partial = %v", partial)
	}
	write(t, r.Root, "a.py", "one\nTWO\nthree\nfour\n")
	if partial, _ := r.PartiallyStaged(ctx, staged); !reflect.DeepEqual(partial, []string{"a.py"}) {
		t.Fatalf("partial = %v", partial)
	}
	changed, _ = r.ChangedLines(ctx)
	if !reflect.DeepEqual(changed["a.py"], [][2]int{{2, 4}}) || !reflect.DeepEqual(changed["dir with space/b.sh"], [][2]int{{1, 1}}) {
		t.Fatalf("changed = %v", changed)
	}

	// Deletions are not checked.
	run(t, r.Root, "commit", "-qam", "two")
	run(t, r.Root, "rm", "-q", "a.py")
	if staged, _ = r.StagedFiles(ctx); len(staged) != 0 {
		t.Fatalf("staged after delete = %v", staged)
	}
}

func TestScriptQuotesThePath(t *testing.T) {
	s := Script("/opt/it's here/leuchtfeuer", "1.2.3")
	if !strings.HasPrefix(s, "#!/bin/sh\n") || !IsOurs([]byte(s)) || !strings.Contains(s, `lf='/opt/it'\''s here/leuchtfeuer'`) {
		t.Fatalf("script:\n%s", s)
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(sh, "-n")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n: %v\n%s", err, out)
		}
	}
}

func TestInstallAndUninstall(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	hook := filepath.Join(r.Root, ".git", "hooks", HookName)
	backup := hook + BackupSuffix
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}

	// Uninstall without a hook is a no-op.
	if res, err := r.Uninstall(ctx); err != nil || res.Removed {
		t.Fatalf("uninstall = %+v, %v", res, err)
	}

	// A foreign hook is never replaced silently.
	foreign := "#!/bin/sh\necho foreign\n"
	write(t, r.Root, ".git/hooks/"+HookName, foreign)
	write(t, r.Root, ".pre-commit-config.yaml", "repos: []\n")
	_, err := r.Install(ctx, InstallOptions{Bin: "/usr/local/bin/leuchtfeuer", Version: "1"})
	if !errors.Is(err, ErrForeignHook) || !strings.Contains(err.Error(), ".pre-commit-config.yaml") {
		t.Fatalf("install over a foreign hook: %v", err)
	}
	if _, err := r.Uninstall(ctx); err == nil {
		t.Fatal("uninstall must not remove a foreign hook")
	}

	// --force keeps it as backup.
	res, err := r.Install(ctx, InstallOptions{Bin: "/usr/local/bin/leuchtfeuer", Version: "1", Force: true})
	if err != nil || res.Path != hook || res.Backup != backup || res.Updated {
		t.Fatalf("install --force = %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(backup); string(b) != foreign {
		t.Fatalf("backup = %q", b)
	}
	st, err := os.Stat(hook)
	if err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("hook not executable: %v %v", st, err)
	}

	// Installing again updates in place and keeps the backup.
	res, err = r.Install(ctx, InstallOptions{Bin: "/other/leuchtfeuer", Version: "2"})
	if err != nil || !res.Updated || res.Backup != "" {
		t.Fatalf("reinstall = %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(hook); !strings.Contains(string(b), "/other/leuchtfeuer") {
		t.Fatalf("hook not updated:\n%s", b)
	}

	// Uninstall restores the foreign hook.
	ures, err := r.Uninstall(ctx)
	if err != nil || !ures.Removed || ures.Restored != hook {
		t.Fatalf("uninstall = %+v, %v", ures, err)
	}
	if b, _ := os.ReadFile(hook); string(b) != foreign {
		t.Fatalf("restored = %q", b)
	}
	if _, err := os.Stat(backup); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup still there: %v", err)
	}
}

func TestInstallRespectsCoreHooksPath(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	run(t, r.Root, "config", "core.hooksPath", ".husky/_")
	if _, err := r.Install(ctx, InstallOptions{Bin: "/bin/leuchtfeuer"}); !errors.Is(err, ErrHooksPath) {
		t.Fatalf("expected ErrHooksPath, got %v", err)
	}
	res, err := r.Install(ctx, InstallOptions{Bin: "/bin/leuchtfeuer", Force: true})
	if err != nil || res.Path != filepath.Join(r.Root, ".husky", "_", HookName) {
		t.Fatalf("install = %+v, %v", res, err)
	}
}

// TestHookRunsTheCLIAndTheBackup executes the installed hook through a real commit.
func TestHookRunsTheCLIAndTheBackup(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not installed")
	}
	ctx := context.Background()
	r := newRepo(t)
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	fake := filepath.Join(bin, "leuchtfeuer")
	write(t, bin, "leuchtfeuer", "#!/bin/sh\necho \"cli $*\" >> '"+log+"'\nexit \"${FAKE_EXIT:-0}\"\n")
	write(t, r.Root, ".git/hooks/"+HookName, "#!/bin/sh\necho backup >> '"+log+"'\n")
	for _, p := range []string{fake, filepath.Join(r.Root, ".git", "hooks", HookName)} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Install(ctx, InstallOptions{Bin: fake, Version: "1", Force: true}); err != nil {
		t.Fatal(err)
	}
	write(t, r.Root, "a.txt", "a\n")
	run(t, r.Root, "add", "a.txt")
	run(t, r.Root, "commit", "-qm", "passes")
	if b, _ := os.ReadFile(log); string(b) != "cli precommit\nbackup\n" {
		t.Fatalf("calls = %q", b)
	}

	// A failing check blocks the commit and skips the backup.
	_ = os.Remove(log)
	t.Setenv("FAKE_EXIT", "1")
	write(t, r.Root, "a.txt", "b\n")
	run(t, r.Root, "add", "a.txt")
	cmd := exec.Command("git", "commit", "-qm", "blocked")
	cmd.Dir = r.Root
	if err := cmd.Run(); err == nil {
		t.Fatal("commit must fail")
	}
	if b, _ := os.ReadFile(log); string(b) != "cli precommit\n" {
		t.Fatalf("calls = %q", b)
	}
}

// fakeTools installs stand-ins for gitleaks (no secrets) and ruff (findings on lines 1 and 3 of
// every file it gets) and puts them on a PATH that holds nothing else but git, so locally installed
// scanners do not change the outcome.
func fakeTools(t *testing.T, withGitleaks bool) {
	t.Helper()
	bin := t.TempDir()
	if withGitleaks {
		write(t, bin, "gitleaks", `#!/bin/sh
if [ "$1" = "version" ]; then echo 8.30.1; exit 0; fi
fmt=""; out=""
while [ $# -gt 0 ]; do
  case "$1" in --report-format) shift; fmt="$1";; --report-path) shift; out="$1";; esac
  shift
done
if [ "$out" = "-" ]; then echo '[]'; exit 0; fi
echo '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks","version":"8.30.1"}},"results":[]}]}' > "$out"
`)
	}
	write(t, bin, "ruff", `#!/bin/sh
if [ "$1" = "--version" ]; then echo "ruff 0.17.5"; exit 0; fi
out=""; files=""
while [ $# -gt 0 ]; do
  case "$1" in --output-file) shift; out="$1";; *.py) files="$files $1";; esac
  shift
done
res=""
for f in $files; do
  for line in 1 3; do
    [ -n "$res" ] && res="$res,"
    res="$res{\"ruleId\":\"F401\",\"level\":\"error\",\"message\":{\"text\":\"unused import\"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"$f\"},\"region\":{\"startLine\":$line}}}]}"
  done
done
echo "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"ruff\",\"version\":\"0.17.5\"}},\"results\":[$res]}]}" > "$out"
`)
	for _, n := range []string{"gitleaks", "ruff"} {
		_ = os.Chmod(filepath.Join(bin, n), 0o755)
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(git, filepath.Join(bin, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
}

func checkOpts() Options {
	return Options{Catalog: catalog.Default(), Config: config.Default(), Parallel: 2}
}

func TestCheckJudgesOnlyChangedLines(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	write(t, r.Root, "app.py", "import os\nx = 1\ny = 2\n")
	write(t, r.Root, "old.py", "import os\nx = 1\ny = 2\n")
	run(t, r.Root, "add", ".")
	run(t, r.Root, "commit", "-qm", "init")
	fakeTools(t, true)

	// Nothing staged.
	res, err := r.Check(ctx, checkOpts())
	if err != nil || res.Skipped != "nothing staged" {
		t.Fatalf("res = %+v, %v", res, err)
	}

	// Line 3 changes; line 1 is legacy and must not block. old.py is not staged.
	write(t, r.Root, "app.py", "import os\nx = 1\ny = 3\n")
	write(t, r.Root, "notes.md", "hello\n")
	run(t, r.Root, "add", "app.py", "notes.md")
	res, err = r.Check(ctx, checkOpts())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].File != "app.py" || res.Findings[0].StartLine != 3 || res.Outside != 1 {
		t.Fatalf("findings = %+v, outside = %d", res.Findings, res.Outside)
	}
	tools := map[string]string{}
	for _, ts := range res.Tools {
		tools[ts.Tool] = ts.Status
	}
	// bandit is enabled but not installed; tools without staged files are not mentioned.
	if tools["gitleaks"] != "ok" || tools["ruff"] != "ok" || tools["bandit"] != "skipped" || len(tools) != 3 {
		t.Fatalf("tools = %v", tools)
	}

	// --all-lines reports the legacy finding too.
	o := checkOpts()
	o.AllLines = true
	if res, _ = r.Check(ctx, o); len(res.Findings) != 2 {
		t.Fatalf("all lines: %+v", res.Findings)
	}

	// Inline suppressions with a reason count as suppressed, not as findings.
	write(t, r.Root, "app.py", "import os\nx = 1\ny = 3  # leuchtfeuer:ignore ruff:F401 test of the suppression\n")
	run(t, r.Root, "add", "app.py")
	if res, _ = r.Check(ctx, checkOpts()); len(res.Findings) != 0 || res.Suppressed != 1 {
		t.Fatalf("suppressed: %+v (%d)", res.Findings, res.Suppressed)
	}

	// Disabled in .leuchtfeuer.yml: ruff does not run.
	cfg, err := config.Parse([]byte("version: 1\ntools:\n  ruff: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	o = checkOpts()
	o.Config = cfg
	if res, _ = r.Check(ctx, o); len(res.Tools) != 2 {
		t.Fatalf("tools with ruff disabled: %+v", res.Tools)
	}

	// --tools limits the run; tools outside the bundle are rejected.
	o = checkOpts()
	o.Tools = []string{"gitleaks"}
	if res, _ = r.Check(ctx, o); len(res.Tools) != 1 || res.Tools[0].Tool != "gitleaks" {
		t.Fatalf("--tools gitleaks: %+v", res.Tools)
	}
	o.Tools = []string{"mypy"}
	if _, err := r.Check(ctx, o); err == nil || !strings.Contains(err.Error(), "not in the pre-commit bundle") {
		t.Fatalf("mypy: %v", err)
	}
}

// TestCheckSkipsAMissingGitleaks: without Gitleaks only the secret scan is skipped (with the
// reason); the other tools still run and their findings still block. A Gitleaks that fails is an
// error (ErrSecretsScan).
func TestCheckSkipsAMissingGitleaks(t *testing.T) {
	r := newRepo(t)
	write(t, r.Root, "app.py", "import os\n")
	run(t, r.Root, "add", "app.py")
	fakeTools(t, false)
	res, err := r.Check(context.Background(), checkOpts())
	if err != nil {
		t.Fatalf("a missing gitleaks must not fail the check: %v", err)
	}
	if !strings.Contains(res.SecretsSkipped, "gitleaks 8.30.1 is not installed") {
		t.Fatalf("SecretsSkipped = %q", res.SecretsSkipped)
	}
	tools := map[string]string{}
	for _, ts := range res.Tools {
		tools[ts.Tool] = ts.Status
	}
	if tools["gitleaks"] != "skipped" || tools["ruff"] != "ok" || len(res.Findings) != 1 {
		t.Fatalf("tools = %v, findings = %+v", tools, res.Findings)
	}

	// Installed but broken: the secret scan failed, so the commit is blocked.
	bin := filepath.SplitList(os.Getenv("PATH"))[0]
	write(t, bin, "gitleaks", "#!/bin/sh\nif [ \"$1\" = version ]; then echo 8.30.1; exit 0; fi\necho boom >&2\nexit 3\n")
	if err := os.Chmod(filepath.Join(bin, "gitleaks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Check(context.Background(), checkOpts()); !errors.Is(err, ErrSecretsScan) {
		t.Fatalf("expected ErrSecretsScan for a failing gitleaks, got %v", err)
	}
}

func TestCheckSkipsMerges(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	write(t, r.Root, "a.py", "a\n")
	run(t, r.Root, "add", "a.py")
	run(t, r.Root, "commit", "-qm", "init")
	run(t, r.Root, "checkout", "-qb", "side")
	write(t, r.Root, "a.py", "side\n")
	run(t, r.Root, "commit", "-qam", "side")
	run(t, r.Root, "checkout", "-q", "-")
	write(t, r.Root, "a.py", "main\n")
	run(t, r.Root, "commit", "-qam", "main")
	cmd := exec.Command("git", "merge", "-q", "side")
	cmd.Dir = r.Root
	_ = cmd.Run() // conflicts: MERGE_HEAD stays
	write(t, r.Root, "a.py", "resolved\n")
	run(t, r.Root, "add", "a.py")
	fakeTools(t, false) // would fail if anything ran
	res, err := r.Check(ctx, checkOpts())
	if err != nil || !strings.HasPrefix(res.Skipped, "merge in progress") {
		t.Fatalf("res = %+v, %v", res, err)
	}
}
