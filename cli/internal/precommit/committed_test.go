package precommit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
)

func TestEmbeddedTemplateMatchesContract(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "githooks-pre-commit.sh"))
	if os.IsNotExist(err) {
		t.Skip("contracts/ not present (CLI built outside the monorepo)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != CommittedTemplate() {
		t.Fatal("internal/precommit/githooks-pre-commit.sh differs from the contract; run `go generate ./...`")
	}
}

func shSyntax(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command("sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
}

func TestRenderCommittedHook(t *testing.T) {
	s, err := RenderCommittedHook("https://lf.example.com:8443/base/")
	if err != nil || !strings.Contains(s, "default_server='https://lf.example.com:8443/base'\n") || strings.Contains(s, urlPlaceholder) {
		t.Fatalf("render: %v\n%s", err, s)
	}
	if !IsOurs([]byte(s)) {
		t.Fatal("rendered hook lacks the marker")
	}
	shSyntax(t, s)
	if s, err = RenderCommittedHook(""); err != nil || !strings.Contains(s, "default_server=''\n") {
		t.Fatalf("empty URL: %v", err)
	}
	// The URL lands in a shell script: anything that could break out of the quotes is refused.
	for _, bad := range []string{"https://x/'$(id)'", "https://x/$HOME", "https://x/`id`", `https://x/"`, "https://a b", "ftp://x", "file:///etc", "x.example.com", "https://"} {
		if _, err := RenderCommittedHook(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestCommittedWrapper(t *testing.T) {
	w := CommittedWrapper()
	if !strings.HasPrefix(w, "#!/bin/sh\n") || !strings.HasSuffix(w, "fi\n") || !IsOurs([]byte(w)) || strings.Contains(w, "WRAPPER") {
		t.Fatalf("wrapper:\n%s", w)
	}
	shSyntax(t, w)
}

func TestInitCommitted(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	res, err := r.InitCommitted(ctx, "https://lf.example.com", false)
	if err != nil || res.Updated || res.Path != filepath.Join(r.Root, ".githooks", "pre-commit") {
		t.Fatalf("init = %+v, %v", res, err)
	}
	if st, _ := os.Stat(res.Path); st.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v", st.Mode())
	}
	if !r.HasCommittedHook() {
		t.Fatal("committed hook not detected")
	}
	if res, err = r.InitCommitted(ctx, "https://other.example.com", false); err != nil || !res.Updated {
		t.Fatalf("re-init = %+v, %v", res, err)
	}
	write(t, r.Root, ".githooks/pre-commit", "#!/bin/sh\nnpm test\n")
	if r.HasCommittedHook() {
		t.Fatal("a foreign file is not our hook")
	}
	if _, err := r.InitCommitted(ctx, "", false); !errors.Is(err, ErrForeignCommittedHook) {
		t.Fatalf("foreign: %v", err)
	}
	if _, err := r.InitCommitted(ctx, "", true); err != nil {
		t.Fatalf("--force: %v", err)
	}
	if _, err := r.InitCommitted(ctx, "https://x/$(id)", true); err == nil {
		t.Fatal("unsafe URL accepted")
	}
}

// fakeCLI puts a `leuchtfeuer` stand-in on PATH that logs "<marker> precommit <work tree>".
func fakeCLI(t *testing.T, log string) {
	t.Helper()
	bin := t.TempDir()
	write(t, bin, "leuchtfeuer", "#!/bin/sh\necho \"cli $* $(pwd)\" >> '"+log+"'\nexit \"${FAKE_EXIT:-0}\"\n")
	if err := os.Chmod(filepath.Join(bin, "leuchtfeuer"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func gitOut(t *testing.T, dir string, args ...string) error {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	return cmd.Run()
}

// TestCommittedHookEndToEnd: the shell installer and the CLI write the same wrapper; commits in
// two worktrees run the committed hook of their own branch; a failing check blocks the commit.
func TestCommittedHookEndToEnd(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	log := filepath.Join(t.TempDir(), "calls")
	fakeCLI(t, log)
	if _, err := r.InitCommitted(ctx, "", false); err != nil {
		t.Fatal(err)
	}
	run(t, r.Root, "add", ".githooks/pre-commit")
	run(t, r.Root, "commit", "-qm", "add hook", "--no-verify")

	// Activation through the committed script itself (no CLI needed) ...
	cmd := exec.Command("sh", ".githooks/pre-commit", "install", "--quiet")
	cmd.Dir = r.Root
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("sh install: %v %q", err, out)
	}
	hook := filepath.Join(r.Root, ".git", "hooks", HookName)
	shellWrapper, _ := os.ReadFile(hook)
	if string(shellWrapper) != CommittedWrapper() {
		t.Fatalf("shell wrapper differs from the CLI wrapper:\n%s", shellWrapper)
	}
	// ... and through the CLI: the same bytes, reported as an update.
	res, err := r.Install(ctx, InstallOptions{Bin: "/unused", Version: "1"})
	if err != nil || !res.Committed || !res.Updated {
		t.Fatalf("install = %+v, %v", res, err)
	}
	if b, _ := os.ReadFile(hook); string(b) != CommittedWrapper() {
		t.Fatal("CLI wrapper differs")
	}

	// A second worktree on a branch whose committed hook differs.
	wt := filepath.Join(t.TempDir(), "feature")
	run(t, r.Root, "worktree", "add", "-q", wt, "-b", "feature")
	b, _ := os.ReadFile(filepath.Join(wt, ".githooks", "pre-commit"))
	v2 := strings.Replace(string(b), "set -u\n", "set -u\necho branch-v2 >> '"+log+"'\n", 1)
	write(t, wt, ".githooks/pre-commit", v2)
	run(t, wt, "commit", "-qam", "hook v2", "--no-verify")

	_ = os.Remove(log)
	write(t, r.Root, "a.txt", "a\n")
	run(t, r.Root, "add", "a.txt")
	run(t, r.Root, "commit", "-qm", "main")
	write(t, wt, "b.txt", "b\n")
	run(t, wt, "add", "b.txt")
	run(t, wt, "commit", "-qm", "feature")
	got, _ := os.ReadFile(log)
	root, _ := filepath.EvalSymlinks(r.Root)
	wtReal, _ := filepath.EvalSymlinks(wt)
	want := "cli precommit " + root + "\nbranch-v2\ncli precommit " + wtReal + "\n"
	if string(got) != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, want)
	}

	// A failing check blocks the commit.
	t.Setenv("FAKE_EXIT", "1")
	write(t, r.Root, "a.txt", "changed\n")
	run(t, r.Root, "add", "a.txt")
	if err := gitOut(t, r.Root, "commit", "-qm", "blocked"); err == nil {
		t.Fatal("commit must fail")
	}

	// The shell installer refuses to replace a foreign hook and core.hooksPath setups.
	write(t, r.Root, ".git/hooks/"+HookName, "#!/bin/sh\necho mine\n")
	cmd = exec.Command("sh", ".githooks/pre-commit", "install")
	cmd.Dir = r.Root
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "--force") {
		t.Fatalf("foreign hook: %v %s", err, out)
	}
	run(t, r.Root, "config", "core.hooksPath", ".husky")
	cmd = exec.Command("sh", ".githooks/pre-commit", "install")
	cmd.Dir = r.Root
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "core.hooksPath") {
		t.Fatalf("hooksPath: %v %s", err, out)
	}
}

// TestCommittedHookPinsCatalogGitleaks keeps the hook's Gitleaks fallback equal to the tool catalog:
// the same version and, per platform, the same release asset and sha256.
func TestCommittedHookPinsCatalogGitleaks(t *testing.T) {
	tool, ok := catalog.Default().Get("gitleaks")
	if !ok || tool.Release == nil {
		t.Fatal("catalog has no gitleaks release")
	}
	hook := CommittedTemplate()
	if !strings.Contains(hook, "\ngitleaks_version="+tool.Version+"\n") {
		t.Errorf("hook pins another gitleaks version than %s", tool.Version)
	}
	if !strings.Contains(hook, "${LEUCHTFEUER_GITLEAKS_URL:-"+strings.ReplaceAll(tool.Release.URL, tool.Version, "$gitleaks_version")+"}") {
		t.Errorf("hook downloads from another place than %s", tool.Release.URL)
	}
	if got := strings.Count(hook, ") echo gitleaks_"); got != len(tool.Release.Assets) {
		t.Errorf("hook pins %d assets, catalog %d", got, len(tool.Release.Assets))
	}
	for platform, a := range tool.Release.Assets {
		if line := "\t" + platform + ") echo " + a.Name + " " + a.SHA256 + " ;;\n"; !strings.Contains(hook, line) {
			t.Errorf("hook lacks %q", line)
		}
	}
}

// TestCommittedHookDownloads runs the committed hook on a machine without the CLI and Gitleaks: it
// downloads the CLI from the server once (kept only when it matches the server's SHA256SUMS), tries
// Gitleaks from its release (here a mirror whose file doesn't match the pinned sha256, so it is not
// kept and the next try waits a day), and runs offline afterwards.
func TestCommittedHookDownloads(t *testing.T) {
	ctx := context.Background()
	r := newRepo(t)
	log := filepath.Join(t.TempDir(), "calls")
	// The downloaded CLI proves what is on PATH for it; `version` is the hook's check that it runs.
	cli := "#!/bin/sh\n[ \"$1\" = version ] && exit 0\necho \"cli $* gitleaks=$(command -v gitleaks)\" >> '" + log + "'\n"
	sum := sha256.Sum256([]byte(cli))
	var sums atomic.Pointer[string]
	good := hex.EncodeToString(sum[:])
	sums.Store(&good)
	var hits, gitleaksHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		switch {
		case req.URL.Path == "/api/v1/downloads/cli/SHA256SUMS":
			for _, p := range []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"} {
				_, _ = fmt.Fprintf(w, "%s  %s/leuchtfeuer\n", *sums.Load(), p)
			}
		case strings.HasPrefix(req.URL.Path, "/api/v1/downloads/cli/"):
			_, _ = w.Write([]byte(cli))
		case strings.HasPrefix(req.URL.Path, "/mirror/gitleaks_8.30.1_"):
			gitleaksHits.Add(1)
			_, _ = w.Write([]byte("not the pinned archive"))
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)

	// PATH with only what the script needs: no leuchtfeuer, no gitleaks.
	bin := t.TempDir()
	link := func(tool string, required bool) {
		p, err := exec.LookPath(tool)
		if err != nil {
			if required {
				t.Skipf("%s not installed", tool)
			}
			return
		}
		if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"git", "sh", "curl", "uname", "tr", "find", "mkdir", "chmod", "mv", "rm", "touch", "dirname", "grep", "cat", "awk", "cut", "tar"} {
		link(tool, true)
	}
	for _, tool := range []string{"sha256sum", "shasum", "openssl", "perl"} {
		link(tool, false)
	}
	t.Setenv("PATH", bin)
	t.Setenv("LEUCHTFEUER_URL", "")
	t.Setenv("LEUCHTFEUER_GITLEAKS_URL", srv.URL+"/mirror/")

	if _, err := r.InitCommitted(ctx, srv.URL, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Install(ctx, InstallOptions{}); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"a.txt", "b.txt"} {
		write(t, r.Root, name, "x\n")
		run(t, r.Root, "add", name)
		cmd := exec.Command("git", "commit", "-qm", name)
		cmd.Dir = r.Root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("commit %s: %v\n%s", name, err, out)
		}
		if !strings.Contains(string(out), "gitleaks 8.30.1 could not be downloaded") {
			t.Fatalf("commit %s must warn about the missing gitleaks:\n%s", name, out)
		}
		if i == 0 && (hits.Load() != 3 || gitleaksHits.Load() != 1) {
			t.Fatalf("first commit downloads the CLI, its checksums and Gitleaks once, got %d requests", hits.Load())
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("the cache and the failed Gitleaks attempt must be reused, got %d requests", hits.Load())
	}
	cache := filepath.Join(r.Root, ".git", "leuchtfeuer", "bin")
	if _, err := os.Stat(filepath.Join(cache, "gitleaks")); !os.IsNotExist(err) {
		t.Fatalf("a Gitleaks download with another sha256 must not be kept: %v", err)
	}
	got, _ := os.ReadFile(log)
	want := "cli precommit gitleaks=\n"
	if string(got) != want+want {
		t.Fatalf("calls:\n%s", got)
	}

	// A CLI download that doesn't match the server's checksums is not kept: the commit is blocked.
	if err := os.RemoveAll(cache); err != nil {
		t.Fatal(err)
	}
	bad := strings.Repeat("0", 64)
	sums.Store(&bad)
	write(t, r.Root, "c.txt", "x\n")
	run(t, r.Root, "add", "c.txt")
	cmd := exec.Command("git", "commit", "-qm", "c")
	cmd.Dir = r.Root
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "could not be downloaded from "+srv.URL) {
		t.Fatalf("checksum mismatch: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(cache, "leuchtfeuer")); !os.IsNotExist(err) {
		t.Fatalf("a CLI with another checksum must not be kept: %v", err)
	}

	// Server down and nothing cached: the commit is blocked with a hint.
	srv.Close()
	if err := os.RemoveAll(cache); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("git", "commit", "-qm", "c")
	cmd.Dir = r.Root
	out, err = cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "could not be downloaded") || !strings.Contains(string(out), "--no-verify") {
		t.Fatalf("offline without cache: %v\n%s", err, out)
	}
}
