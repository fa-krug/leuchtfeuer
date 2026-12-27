package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// updateServer is a Leuchtfeuer server running serverVersion that serves a CLI build for this
// platform; health counts the health checks.
type updateServer struct {
	*httptest.Server
	health atomic.Int32
}

func newUpdateServer(t *testing.T, serverVersion string) *updateServer {
	return newUpdateServerAt(t, serverVersion, "unknown")
}

func newUpdateServerAt(t *testing.T, serverVersion, revision string) *updateServer {
	t.Helper()
	build := []byte("new build " + serverVersion)
	sum := sha256.Sum256(build)
	us := &updateServer{}
	us.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/health":
			us.health.Add(1)
			if r.Header.Get("Authorization") != "" {
				t.Errorf("the version check sent a token")
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"status":"ok","version":%q,"revision":%q}`, serverVersion, revision)
		case "/api/v1/downloads/cli/" + runtime.GOOS + "/" + runtime.GOARCH:
			_, _ = w.Write(build)
		case "/api/v1/downloads/cli/SHA256SUMS":
			fmt.Fprintf(w, "%s  %s-%s/leuchtfeuer\n", hex.EncodeToString(sum[:]), runtime.GOOS, runtime.GOARCH)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(us.Close)
	return us
}

// updateEnv points the people commands at srv, the CLI's version at current, the update at a
// file of its own and the notice's state into a temporary directory. It returns the target file.
func updateEnv(t *testing.T, srvURL, current string) string {
	t.Helper()
	clearCI(t)
	t.Setenv("CI", "")
	t.Setenv(EnvNoUpdateCheck, "")
	t.Setenv("LEUCHTFEUER_URL", srvURL)
	t.Setenv("LEUCHTFEUER_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	dir := t.TempDir()
	target := filepath.Join(dir, "leuchtfeuer")
	if err := os.WriteFile(target, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "update-check.json")
	oldCommit := version.Commit
	oldVersion, oldTarget, oldProbe, oldState, oldTTY := version.Version, updateTarget, updateProbe, updateStatePath, stderrIsTerminal
	version.Version = current
	updateTarget = func() (string, error) { return target, nil }
	updateProbe = func(_ context.Context, p string) (string, error) {
		b, err := os.ReadFile(p)
		return strings.TrimPrefix(string(b), "new build "), err
	}
	updateStatePath = func() string { return state }
	t.Cleanup(func() {
		version.Commit = oldCommit
		version.Version, updateTarget, updateProbe, updateStatePath, stderrIsTerminal = oldVersion, oldTarget, oldProbe, oldState, oldTTY
	})
	return target
}

func TestUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the server serves no Windows build")
	}
	srv := newUpdateServer(t, "0.5.0")

	t.Run("check", func(t *testing.T) {
		target := updateEnv(t, srv.URL, "0.4.1")
		out, _, err := execCLI(t, "update", "--check")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "leuchtfeuer 0.5.0 is available (this CLI is 0.4.1): run leuchtfeuer update") {
			t.Errorf("out = %q", out)
		}
		if readFile(t, target) != "old build" {
			t.Error("--check replaced the CLI")
		}
	})

	t.Run("installs a newer version", func(t *testing.T) {
		target := updateEnv(t, srv.URL, "0.4.1")
		out, _, err := execCLI(t, "update")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "Updated leuchtfeuer 0.4.1") || !strings.Contains(out, "0.5.0 ("+target+")") {
			t.Errorf("out = %q", out)
		}
		if got := readFile(t, target); got != "new build 0.5.0" {
			t.Errorf("target holds %q", got)
		}
	})

	t.Run("up to date", func(t *testing.T) {
		target := updateEnv(t, srv.URL, "0.5.0")
		out, _, err := execCLI(t, "update")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "leuchtfeuer 0.5.0 is up to date") || readFile(t, target) != "old build" {
			t.Errorf("out = %q, target %q", out, readFile(t, target))
		}
	})

	t.Run("newer CLI and development build only with force", func(t *testing.T) {
		for _, current := range []string{"0.6.0", "0.0.0-dev"} {
			target := updateEnv(t, srv.URL, current)
			out, _, err := execCLI(t, "update")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "--force installs the server's build") || readFile(t, target) != "old build" {
				t.Errorf("%s: out = %q", current, out)
			}
			if _, _, err := execCLI(t, "update", "--force"); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, target); got != "new build 0.5.0" {
				t.Errorf("%s --force: target holds %q", current, got)
			}
		}
	})

	t.Run("json", func(t *testing.T) {
		target := updateEnv(t, srv.URL, "0.4.1")
		out, _, err := execCLI(t, "update", "--json")
		if err != nil {
			t.Fatal(err)
		}
		var got updateOutput
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		want := updateOutput{Current: "0.4.1", Latest: "0.5.0", Server: srv.URL, UpdateAvailable: true, Updated: true, Path: target}
		if got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})

	t.Run("no server", func(t *testing.T) {
		updateEnv(t, srv.URL, "0.4.1")
		t.Setenv("LEUCHTFEUER_URL", "")
		_, _, err := execCLI(t, "update")
		if err == nil || !strings.Contains(err.Error(), "no server URL") {
			t.Fatalf("err = %v", err)
		}
	})
}

// A server that follows a branch reports the same version for every build: the commits decide.
func TestUpdateByRevision(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the server serves no Windows build")
	}
	const older, newer = "3ef7d684f5240000000000000000000000000000", "505152cc74fee48fcf2033e54617039a097c302f"
	srv := newUpdateServerAt(t, "main", newer)

	target := updateEnv(t, srv.URL, "main")
	version.Commit = older
	stderrIsTerminal = func(io.Writer) bool { return true }
	for range 2 { // asked, then remembered
		_, errOut, err := execCLI(t, "version")
		if err != nil {
			t.Fatal(err)
		}
		if want := "leuchtfeuer main (505152cc74fe) is available (this CLI is main (3ef7d684f524)): run leuchtfeuer update"; !strings.Contains(errOut, want) {
			t.Errorf("stderr = %q, want %q", errOut, want)
		}
	}
	out, _, err := execCLI(t, "update")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "main (3ef7d684f524)") || !strings.Contains(out, "main (505152cc74fe)") || readFile(t, target) != "new build main" {
		t.Errorf("out = %q, target %q", out, readFile(t, target))
	}

	target = updateEnv(t, srv.URL, "main")
	version.Commit = newer
	stderrIsTerminal = func(io.Writer) bool { return true }
	out, errOut, err := execCLI(t, "update", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var got updateOutput
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.UpdateAvailable || got.Updated || got.CurrentRevision != "505152cc74fe" || got.LatestRevision != "505152cc74fe" || readFile(t, target) != "old build" {
		t.Errorf("got %+v, stderr %q", got, errOut)
	}
	if out, _, _ = execCLI(t, "update"); !strings.Contains(out, "leuchtfeuer main (505152cc74fe) is up to date") {
		t.Errorf("out = %q", out)
	}
	if _, errOut, _ = execCLI(t, "version"); strings.Contains(errOut, "is available") {
		t.Errorf("stderr = %q", errOut)
	}

	// Uncommitted changes on the server's commit are still not the server's build.
	target = updateEnv(t, srv.URL, "505152c-dirty")
	version.Commit = newer
	if out, _, _ = execCLI(t, "update"); !strings.Contains(out, "development build (505152c-dirty") || readFile(t, target) != "old build" {
		t.Errorf("out = %q", out)
	}
}

func TestUpdateNotice(t *testing.T) {
	srv := newUpdateServer(t, "0.5.0")
	const notice = "leuchtfeuer 0.5.0 is available (this CLI is 0.4.1): run leuchtfeuer update"

	t.Run("in a terminal, checked once a day", func(t *testing.T) {
		updateEnv(t, srv.URL, "0.4.1")
		stderrIsTerminal = func(io.Writer) bool { return true }
		before := srv.health.Load()
		for range 2 {
			_, errOut, err := execCLI(t, "version")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(errOut, notice) {
				t.Errorf("stderr = %q, want the notice", errOut)
			}
		}
		if n := srv.health.Load() - before; n != 1 {
			t.Errorf("%d health checks, want 1 (the second run uses the saved check)", n)
		}
	})

	t.Run("not when", func(t *testing.T) {
		cases := map[string]func(t *testing.T) []string{
			"not a terminal": func(*testing.T) []string {
				stderrIsTerminal = func(io.Writer) bool { return false }
				return []string{"version"}
			},
			"quiet":      func(*testing.T) []string { return []string{"version", "-q"} },
			"in CI":      func(t *testing.T) []string { t.Setenv("CI", "true"); return []string{"version"} },
			"turned off": func(t *testing.T) []string { t.Setenv(EnvNoUpdateCheck, "1"); return []string{"version"} },
		}
		for name, setup := range cases {
			t.Run(name, func(t *testing.T) {
				updateEnv(t, srv.URL, "0.4.1")
				stderrIsTerminal = func(io.Writer) bool { return true }
				args := setup(t)
				before := srv.health.Load()
				_, errOut, err := execCLI(t, args...)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(errOut, "is available") || srv.health.Load() != before {
					t.Errorf("stderr = %q, %d checks: want no check and no notice", errOut, srv.health.Load()-before)
				}
			})
		}
	})

	t.Run("which commands", func(t *testing.T) {
		updateEnv(t, srv.URL, "0.4.1")
		stderrIsTerminal = func(io.Writer) bool { return true }
		g := &globalOpts{stdout: io.Discard, stderr: io.Discard}
		root := newRootCmd(g)
		for args, want := range map[string]bool{
			"status": true, "version": true, "event list": true, "deps update": true,
			"run": false, "daily": false, "precommit": false, "hook init": false, "update": false,
		} {
			cmd, _, err := root.Find(strings.Fields(args))
			if err != nil {
				t.Fatalf("%s: %v", args, err)
			}
			if got := g.updateCheckWanted(cmd); got != want {
				t.Errorf("%s: checked %v, want %v", args, got, want)
			}
		}
	})

	t.Run("up to date", func(t *testing.T) {
		updateEnv(t, srv.URL, "0.5.0")
		stderrIsTerminal = func(io.Writer) bool { return true }
		_, errOut, err := execCLI(t, "version")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(errOut, "is available") {
			t.Errorf("stderr = %q", errOut)
		}
	})
}
