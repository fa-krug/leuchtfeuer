package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeServer serves a CLI build for linux/amd64 and its SHA256SUMS (sum overrides the listed
// checksum when set).
func fakeServer(t *testing.T, build []byte, sum string) *httptest.Server {
	t.Helper()
	if sum == "" {
		h := sha256.Sum256(build)
		sum = hex.EncodeToString(h[:])
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/downloads/cli/linux/amd64":
			_, _ = w.Write(build)
		case "/api/v1/downloads/cli/SHA256SUMS":
			fmt.Fprintf(w, "%s  linux-amd64/leuchtfeuer\n", sum)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"CLI binaries are not part of this installation","code":"not_found"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func target(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "leuchtfeuer")
	if err := os.WriteFile(p, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func probe(version string, err error) func(context.Context, string) (string, error) {
	return func(context.Context, string) (string, error) { return version, err }
}

// leftovers lists the files next to p other than p.
func leftovers(t *testing.T, p string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if e.Name() != filepath.Base(p) {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestInstallReplacesTarget(t *testing.T) {
	srv := fakeServer(t, []byte("new build"), "")
	p := target(t)
	u := &Updater{BaseURL: srv.URL + "/", GOOS: "linux", GOARCH: "amd64", Probe: probe("0.5.0", nil)}
	got, err := u.Install(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if got != "0.5.0" {
		t.Errorf("version = %q", got)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "new build" {
		t.Errorf("target holds %q", b)
	}
	if fi, _ := os.Stat(p); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v, want 0755", fi.Mode().Perm())
	}
	if l := leftovers(t, p); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

func TestInstallKeepsTargetOnFailure(t *testing.T) {
	tests := []struct {
		name  string
		sum   string
		goos  string
		probe func(context.Context, string) (string, error)
		want  string
	}{
		{name: "checksum mismatch", sum: strings.Repeat("0", 64), want: "checksum mismatch"},
		{name: "probe fails", probe: probe("", errors.New("exec format error")), want: "does not run on this machine"},
		{name: "no build served", goos: "darwin", want: "HTTP 404 CLI binaries are not part of this installation"},
		{name: "unsupported platform", goos: "windows", want: "unsupported platform"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := fakeServer(t, []byte("new build"), tt.sum)
			p := target(t)
			goos := tt.goos
			if goos == "" {
				goos = "linux"
			}
			pr := tt.probe
			if pr == nil {
				pr = probe("0.5.0", nil)
			}
			u := &Updater{BaseURL: srv.URL, GOOS: goos, GOARCH: "amd64", Probe: pr}
			_, err := u.Install(context.Background(), p)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
			if b, _ := os.ReadFile(p); string(b) != "old build" {
				t.Errorf("target changed to %q", b)
			}
			if l := leftovers(t, p); len(l) != 0 {
				t.Errorf("left behind: %v", l)
			}
		})
	}
}

func TestInstallRefusesDowngradeRedirect(t *testing.T) {
	plain := fakeServer(t, []byte("new build"), "")
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(tlsSrv.Close)
	p := target(t)
	u := &Updater{BaseURL: tlsSrv.URL, HTTP: tlsSrv.Client(), GOOS: "linux", GOARCH: "amd64", Probe: probe("0.5.0", nil)}
	_, err := u.Install(context.Background(), p)
	if err == nil || !strings.Contains(err.Error(), "refused redirect from https") {
		t.Fatalf("err = %v, want the redirect to plain http refused", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "old build" {
		t.Errorf("target changed to %q", b)
	}
}

func TestRunVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	p := filepath.Join(t.TempDir(), "cli")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho 'leuchtfeuer version 0.5.0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := runVersion(context.Background(), p); err != nil || got != "0.5.0" {
		t.Fatalf("runVersion = %q, %v", got, err)
	}
}
