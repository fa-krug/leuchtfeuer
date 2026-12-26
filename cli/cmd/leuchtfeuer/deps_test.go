package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

const goMod = "module example.com/app\n\nrequire github.com/spf13/cobra v1.9.0\n"

// fakeGoRunner plays `go`: it lists one outdated module and bumps go.mod on `go get`. Projects whose
// directory name is in fail cannot reach the module proxy.
type fakeGoRunner struct {
	fail  map[string]bool
	calls []string
}

func (f *fakeGoRunner) Run(_ context.Context, dir string, _ []string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, dir+": "+name+" "+strings.Join(args, " "))
	if name != "go" || len(args) == 0 {
		return nil, fmt.Errorf("unexpected command %s %v", name, args)
	}
	switch args[0] {
	case "version":
		return []byte("go version go1.27.0 linux/amd64\n"), nil
	case "list":
		if f.fail[filepath.Base(dir)] {
			return nil, errors.New("proxy.golang.org: connection refused")
		}
		if slices.Contains(args, "-versions") {
			return []byte(`{"Path": "github.com/spf13/cobra", "Version": "v1.9.0", "Versions": ["v1.9.0", "v1.9.4", "v1.10.0", "v1.10.2"]}`), nil
		}
		return []byte(`{"Path": "github.com/spf13/cobra", "Version": "v1.9.0", "Update": {"Version": "v1.10.2"}}`), nil
	case "get":
		p := filepath.Join(dir, "go.mod")
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return nil, os.WriteFile(p, bytes.ReplaceAll(b, []byte("v1.9.0"), []byte("v1.10.2")), 0o644) //nolint:gosec // test file
	case "mod":
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected go %v", args)
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil { //nolint:gosec // test file
			t.Fatal(err)
		}
	}
}

// noServer points LEUCHTFEUER_URL at a server that fails the test on any request, and returns the
// number of requests it got.
func noServer(t *testing.T) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("unexpected request %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfci_fake")
	return &hits
}

// runDepsUpdate runs `deps update` with the fake runner and decodes the JSON it prints.
func runDepsUpdate(t *testing.T, runner *fakeGoRunner, args ...string) (map[string]any, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	g := &globalOpts{stdout: &out, stderr: &errb}
	cmd := newDepsUpdateCmd(g, runner)
	cmd.SetArgs(args)
	cmd.SetOut(&errb)
	cmd.SetErr(&errb)
	err := cmd.ExecuteContext(context.Background())
	var got map[string]any
	if out.Len() > 0 {
		dec := json.NewDecoder(&out)
		if derr := dec.Decode(&got); derr != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", derr, out.String())
		}
		if dec.More() {
			t.Fatalf("stdout holds more than one JSON value: %s", out.String())
		}
	}
	return got, errb.String(), err
}

func TestDepsUpdateChangesFilesInPlaceAndPrintsJSON(t *testing.T) {
	clearCI(t)
	hits := noServer(t)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"go.mod": goMod, "svc/go.mod": goMod})
	runner := &fakeGoRunner{fail: map[string]bool{"svc": true}}

	got, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root, "--dir", ".", "--dir", "svc/", "--dir", "./")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if hits.Load() != 0 {
		t.Fatalf("%d request(s) to the server", hits.Load())
	}
	// A CI token cannot read the holds: one note, and the update goes on.
	if strings.Count(stderr, "server holds not applied: the token is a CI or ingest token") != 1 {
		t.Fatalf("log: %s", stderr)
	}
	if got["ecosystem"] != "go" || got["tool_version"] != "go version go1.27.0 linux/amd64" {
		t.Fatalf("result: %v", got)
	}
	if files, _ := got["files"].([]any); !reflect.DeepEqual(files, []any{"go.mod"}) {
		t.Fatalf("files: %v", got["files"])
	}
	updates, _ := got["updates"].([]any)
	if len(updates) != 1 {
		t.Fatalf("updates: %v", got["updates"])
	}
	if u, _ := updates[0].(map[string]any); u["name"] != "github.com/spf13/cobra" || u["to"] != "v1.10.2" || u["type"] != "minor" {
		t.Fatalf("update: %v", u)
	}
	if errs, _ := got["errors"].([]any); len(errs) != 1 || !strings.Contains(errs[0].(string), "svc: ") {
		t.Fatalf("errors: %v", got["errors"])
	}
	if _, ok := got["skipped"].([]any); !ok {
		t.Fatalf("skipped: %v", got["skipped"])
	}
	if strings.Contains(fmt.Sprint(got), "content") {
		t.Fatalf("the output carries file contents: %v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "go.mod")); !strings.Contains(string(b), "v1.10.2") {
		t.Fatalf("go.mod not updated in place:\n%s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "svc", "go.mod")); string(b) != goMod {
		t.Fatalf("the failed project's go.mod changed:\n%s", b)
	}
	// "." and "./" are the same project: it is updated once.
	if n := strings.Count(strings.Join(runner.calls, "\n"), "go get"); n != 1 {
		t.Fatalf("go get ran %d times:\n%s", n, strings.Join(runner.calls, "\n"))
	}
	if !strings.Contains(stderr, "github.com/spf13/cobra v1.9.0 → v1.10.2 (minor)") || !strings.Contains(stderr, "major versions excluded") {
		t.Fatalf("log: %s", stderr)
	}
}

func TestDepsUpdateDefaultsToTheRoot(t *testing.T) {
	clearCI(t)
	hits := noServer(t)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"go.mod": goMod})
	runner := &fakeGoRunner{}

	got, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root, "--allow-major")
	if err != nil || hits.Load() != 0 {
		t.Fatalf("%v (%d requests)\n%s", err, hits.Load(), stderr)
	}
	if files, _ := got["files"].([]any); !reflect.DeepEqual(files, []any{"go.mod"}) {
		t.Fatalf("files: %v", got["files"])
	}
	if !strings.Contains(runner.calls[1], root+": go list") || !strings.Contains(stderr, "major versions included") {
		t.Fatalf("calls %v, log %s", runner.calls, stderr)
	}
}

func TestDepsUpdateFailsWhenEveryProjectFails(t *testing.T) {
	clearCI(t)
	hits := noServer(t)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a/go.mod": goMod})

	got, _, err := runDepsUpdate(t, &fakeGoRunner{fail: map[string]bool{"a": true}},
		"--ecosystem", "go", "--root", root, "--dir", "a", "--dir", "../outside")
	if exitCode(err) != ExitError {
		t.Fatalf("exit code %d (%v)", exitCode(err), err)
	}
	if errs, _ := got["errors"].([]any); len(errs) != 2 || !strings.Contains(errs[1].(string), "not a directory inside the repository") {
		t.Fatalf("errors: %v", got["errors"])
	}
	if files, _ := got["files"].([]any); files == nil || len(files) != 0 {
		t.Fatalf("files: %v", got["files"])
	}
	if hits.Load() != 0 {
		t.Fatalf("%d request(s) to the server", hits.Load())
	}
}

func TestDepsUpdateRejectsBadInput(t *testing.T) {
	clearCI(t)
	if _, _, err := execCLI(t, "deps", "update", "--ecosystem", "maven"); exitCode(err) != ExitError {
		t.Fatalf("unknown ecosystem: %v", err)
	}
	if _, _, err := execCLI(t, "deps", "update"); err == nil {
		t.Fatal("--ecosystem is required")
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, _, err := execCLI(t, "deps", "update", "--ecosystem", "go", "--root", missing); exitCode(err) != ExitError {
		t.Fatalf("missing root: %v", err)
	}
}

func TestProjectDirs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"default is the root", nil, []string{""}},
		{"dot is the root", []string{".", "./", ""}, []string{""}},
		{"cleaned and deduplicated", []string{"web/", "./web", "a//b"}, []string{"web", "a/b"}},
		{"escaping paths are kept for deps to reject", []string{"../x", "/abs"}, []string{"../x", "/abs"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := projectDirs(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("projectDirs(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestDepsUpdateHoldsPackagesBack(t *testing.T) {
	clearCI(t)
	hits := noServer(t)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"go.mod": goMod})
	runner := &fakeGoRunner{}

	got, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root,
		"--exclude", "github.com/spf13/cobra", "--exclude", "example.com/gone")
	if err != nil || hits.Load() != 0 {
		t.Fatalf("%v (%d requests)\n%s", err, hits.Load(), stderr)
	}
	if updates, _ := got["updates"].([]any); len(updates) != 0 {
		t.Fatalf("an excluded module was updated: %v", updates)
	}
	skipped := fmt.Sprint(got["skipped"])
	if !strings.Contains(skipped, "github.com/spf13/cobra v1.9.0: excluded") ||
		!strings.Contains(skipped, "example.com/gone: no direct dependency") {
		t.Fatalf("skipped: %v", got["skipped"])
	}
	if strings.Contains(strings.Join(runner.calls, "\n"), "go get") {
		t.Fatalf("an excluded module was fetched: %v", runner.calls)
	}

	runner = &fakeGoRunner{}
	got, stderr, err = runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root,
		"--target", "github.com/spf13/cobra@v1.9.5")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "go get github.com/spf13/cobra@v1.9.5") {
		t.Fatalf("the target was not used: %v", runner.calls)
	}
	if updates, _ := got["updates"].([]any); len(updates) != 1 || updates[0].(map[string]any)["to"] != "v1.9.5" {
		t.Fatalf("updates: %v", got["updates"])
	}

	got, _, err = runDepsUpdate(t, &fakeGoRunner{}, "--ecosystem", "go", "--root", root,
		"--target", "github.com/spf13/cobra@v1.8.0")
	if exitCode(err) != ExitError {
		t.Fatalf("a refused target with nothing else to update is an error: %v", err)
	}
	if errs := fmt.Sprint(got["errors"]); !strings.Contains(errs, "older than the current version v1.9.0") {
		t.Fatalf("errors: %v", errs)
	}
}

func TestParseTargets(t *testing.T) {
	t.Parallel()
	got, err := parseTargets([]string{"@angular/core@20.3.0", "left-pad@1.3.0"})
	if err != nil || !reflect.DeepEqual(got, map[string]string{"@angular/core": "20.3.0", "left-pad": "1.3.0"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"left-pad", "@angular/core", "left-pad@", "@1.0.0", "--x@1"} {
		if _, err := parseTargets([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

const (
	holdTypescript = "aaaaaaaa-0000-4000-8000-000000000001"
	holdJsdom      = "aaaaaaaa-0000-4000-8000-000000000002"
	holdSQLAlchemy = "aaaaaaaa-0000-4000-8000-000000000003"
	holdCobra      = "aaaaaaaa-0000-4000-8000-000000000004"
)

// holdsAPI is the fake API with the dependency hold endpoints of repoID.
func holdsAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := newFakeAPI(t)
	hold := func(id, eco, name, below string, active bool, expires string) map[string]any {
		h := map[string]any{"id": id, "repository_id": repoID, "ecosystem": eco, "name": name, "below": nil, "reason": "reason of " + name,
			"expires_at": nil, "active": active, "created_by": "jane", "created_at": "2026-12-01T10:00:00Z", "updated_at": "2026-12-01T10:00:00Z",
			"current": nil, "latest": nil, "checked_at": nil}
		if below != "" {
			h["below"] = below
		}
		if expires != "" {
			h["expires_at"] = expires
		}
		return h
	}
	list := []map[string]any{
		hold(holdCobra, "go", "github.com/spf13/cobra", "v1.10", true, ""),
		hold(holdJsdom, "npm", "jsdom", "31", false, "2026-12-01T23:59:59Z"),
		hold(holdTypescript, "npm", "typescript", "7", true, "2099-01-31T23:59:59Z"),
		hold(holdSQLAlchemy, "pypi", "SQLAlchemy", "", true, ""),
	}
	list[2]["current"], list[2]["latest"] = "6.0.3", "7.0.1"
	f.extra = func(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/repositories/" + repoID:
			_, _ = w.Write([]byte(`{"id":"` + repoID + `","project_id":"` + projectID + `","provider_kind":"github","path":"acme/shop","url":"","default_branch":"main","languages":{},"created_at":"x"}`))
		case "GET /api/v1/repositories/" + repoID + "/dependency-holds":
			_ = json.NewEncoder(w).Encode(list)
		case "POST /api/v1/repositories/" + repoID + "/dependency-holds":
			out := hold("bbbbbbbb-0000-4000-8000-000000000009", body["ecosystem"].(string), body["name"].(string), "", true, "")
			out["below"], out["expires_at"], out["reason"] = body["below"], body["expires_at"], body["reason"]
			_ = json.NewEncoder(w).Encode(out)
		case "DELETE /api/v1/dependency-holds/" + holdSQLAlchemy:
			w.WriteHeader(http.StatusNoContent)
		default:
			return false
		}
		return true
	}
	return f
}

func TestDepsHold(t *testing.T) {
	clearCI(t)
	f := holdsAPI(t)
	path := "/api/v1/repositories/" + repoID + "/dependency-holds"

	stdout, stderr, err := execCLI(t, "deps", "hold", "npm:@angular/core", "--below", "20.2", "--until", "2099-01-31",
		"--reason", "upgraded with the design system", "--repo", "acme/shop")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	c := f.last("POST", path)
	if c == nil || c.Body["ecosystem"] != "npm" || c.Body["name"] != "@angular/core" || c.Body["below"] != "20.2" ||
		c.Body["expires_at"] != "2099-01-31T23:59:59Z" || c.Body["reason"] != "upgraded with the design system" {
		t.Fatalf("hold %+v", c)
	}
	if stdout != "Holding npm @angular/core below 20.2 in acme/shop until 2099-01-31: upgraded with the design system\n" {
		t.Fatalf("stdout %q", stdout)
	}

	// uv is pypi; below and expires_at are sent as null, so that a replaced hold loses them; only the
	// first colon separates the ecosystem.
	if _, stderr, err := execCLI(t, "deps", "hold", "uv:SQLAlchemy", "--reason", "1.4 API", "--repo", repoID, "--json"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	c = f.last("POST", path)
	if below, ok := c.Body["below"]; !ok || below != nil || c.Body["ecosystem"] != "pypi" || c.Body["name"] != "SQLAlchemy" {
		t.Fatalf("hold %+v", c.Body)
	}
	if exp, ok := c.Body["expires_at"]; !ok || exp != nil {
		t.Fatalf("expires_at %+v", c.Body)
	}
	if _, _, err := execCLI(t, "deps", "hold", "go:example.com/a:b", "--reason", "r", "--repo", "acme/shop"); err != nil {
		t.Fatal(err)
	}
	if c = f.last("POST", path); c.Body["ecosystem"] != "go" || c.Body["name"] != "example.com/a:b" {
		t.Fatalf("hold %+v", c.Body)
	}

	posts := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		n := 0
		for _, c := range f.calls {
			if c.Method == "POST" {
				n++
			}
		}
		return n
	}
	before := posts()
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"no reason", []string{"npm:typescript"}, "--reason is required"},
		{"no ecosystem", []string{"typescript", "--reason", "r"}, "want <ecosystem>:<name>"},
		{"empty name", []string{"npm:", "--reason", "r"}, "want <ecosystem>:<name>"},
		{"unknown ecosystem", []string{"maven:junit", "--reason", "r"}, `unknown ecosystem "maven"`},
		{"bad below", []string{"npm:typescript", "--reason", "r", "--below", "7.x"}, `--below "7.x"`},
		{"bad until", []string{"npm:typescript", "--reason", "r", "--until", "31.01.2099"}, "want YYYY-MM-DD"},
		{"past until", []string{"npm:typescript", "--reason", "r", "--until", "2020-01-01"}, "in the past"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := execCLI(t, append([]string{"deps", "hold", "--repo", "acme/shop"}, tt.args...)...)
			if exitCode(err) != ExitError || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d: %v", exitCode(err), err)
			}
		})
	}
	if posts() != before {
		t.Fatal("a refused hold reached the server")
	}
}

func TestDepsHoldsAndUnhold(t *testing.T) {
	clearCI(t)
	f := holdsAPI(t)

	stdout, stderr, err := execCLI(t, "deps", "holds", "--repo", "acme/shop")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "ECOSYSTEM") || strings.Contains(stdout, "jsdom") || strings.Contains(lines[0], "STATE") {
		t.Fatalf("active holds:\n%s", stdout)
	}
	if !regexp.MustCompile(`npm\s+typescript\s+7\s+6\.0\.3\s+7\.0\.1\s+2099-01-31\s+jane\s+reason of typescript`).MatchString(stdout) {
		t.Fatalf("typescript row:\n%s", stdout)
	}
	stdout, _, err = execCLI(t, "deps", "holds", "--repo", "acme/shop", "--all")
	if err != nil || !regexp.MustCompile(`npm\s+jsdom\s+31\s+-\s+-\s+2026-12-01\s+expired`).MatchString(stdout) {
		t.Fatalf("%v\n%s", err, stdout)
	}
	stdout, _, err = execCLI(t, "deps", "holds", "--repo", "acme/shop", "--json")
	var holds []map[string]any
	if err != nil || json.Unmarshal([]byte(stdout), &holds) != nil || len(holds) != 3 {
		t.Fatalf("%v\n%s", err, stdout)
	}

	// pypi names match however they are spelled; expired holds can be removed too.
	stdout, stderr, err = execCLI(t, "deps", "unhold", "pypi:sqlalchemy", "--repo", "acme/shop")
	if err != nil || stdout != "Removed the hold of pypi SQLAlchemy in acme/shop\n" {
		t.Fatalf("%v %q\n%s", err, stdout, stderr)
	}
	if f.last("DELETE", "/api/v1/dependency-holds/"+holdSQLAlchemy) == nil {
		t.Fatal("not deleted")
	}
	_, _, err = execCLI(t, "deps", "unhold", "npm:left-pad", "--repo", "acme/shop")
	if exitCode(err) != ExitNotFound || !strings.Contains(err.Error(), "no hold of npm:left-pad in acme/shop") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
}

func TestDepsHoldsRepositoryFromTheGitRemote(t *testing.T) {
	clearCI(t)
	holdsAPI(t)
	t.Chdir(remoteRepo(t, "git@github.com:acme/shop.git"))
	stdout, stderr, err := execCLI(t, "deps", "holds")
	if err != nil || !strings.Contains(stdout, "typescript") {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}

	t.Chdir(t.TempDir())
	_, _, err = execCLI(t, "deps", "holds")
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "no Git remote origin") || !strings.Contains(err.Error(), "--repo") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
}

func TestDepsUpdateAppliesServerHolds(t *testing.T) {
	clearCI(t)
	f := holdsAPI(t)
	root := remoteRepo(t, "https://github.com/acme/shop.git")
	writeFiles(t, root, map[string]string{"go.mod": goMod})
	runner := &fakeGoRunner{}

	got, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "go get github.com/spf13/cobra@v1.9.4") {
		t.Fatalf("not updated under the ceiling: %v", runner.calls)
	}
	if skipped := fmt.Sprint(got["skipped"]); !strings.Contains(skipped, "github.com/spf13/cobra v1.9.0: held below v1.10 (reason of github.com/spf13/cobra)") {
		t.Fatalf("skipped: %v", skipped)
	}
	if !strings.Contains(stderr, "Applying 1 dependency hold(s) of acme/shop") || strings.Contains(stderr, "not applied") {
		t.Fatalf("log: %s", stderr)
	}

	// --target wins over the hold of the same package.
	runner = &fakeGoRunner{}
	if _, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root, "--target", "github.com/spf13/cobra@v1.10.0"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "go get github.com/spf13/cobra@v1.10.0") {
		t.Fatalf("the target did not win: %v", runner.calls)
	}

	// --no-holds asks nothing.
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	runner = &fakeGoRunner{}
	if _, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", root, "--no-holds"); err != nil || strings.Contains(stderr, "not applied") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if len(f.calls) != 0 || !strings.Contains(strings.Join(runner.calls, "\n"), "go get github.com/spf13/cobra@v1.10.2") {
		t.Fatalf("requests %v, calls %v", f.calls, runner.calls)
	}

	// A root without a Git remote: one note, and the update goes on without holds.
	plain := t.TempDir()
	writeFiles(t, plain, map[string]string{"go.mod": goMod})
	runner = &fakeGoRunner{}
	if _, stderr, err := runDepsUpdate(t, runner, "--ecosystem", "go", "--root", plain); err != nil ||
		!strings.Contains(stderr, "! server holds not applied: no Git remote origin") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(strings.Join(runner.calls, "\n"), "go get github.com/spf13/cobra@v1.10.2") {
		t.Fatalf("calls %v", runner.calls)
	}

	// An unreachable server: one note, and the update goes on.
	t.Setenv("LEUCHTFEUER_URL", "http://127.0.0.1:9")
	if _, stderr, err := runDepsUpdate(t, &fakeGoRunner{}, "--ecosystem", "go", "--root", root); err != nil ||
		strings.Count(stderr, "server holds not applied: ") != 1 {
		t.Fatalf("%v\n%s", err, stderr)
	}
}
