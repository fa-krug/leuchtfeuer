package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/baseimage"
)

// ciServer is a fake Leuchtfeuer for the CI token: it records the bodies of the CI endpoints.
type ciServer struct {
	mu     sync.Mutex
	bodies map[string]map[string]any
	status map[string]int
	answer map[string]string
	srv    *httptest.Server
}

func newCIServer(t *testing.T) *ciServer {
	t.Helper()
	c := &ciServer{bodies: map[string]map[string]any{}, status: map[string]int{}, answer: map[string]string{
		"/api/v1/ci/vulnerabilities": `{"matches":3,"new":1,"events":["e-cve"]}`,
		"/api/v1/ci/dependencies":    `{"outdated":1,"held":0,"events":["e-deps"]}`,
		"/api/v1/ci/config":          `{"profile_version":"g3.p1","tools":{},"catalog_version":"2026.12.2","dependency_holds":[]}`,
		"/api/v1/ci/failures":        `{"diagnosis":[{"name":"lint","job":"lint","role":"own","cause":"own","detail":"ruff failed"}],"events":["e-fail"]}`,
		"/api/v1/ci/dast":            `{"scan_id":"s-dast","new_count":2,"events":["e-dast"]}`,
		"/api/v1/ci/pipeline-check": `{"state":"outdated","checked_at":"2026-12-13T06:00:00Z","catalog_version":"2026.12.2","ci_path":".gitlab-ci.yml",
			"differences":[{"job":"leuchtfeuer","kind":"image","tools":[],"expected":"a","actual":"b"}],"error":"","diff":"--- a\n+++ b\n",
			"events":[{"id":"e-std","type":"pipeline_standard","summary":"The CI file drifts","handoff":"Run leuchtfeuer prompt e-std","prompt":"# Bring it back"}],
			"kept":[],"carried":[],"replaced":[]}`,
	}}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer lfci_x" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(readBody(r))
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		c.mu.Lock()
		c.bodies[r.URL.Path] = m
		st, ok := c.status[r.URL.Path]
		ans := c.answer[r.URL.Path]
		c.mu.Unlock()
		if ok {
			w.WriteHeader(st)
		}
		_, _ = w.Write([]byte(ans))
	}))
	t.Cleanup(c.srv.Close)
	t.Setenv("LEUCHTFEUER_URL", c.srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfci_x")
	return c
}

// readBody undoes the CLI's gzip of CI uploads.
func readBody(r *http.Request) io.Reader {
	if r.Header.Get("Content-Encoding") == "gzip" {
		if zr, err := gzip.NewReader(r.Body); err == nil {
			return zr
		}
	}
	return r.Body
}

func (c *ciServer) body(path string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bodies[path]
}

// fakeRegistry answers npm package documents: left-pad has 1.3.0 (old enough) and 2.0.0 (too new).
func fakeRegistry(t *testing.T) {
	t.Helper()
	old := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	fresh := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/left-pad" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"dist-tags":{"latest":"2.0.0"},"time":{"1.0.0":"` + old + `","1.3.0":"` + old + `","2.0.0":"` + fresh + `"}}`))
	}))
	t.Cleanup(srv.Close)
	packageIndexes = map[string]string{"npm": srv.URL, "pypi": srv.URL, "go": srv.URL}
	t.Cleanup(func() { packageIndexes = nil })
}

func dailyRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		".leuchtfeuer/report.json":              `{"scan_id":"9f0c6b38-0000-4000-8000-000000000001","uploaded":true}`,
		".leuchtfeuer/reports/daily/grype.json": `{"matches":[{"vulnerability":{"id":"CVE-2026-1"}}]}`,
		"package.json":                          `{"dependencies":{"left-pad":"^1.0.0"}}`,
		"package-lock.json":                     `{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.0.0"}}}`,
		".gitlab-ci.yml":                        "include: []\n",
		".leuchtfeuer.yml":                      "version: 1\n",
	}
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestDaily(t *testing.T) {
	clearCI(t)
	t.Setenv("CI_COMMIT_SHA", strings.Repeat("a", 40))
	t.Setenv("CI_COMMIT_BRANCH", "main")
	t.Setenv("GITLAB_CI", "true")
	srv := newCIServer(t)
	fakeRegistry(t)
	dir := dailyRepo(t)
	stdout, stderr, err := execCLI(t, "daily", "--dir", dir, "--json")
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	v := srv.body("/api/v1/ci/vulnerabilities")
	if v["scan_id"] != "9f0c6b38-0000-4000-8000-000000000001" || v["grype"].(map[string]any)["matches"] == nil {
		t.Fatalf("vulnerabilities %v", v)
	}
	d := srv.body("/api/v1/ci/dependencies")
	pkgs := d["packages"].([]any)
	if len(pkgs) != 1 || d["branch"] != "main" || d["commit_sha"] != strings.Repeat("a", 40) {
		t.Fatalf("dependencies %v", d)
	}
	p := pkgs[0].(map[string]any)
	if p["ecosystem"] != "npm" || p["name"] != "left-pad" || p["current"] != "1.0.0" || p["latest"] != "1.3.0" || p["manifest"] != "package.json" {
		t.Fatalf("package %v", p)
	}
	var out struct {
		Checks []checkResult `json:"checks"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || len(out.Checks) != 5 {
		t.Fatalf("%v %s", err, stdout)
	}
	want := map[string]string{"vulnerabilities": "reported", "dependencies": "reported", "dast": "skipped", "pipeline": "reported", "branches": "skipped"}
	for _, c := range out.Checks {
		if want[c.Check] != c.Status {
			t.Errorf("%s: %s (%s)", c.Check, c.Status, c.Message)
		}
	}
	if out.Checks[0].Events[0] != "e-cve" {
		t.Fatalf("events %v", out.Checks[0].Events)
	}
	// The pipeline standard: the committed CI file and .leuchtfeuer.yml with the detected languages.
	pc := srv.body("/api/v1/ci/pipeline-check")
	if pc["system"] != "gitlab" || pc["ci_path"] != ".gitlab-ci.yml" || pc["ci_content"] != "include: []\n" || pc["config_content"] != "version: 1\n" {
		t.Fatalf("pipeline check %v", pc)
	}
	if langs, _ := pc["languages"].([]any); len(langs) == 0 {
		t.Fatalf("languages %v", pc["languages"])
	}
	if c := out.Checks[3]; c.Events[0] != "e-std" || c.Count != 1 || !strings.Contains(c.Message, ".gitlab-ci.yml is outdated (1 difference(s)") {
		t.Fatalf("pipeline %+v", c)
	}

	// Without the CI file the server learns that it is missing.
	_ = os.Remove(filepath.Join(dir, ".gitlab-ci.yml"))
	if _, stderr, err := execCLI(t, "daily", "--dir", dir, "--skip", "vulnerabilities,dependencies,dast,branches"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if pc := srv.body("/api/v1/ci/pipeline-check"); pc["ci_content"] != nil {
		t.Fatalf("missing file: %v", pc)
	}
}

func TestDailyDependencyHolds(t *testing.T) {
	clearCI(t)
	srv := newCIServer(t)
	fakeRegistry(t)
	dir := dailyRepo(t)
	only := []string{"daily", "--dir", dir, "--skip", "vulnerabilities,dast,pipeline,branches"}

	// left-pad is held below 1.3: nothing under the ceiling is newer than 1.0.0, so it is held only
	// (with the newest release past the cooldown).
	srv.answer["/api/v1/ci/config"] = `{"profile_version":"g3.p1","tools":{},"catalog_version":"x",
		"dependency_holds":[{"ecosystem":"npm","name":"left-pad","below":"1.3","reason":"r","expires_at":null}]}`
	srv.answer["/api/v1/ci/dependencies"] = `{"outdated":0,"held":1,"events":[]}`
	_, stderr, err := execCLI(t, only...)
	if err != nil || !strings.Contains(stderr, "✓ dependencies: 0 of 1 direct dependencies outdated, 1 held") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	d := srv.body("/api/v1/ci/dependencies")
	held, _ := d["held"].([]any)
	if pkgs, _ := d["packages"].([]any); pkgs == nil || len(pkgs) != 0 || len(held) != 1 {
		t.Fatalf("dependencies %v", d)
	}
	if h := held[0].(map[string]any); h["name"] != "left-pad" || h["current"] != "1.0.0" || h["latest"] != "1.3.0" || h["manifest"] != "package.json" {
		t.Fatalf("held %v", h)
	}

	// Holds that cannot be read: a warning, and the check goes on without them (the server applies
	// them itself); an empty held list is sent as [].
	srv.status["/api/v1/ci/config"] = http.StatusForbidden
	srv.answer["/api/v1/ci/config"] = `{"detail":"no","code":"forbidden"}`
	srv.answer["/api/v1/ci/dependencies"] = `{"outdated":1,"events":["e-deps"]}`
	_, stderr, err = execCLI(t, only...)
	if err != nil || !strings.Contains(stderr, "! dependency holds unknown") || !strings.Contains(stderr, "✓ dependencies: 1 of 1 direct dependencies outdated\n") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	d = srv.body("/api/v1/ci/dependencies")
	if held, ok := d["held"].([]any); !ok || len(held) != 0 || len(d["packages"].([]any)) != 1 {
		t.Fatalf("dependencies %v", d)
	}
}

func TestDailyFailuresAndSkips(t *testing.T) {
	clearCI(t)
	srv := newCIServer(t)
	fakeRegistry(t)
	dir := dailyRepo(t)

	// A scan without SBOM is a skip, not a failure; a server error is a failure (exit 2).
	srv.status["/api/v1/ci/vulnerabilities"] = http.StatusConflict
	srv.answer["/api/v1/ci/vulnerabilities"] = `{"detail":"This scan has no SBOM.","code":"no_sbom"}`
	srv.status["/api/v1/ci/dependencies"] = http.StatusUnprocessableEntity
	srv.answer["/api/v1/ci/dependencies"] = `{"detail":[{"loc":["body","packages",0,"latest"],"msg":"Field required"}],"code":"invalid"}`
	_, stderr, err := execCLI(t, "daily", "--dir", dir)
	if exitCode(err) != ExitError || !strings.Contains(stderr, "– vulnerabilities: the scan carries no SBOM") || !strings.Contains(stderr, "packages.0.latest: Field required") ||
		!strings.Contains(stderr, "– pipeline: runs in GitHub Actions or GitLab CI") {
		t.Fatalf("exit %d\n%s", exitCode(err), stderr)
	}

	// --skip and a missing report.json.
	_ = os.Remove(filepath.Join(dir, ".leuchtfeuer", "report.json"))
	_, stderr, err = execCLI(t, "daily", "--dir", dir, "--skip", "dependencies,dast")
	if err != nil || !strings.Contains(stderr, "no uploaded scan") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if _, _, err := execCLI(t, "daily", "--dir", dir, "--skip", "nope"); exitCode(err) != ExitError {
		t.Fatal("an unknown check must fail")
	}
	t.Setenv("LEUCHTFEUER_TOKEN", "")
	if _, _, err := execCLI(t, "daily", "--dir", dir); exitCode(err) != ExitError || !strings.Contains(err.Error(), "CI token") {
		t.Fatalf("%v", err)
	}
}

// TestDailyBranches reports the remote's branches; without a complete list nothing is sent.
func TestDailyBranches(t *testing.T) {
	clearCI(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	remote := t.TempDir()
	git(remote, "init", "-q", "--bare", "-b", "main")
	dir := dailyRepo(t)
	git(dir, "init", "-q", "-b", "main")
	git(dir, "remote", "add", "origin", remote)
	git(dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "x")
	git(dir, "push", "-q", "origin", "main", "main:feature/cart")
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_COMMIT_SHA", strings.Repeat("a", 40))
	t.Setenv("CI_COMMIT_BRANCH", "main")
	t.Setenv("CI_DEFAULT_BRANCH", "main")
	srv := newCIServer(t)
	srv.answer["/api/v1/ci/branches"] = `{"closed":2}`
	only := []string{"--skip", "vulnerabilities,dependencies,dast,pipeline"}
	_, stderr, err := execCLI(t, append([]string{"daily", "--dir", dir}, only...)...)
	if err != nil || !strings.Contains(stderr, "✓ branches: 2 branch(es) live; 2 finding(s) of ended branches closed") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if b := srv.body("/api/v1/ci/branches"); fmt.Sprint(b["branches"]) != "[feature/cart main]" {
		t.Fatalf("branches %v", b)
	}

	// A list without the default branch is not complete: nothing is sent.
	t.Setenv("CI_DEFAULT_BRANCH", "trunk")
	srv.mu.Lock()
	srv.bodies = map[string]map[string]any{}
	srv.mu.Unlock()
	_, stderr, err = execCLI(t, append([]string{"daily", "--dir", dir}, only...)...)
	if err != nil || !strings.Contains(stderr, "– branches: the remote's list lacks the default branch trunk") || srv.body("/api/v1/ci/branches") != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	// An unreachable remote is a skip with the reason.
	git(dir, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "gone"))
	if _, stderr, err = execCLI(t, append([]string{"daily", "--dir", dir}, only...)...); err != nil || !strings.Contains(stderr, "– branches: the remote's branches are unknown") {
		t.Fatalf("%v\n%s", err, stderr)
	}
}

// fakeImageRegistry is an anonymous OCI registry (no token flow) with the tags of library/python
// and mirror/library/python; the base-image check is pointed at it.
func fakeImageRegistry(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/library/python/tags/list", "/v2/mirror/library/python/tags/list":
			_, _ = w.Write([]byte(`{"tags":["3.12.7-slim","3.12.9-slim","3.13.1-slim","3.12.10"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	imageRegistries = &baseimage.Registries{HTTP: srv.Client(), Credentials: map[string]baseimage.Credentials{}}
	t.Cleanup(func() { imageRegistries = nil })
	return strings.TrimPrefix(srv.URL, "https://")
}

func TestDailyBaseImages(t *testing.T) {
	clearCI(t)
	t.Setenv(EnvImageMirror, "")
	srv := newCIServer(t)
	fakeRegistry(t)
	host := fakeImageRegistry(t)
	dir := dailyRepo(t)
	dockerfile := "FROM " + host + "/library/python:3.12.7-slim AS build\nFROM build\nFROM node:24-alpine\n"
	if err := os.WriteFile(filepath.Join(dir, "app.Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatal(err)
	}
	only := []string{"daily", "--dir", dir, "--skip", "vulnerabilities,dast,pipeline,branches"}
	srv.answer["/api/v1/ci/dependencies"] = `{"outdated":2,"held":0,"events":[]}`
	_, stderr, err := execCLI(t, only...)
	if err != nil || !strings.Contains(stderr, "✓ dependencies: 1 of 1 direct dependencies outdated, 1 of 1 base images") {
		t.Fatalf("%v\n%s", err, stderr)
	}
	pkgs := srv.body("/api/v1/ci/dependencies")["packages"].([]any)
	if len(pkgs) != 2 {
		t.Fatalf("packages %v", pkgs)
	}
	img := pkgs[1].(map[string]any)
	if img["ecosystem"] != "docker" || img["name"] != host+"/library/python" || img["current"] != "3.12.7-slim" ||
		img["latest"] != "3.12.9-slim" || img["manifest"] != "app.Dockerfile" {
		t.Fatalf("image %v", img)
	}

	// Through the mirror the server names (python on Docker Hub → <mirror>/library/python); the
	// environment's mirror wins over it.
	if err := os.WriteFile(filepath.Join(dir, "app.Dockerfile"), []byte("FROM python:3.12.7-slim\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.answer["/api/v1/ci/config"] = `{"profile_version":"g3.p1","tools":{},"catalog_version":"x","dependency_holds":[],"image_mirror":"` + host + `"}`
	if _, stderr, err := execCLI(t, only...); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	pkgs = srv.body("/api/v1/ci/dependencies")["packages"].([]any)
	if len(pkgs) != 2 || pkgs[1].(map[string]any)["name"] != "python" || pkgs[1].(map[string]any)["latest"] != "3.12.9-slim" {
		t.Fatalf("mirror: %v", pkgs)
	}
	t.Setenv(EnvImageMirror, host+"/mirror")
	srv.answer["/api/v1/ci/config"] = `{"profile_version":"g3.p1","tools":{},"catalog_version":"x","dependency_holds":[],"image_mirror":"unused.invalid"}`
	if _, stderr, err := execCLI(t, only...); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if pkgs = srv.body("/api/v1/ci/dependencies")["packages"].([]any); len(pkgs) != 2 {
		t.Fatalf("environment mirror: %v", pkgs)
	}
}

func TestRegistryCredentials(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	got := registryCredentials(env(map[string]string{
		"CI_REGISTRY": "Registry.Example.com:5050", "CI_REGISTRY_USER": "gitlab-ci-token", "CI_REGISTRY_PASSWORD": "pw",
		"GITHUB_TOKEN": "gh", "GITHUB_ACTOR": "octo",
	}))
	want := map[string]baseimage.Credentials{
		"registry.example.com:5050": {Username: "gitlab-ci-token", Password: "pw"},
		"ghcr.io":                   {Username: "octo", Password: "gh"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%v", got)
	}
	got = registryCredentials(env(map[string]string{"CI_REGISTRY": "registry.gitlab.com", "CI_JOB_TOKEN": "jt"}))
	if c := got["registry.gitlab.com"]; c.Username != "gitlab-ci-token" || c.Password != "jt" || len(got) != 1 {
		t.Fatalf("%v", got)
	}
	if got = registryCredentials(env(map[string]string{})); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}
