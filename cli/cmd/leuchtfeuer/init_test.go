package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
)

func apiFile(p string) api.File { return api.File{Path: p, Content: "x"} }

func remoteRepo(t *testing.T, remote string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"remote", "add", "origin", remote}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644)
	return dir
}

type ranCmd struct {
	bin   string
	args  []string
	stdin string
}

type fakeRunner struct {
	mu        sync.Mutex
	ran       []ranCmd
	installed map[string]bool
}

func (f *fakeRunner) deps(env map[string]string) *initDeps {
	return &initDeps{
		lookPath: func(name string) (string, error) {
			if f.installed[name] {
				return "/usr/bin/" + name, nil
			}
			return "", exec.ErrNotFound
		},
		run: func(_ context.Context, bin string, args []string, stdin string) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.ran = append(f.ran, ranCmd{bin, args, stdin})
			return "", nil
		},
		http: http.DefaultClient,
		env:  func(k string) string { return env[k] },
	}
}

func runInit(t *testing.T, o *initOpts, deps *initDeps) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	g := &globalOpts{stdout: &out, stderr: &errb}
	err := initRepo(context.Background(), g, o, deps)
	return out.String(), errb.String(), err
}

func TestInitGitHub(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	var pipelineReq map[string]any
	f.extra = func(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/repositories/" + repoID + "/pipeline":
			pipelineReq = body
			_ = json.NewEncoder(w).Encode(map[string]any{
				"files":    []map[string]string{{"path": ".github/workflows/leuchtfeuer.yml", "content": "name: Leuchtfeuer\n"}},
				"warnings": []string{"no test job found"},
				"config":   "version: 1\n",
			})
			return true
		case "POST /api/v1/repositories/" + repoID + "/ci-tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"t9","kind":"ci","name":"CI","prefix":"lfci_ab","scopes":[],"created_at":"x","token":"lfci_fresh_value"}`))
			return true
		}
		return false
	}
	dir := remoteRepo(t, "git@github.com:acme/shop.git")
	fr := &fakeRunner{installed: map[string]bool{"gh": true}}
	stdout, stderr, err := runInit(t, &initOpts{dir: dir, remote: "origin", services: []string{"shop/*"}}, fr.deps(nil))
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if pipelineReq["ci"] != "github" || pipelineReq["current"] != nil || pipelineReq["config"] != nil {
		t.Fatalf("pipeline request %v", pipelineReq)
	}
	if stack, _ := pipelineReq["stack"].(map[string]any); stack["languages"].(map[string]any)["go"] == nil {
		t.Fatalf("stack %v", pipelineReq["stack"])
	}
	if c := f.last("PATCH", "/api/v1/projects/"+projectID); c == nil || c.Body["services"].([]any)[0] != "shop/*" {
		t.Fatalf("services not set: %+v", c)
	}
	// The registered repository is found by its provider path; its project is kept.
	if c := f.last("GET", "/api/v1/repositories"); c == nil || c.Query != "path=acme%2Fshop&provider=github" {
		t.Fatalf("lookup: %+v", c)
	}
	if f.last("GET", "/api/v1/projects") != nil || f.last("POST", "/api/v1/projects/"+projectID+"/repositories") != nil {
		t.Fatal("a registered repository needs no project lookup and no new registration")
	}
	for _, p := range []string{".github/workflows/leuchtfeuer.yml", ".leuchtfeuer.yml"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Errorf("%s not written", p)
		}
	}
	if len(fr.ran) != 2 {
		t.Fatalf("ran %+v", fr.ran)
	}
	secret, variable := fr.ran[0], fr.ran[1]
	if strings.Join(secret.args, " ") != "secret set LEUCHTFEUER_TOKEN --repo acme/shop" || secret.stdin != "lfci_fresh_value" {
		t.Fatalf("gh secret: %+v", secret)
	}
	if strings.Join(variable.args, " ") != "variable set LEUCHTFEUER_URL --body "+f.srv.URL+" --repo acme/shop" {
		t.Fatalf("gh variable: %+v", variable)
	}
	for _, c := range fr.ran {
		for _, a := range c.args {
			if strings.Contains(a, "lfci_fresh_value") {
				t.Fatal("the token must not be an argument")
			}
		}
	}
	for _, want := range []string{"stored as LEUCHTFEUER_TOKEN with gh", "git add .github/workflows/leuchtfeuer.yml .leuchtfeuer.yml", "no test job found", "never does",
		"created  .github/workflows/leuchtfeuer.yml"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout+stderr, "lfci_fresh_value") {
		t.Errorf("a stored token must not be printed:\n%s", stdout)
	}
	// Never commits.
	cmd := exec.Command("git", "status", "--porcelain")
	cmd.Dir = dir
	if out, _ := cmd.Output(); !strings.Contains(string(out), "?? .github/") {
		t.Fatalf("git status: %s", out)
	}

	// A second run: the CI file goes to the server as current; a changed .leuchtfeuer.yml is kept.
	_ = os.WriteFile(filepath.Join(dir, ".leuchtfeuer.yml"), []byte("version: 1\n# mine\n"), 0o644)
	stdout, _, err = runInit(t, &initOpts{dir: dir, remote: "origin", noToken: true}, fr.deps(nil))
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := pipelineReq["current"].(map[string]any)
	if cur["path"] != ".github/workflows/leuchtfeuer.yml" || cur["content"] != "name: Leuchtfeuer\n" {
		t.Fatalf("current %v", pipelineReq["current"])
	}
	// The repository's .leuchtfeuer.yml goes along (its dast.target adds the DAST job).
	if pipelineReq["config"] != "version: 1\n# mine\n" {
		t.Fatalf("config %v", pipelineReq["config"])
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".leuchtfeuer.yml")); !strings.Contains(string(b), "# mine") || !strings.Contains(stdout, "kept       .leuchtfeuer.yml") ||
		!strings.Contains(stdout, "no generated header") {
		t.Fatalf("own config overwritten:\n%s\n%s", b, stdout)
	}
}

// TestInitOtherProject registers a clone that is known in one project in the project --project
// names.
func TestInitOtherProject(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	const otherID = "99999999-9999-9999-9999-999999999999"
	f.extra = func(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/projects":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + otherID + `","name":"` + body["name"].(string) + `","owner":"","description":"","created_at":"x"}`))
			return true
		case "POST /api/v1/projects/" + otherID + "/repositories":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"r2","project_id":"` + otherID + `","provider_kind":"github","path":"acme/shop","url":"x","default_branch":"main","languages":{},"created_at":"x"}`))
			return true
		case "POST /api/v1/repositories/r2/pipeline":
			_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]string{{"path": ".github/workflows/leuchtfeuer.yml", "content": "name: Leuchtfeuer\n"}}, "config": "version: 1\n"})
			return true
		}
		return false
	}
	dir := remoteRepo(t, "https://github.com/acme/shop.git")
	fr := &fakeRunner{installed: map[string]bool{}}
	_, stderr, err := runInit(t, &initOpts{dir: dir, remote: "origin", project: "shop-staging", noToken: true}, fr.deps(nil))
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if c := f.last("POST", "/api/v1/projects"); c == nil || c.Body["name"] != "shop-staging" {
		t.Fatalf("project: %+v", c)
	}
	if c := f.last("POST", "/api/v1/projects/"+otherID+"/repositories"); c == nil || c.Body["path"] != "acme/shop" {
		t.Fatalf("repository: %+v", c)
	}
	if !strings.Contains(stderr, "registered in another project too") {
		t.Fatalf("stderr:\n%s", stderr)
	}
}

func TestInitGitLab(t *testing.T) {
	clearCI(t)
	var mu sync.Mutex
	var gitlabCalls []string
	var scheduleBody, variableBody map[string]any
	gitlab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gitlabCalls = append(gitlabCalls, r.Method+" "+r.URL.RawPath)
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v4/projects/group/sub/app/pipeline_schedules":
			_, _ = w.Write([]byte(`[{"id":1,"description":"nightly build"}]`))
		case r.Method == "POST" && r.URL.Path == "/api/v4/projects/group/sub/app/pipeline_schedules":
			_ = json.NewDecoder(r.Body).Decode(&scheduleBody)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":7}`))
		case r.Method == "POST" && r.URL.Path == "/api/v4/projects/group/sub/app/pipeline_schedules/7/variables":
			_ = json.NewDecoder(r.Body).Decode(&variableBody)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gitlab.Close()

	f := newFakeAPI(t)
	var repoBody, pipelineReq map[string]any
	f.extra = func(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/projects":
			_, _ = w.Write([]byte(`[]`))
			return true
		case "GET /api/v1/projects/" + projectID + "/repositories":
			_, _ = w.Write([]byte(`[]`))
			return true
		case "POST /api/v1/projects/" + projectID + "/repositories":
			repoBody = body
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + repoID + `","project_id":"` + projectID + `","provider_kind":"gitlab","path":"group/sub/app","url":"x","default_branch":"main","languages":{},"created_at":"x"}`))
			return true
		case "POST /api/v1/repositories/" + repoID + "/pipeline":
			pipelineReq = body
			_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]string{{"path": ".gitlab-ci.yml", "content": "stages: [test, leuchtfeuer]\n"}}, "config": "version: 1\n"})
			return true
		case "POST /api/v1/repositories/" + repoID + "/ci-tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"t9","kind":"ci","name":"CI","prefix":"lfci_ab","scopes":[],"created_at":"x","token":"lfci_fresh_value"}`))
			return true
		}
		return false
	}
	dir := remoteRepo(t, gitlab.URL+"/group/sub/app.git")
	_ = os.WriteFile(filepath.Join(dir, ".gitlab-ci.yml"), []byte("stages: [test]\n"), 0o644)
	fr := &fakeRunner{installed: map[string]bool{}}
	stdout, stderr, err := runInit(t, &initOpts{dir: dir, remote: "origin"}, fr.deps(map[string]string{"GITLAB_TOKEN": "glpat-test"}))
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if c := f.last("POST", "/api/v1/projects"); c == nil || c.Body["name"] != "app" {
		t.Fatalf("project not created: %+v", c)
	}
	if repoBody["path"] != "group/sub/app" || repoBody["provider"] != "gitlab" || repoBody["default_branch"] != "main" || repoBody["url"] != gitlab.URL+"/group/sub/app" {
		t.Fatalf("repository %v", repoBody)
	}
	if cur, _ := pipelineReq["current"].(map[string]any); pipelineReq["ci"] != "gitlab" || cur["content"] != "stages: [test]\n" {
		t.Fatalf("pipeline %v", pipelineReq)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, ".gitlab-ci.yml")); string(b) != "stages: [test, leuchtfeuer]\n" {
		t.Fatalf("the merged CI file must replace the old one: %s", b)
	}
	if len(fr.ran) != 0 || !strings.Contains(stdout, "glab variable set LEUCHTFEUER_TOKEN --masked --repo "+gitlab.URL+"/group/sub/app") {
		t.Fatalf("without glab the commands are printed:\n%s", stdout)
	}
	if !strings.Contains(stdout, "shown once") || !strings.Contains(stdout, "lfci_fresh_value") {
		t.Fatalf("without glab the token is printed once:\n%s", stdout)
	}
	if scheduleBody["cron"] != "12 5 * * *" || scheduleBody["ref"] != "main" || scheduleBody["description"] != scheduleName || scheduleBody["cron_timezone"] != "UTC" {
		t.Fatalf("schedule %v", scheduleBody)
	}
	if variableBody["key"] != "LEUCHTFEUER_TRIGGER" || variableBody["value"] != "schedule" {
		t.Fatalf("variable %v", variableBody)
	}
}

func TestInitConflict(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		if r.URL.Path == "/api/v1/repositories/"+repoID+"/pipeline" {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"detail":".gitlab-ci.yml is not a YAML mapping","code":"ci_file_invalid"}`))
			return true
		}
		return false
	}
	dir := remoteRepo(t, "https://github.com/acme/shop.git")
	_, _, err := runInit(t, &initOpts{dir: dir, remote: "origin", noToken: true}, (&fakeRunner{}).deps(nil))
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "not a YAML mapping") {
		t.Fatalf("%v", err)
	}
}

func TestParseRemote(t *testing.T) {
	tests := []struct {
		raw, host, path, web string
	}{
		{"git@github.com:acme/shop.git", "github.com", "acme/shop", "https://github.com/acme/shop"},
		{"https://oauth2:glpat-x@gitlab.example.com/group/sub/app.git", "gitlab.example.com", "group/sub/app", "https://gitlab.example.com/group/sub/app"},
		{"ssh://git@gitlab.example.com:2222/group/app.git", "gitlab.example.com", "group/app", "https://gitlab.example.com/group/app"},
		{"https://gitlab.example.com:8443/group/app", "gitlab.example.com", "group/app", "https://gitlab.example.com:8443/group/app"},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			r, err := parseRemote(tt.raw)
			if err != nil || r.Host != tt.host || r.Path != tt.path || r.WebURL != tt.web {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
	for _, bad := range []string{"/srv/git/repo.git", "https://host/../x"} {
		if _, err := parseRemote(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestRepoFromFlag(t *testing.T) {
	tests := []struct {
		name, raw, provider, host, path, web, err string
	}{
		{name: "path", raw: "/acme/shop/", path: "acme/shop"},
		{name: "subgroups", raw: "group/sub/app", path: "group/sub/app"},
		{name: "github page", raw: "https://github.com/acme/shop/tree/main/src", host: "github.com", path: "acme/shop", web: "https://github.com/acme/shop"},
		{name: "github clone", raw: "git@github.com:acme/shop.git", host: "github.com", path: "acme/shop", web: "https://github.com/acme/shop"},
		{name: "gitlab page", raw: "https://gitlab.com/group/sub/app/-/merge_requests/3", host: "gitlab.com", path: "group/sub/app", web: "https://gitlab.com/group/sub/app"},
		{name: "self-hosted gitlab with port", raw: "https://oauth2:glpat-x@git.example.com:8443/group/sub/app.git", host: "git.example.com", path: "group/sub/app", web: "https://git.example.com:8443/group/sub/app"},
		{name: "self-hosted github", raw: "https://ghe.example.com/acme/shop/pulls", provider: "github", host: "ghe.example.com", path: "acme/shop", web: "https://ghe.example.com/acme/shop"},
		{name: "self-hosted, provider unknown", raw: "https://git.example.com/group/sub/app", host: "git.example.com", path: "group/sub/app", web: "https://git.example.com/group/sub/app"},
		{name: "ssh", raw: "ssh://git@gitlab.example.com:2222/group/app.git", host: "gitlab.example.com", path: "group/app", web: "https://gitlab.example.com/group/app"},
		{name: "no repository", raw: "https://gitlab.com/-/profile", err: "names no repository"},
		{name: "not a path", raw: "acme shop", err: "give the repository's path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := repoFromFlag(tt.raw, tt.provider)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("%+v %v", r, err)
				}
				return
			}
			if err != nil || r.Host != tt.host || r.Path != tt.path || r.WebURL != tt.web {
				t.Fatalf("%+v %v", r, err)
			}
			if strings.Contains(r.WebURL, "glpat") {
				t.Fatalf("credentials kept: %s", r.WebURL)
			}
		})
	}
}

// TestInitRepoFlagTakesAURL: a pasted URL as --repo is looked up (and registered) by its path.
func TestInitRepoFlagTakesAURL(t *testing.T) {
	dir := remoteRepo(t, "git@gitlab.example.com:group/other.git")
	info, err := repositoryFromGit(context.Background(), dir, &initOpts{remote: "origin", repoPath: "https://github.com/acme/shop/tree/main"})
	if err != nil || info.Path != "acme/shop" || info.Provider != "github" || info.WebURL != "https://github.com/acme/shop" {
		t.Fatalf("%+v %v", info, err)
	}
}

func TestWriteGeneratedStaysInside(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"../evil", "/etc/passwd", ".git/hooks/pre-commit", ""} {
		if _, err := writeGenerated(root, apiFile(p), true); err == nil {
			t.Errorf("%q must be refused", p)
		}
	}
	state, err := writeGenerated(root, apiFile(".githooks/pre-commit"), false)
	if err != nil || state != "written" {
		t.Fatal(state, err)
	}
	if st, _ := os.Stat(filepath.Join(root, ".githooks", "pre-commit")); st.Mode().Perm()&0o100 == 0 {
		t.Fatal("hooks must be executable")
	}
}

func TestStoreTokenFailureFallsBack(t *testing.T) {
	fr := &fakeRunner{installed: map[string]bool{"gh": true}}
	deps := fr.deps(nil)
	deps.run = func(context.Context, string, []string, string) (string, error) {
		return "HTTP 403", errors.New("exit 1")
	}
	sum := &initSummary{}
	var errb bytes.Buffer
	storeToken(context.Background(), &globalOpts{stdout: &bytes.Buffer{}, stderr: &errb}, deps, &repoInfo{Provider: "github", Host: "github.example.com", Path: "acme/shop"}, "https://lf", "lfci_x", false, sum)
	if !strings.HasPrefix(sum.TokenStore, "manual") || len(sum.Commands) != 2 || !strings.Contains(sum.Commands[0], "--repo github.example.com/acme/shop") {
		t.Fatalf("%+v", sum)
	}
}

const generatedConfig = generatedConfigHeader + `.
# Policy (gates, thresholds, severity) is managed on the Leuchtfeuer server, not here.
version: 1
tools:
  gitleaks:
    enabled: true
  ruff:
    enabled: true
paths:
  exclude:
    - "**/node_modules/**"
ignore: []
secrets:
  full_history: false
`

// TestInitUpdatesOwnFiles: a second init updates Leuchtfeuer's own files without --force (an
// outdated hook, a .leuchtfeuer.yml with only generated settings), keeps the team's files and
// says why, and adds the generated files to .prettierignore once.
func TestInitUpdatesOwnFiles(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	newHook := "#!/bin/sh\n# leuchtfeuer-hook v1 (committed): generated by Leuchtfeuer.\necho new\n"
	newConfig := strings.Replace(generatedConfig, "  ruff:\n    enabled: true\n", "  ruff:\n    enabled: true\n  semgrep:\n    enabled: false\n", 1)
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		if r.Method+" "+r.URL.Path != "POST /api/v1/repositories/"+repoID+"/pipeline" {
			return false
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"files": []map[string]string{
				{"path": ".github/workflows/leuchtfeuer.yml", "content": "name: Leuchtfeuer\n"},
				{"path": ".githooks/pre-commit", "content": newHook},
			},
			"config": newConfig,
		})
		return true
	}
	dir := remoteRepo(t, "git@github.com:acme/shop.git")
	write := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(dir, p))
		return string(b)
	}
	write(".githooks/pre-commit", "#!/bin/sh\n# leuchtfeuer-hook v1 (committed): generated by Leuchtfeuer.\necho old\n")
	write(".leuchtfeuer.yml", generatedConfig+"# a comment of mine\n")
	write(".prettierignore", "node_modules")
	write("package.json", `{"scripts":{"format:check":"prettier --check ."}}`)
	o := &initOpts{dir: dir, remote: "origin", noToken: true}

	stdout, stderr, err := runInit(t, o, (&fakeRunner{}).deps(nil))
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if read(".githooks/pre-commit") != newHook || read(".leuchtfeuer.yml") != newConfig {
		t.Fatalf("own files not updated:\n%s", stdout)
	}
	if got := read(".prettierignore"); got != "node_modules\n\n"+prettierMarker+"\n.github/workflows/leuchtfeuer.yml\n.leuchtfeuer.yml\n" {
		t.Fatalf(".prettierignore:\n%s", got)
	}
	for _, want := range []string{"updated  .githooks/pre-commit", "regenerated from the current template", "updated  .leuchtfeuer.yml", "only generated settings changed",
		"updated  .prettierignore", "git add .github/workflows/leuchtfeuer.yml .githooks/pre-commit .leuchtfeuer.yml .prettierignore", "sh .githooks/pre-commit install"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}

	// Again: nothing changes, .prettierignore gets nothing twice.
	if stdout, _, err = runInit(t, o, (&fakeRunner{}).deps(nil)); err != nil {
		t.Fatal(err)
	}
	if strings.Count(read(".prettierignore"), prettierMarker) != 1 || !strings.Contains(stdout, "nothing to commit") {
		t.Fatalf("second run:\n%s\n%s", read(".prettierignore"), stdout)
	}

	// The team's settings and a foreign hook stay; init names the settings.
	write(".githooks/pre-commit", "#!/bin/sh\nnpx lint-staged\n")
	write(".leuchtfeuer.yml", generatedConfig+"dast:\n  target: https://staging.example\n")
	if stdout, _, err = runInit(t, o, (&fakeRunner{}).deps(nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(".githooks/pre-commit"), "lint-staged") || !strings.Contains(read(".leuchtfeuer.yml"), "staging.example") {
		t.Fatal("the team's files were overwritten")
	}
	for _, want := range []string{"kept       .githooks/pre-commit", "because it was not generated by Leuchtfeuer", "because it has your settings dast.target (--force overwrites)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}

	// --force overwrites them.
	o.force = true
	if _, _, err = runInit(t, o, (&fakeRunner{}).deps(nil)); err != nil {
		t.Fatal(err)
	}
	if read(".githooks/pre-commit") != newHook || read(".leuchtfeuer.yml") != newConfig {
		t.Fatal("--force must overwrite")
	}
}

// generatedSkill is an agent skill as init writes it: the generated-by line in the frontmatter.
const generatedSkill = "---\nname: leuchtfeuer\ndescription: How Leuchtfeuer works.\nmetadata:\n  generated-by: leuchtfeuer init\n---\n\n# Leuchtfeuer\n\nRun leuchtfeuer status.\n"

// TestInitAgentSkill: init writes the agent skill at both paths, updates it while its frontmatter
// has the generated-by line, keeps the team's own version (--force overwrites it) and lets
// Prettier skip it.
func TestInitAgentSkill(t *testing.T) {
	newSkill := strings.Replace(generatedSkill, "Run leuchtfeuer status.", "Run leuchtfeuer status, then leuchtfeuer inbox.", 1)
	ownSkill := "---\nname: leuchtfeuer\ndescription: Our notes.\n---\n\n# Our notes\n"
	bodyMarker := "---\nname: leuchtfeuer\n---\n\nmetadata:\n  generated-by: leuchtfeuer init\n"
	tests := []struct {
		name      string
		existing  string // "" means no file yet
		force     bool
		action    string
		detail    string
		want      string // the file afterwards
		committed bool
		ignored   bool // listed in .prettierignore afterwards
	}{
		{name: "new file", action: fileCreated, detail: "lines", want: newSkill, committed: true, ignored: true},
		{name: "identical file", existing: newSkill, action: fileUnchanged, want: newSkill, ignored: true},
		{name: "older generated file", existing: generatedSkill, action: fileUpdated, detail: "it has the generated-by line, +1 -1 lines", want: newSkill, committed: true, ignored: true},
		{name: "own version", existing: ownSkill, action: fileKept, detail: "it is your own version: it has no generated-by line", want: ownSkill},
		{name: "marker only in the body", existing: bodyMarker, action: fileKept, detail: "it has no generated-by line", want: bodyMarker},
		{name: "own version with --force", existing: ownSkill, force: true, action: fileUpdated, detail: "--force", want: newSkill, committed: true, ignored: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearCI(t)
			f := newFakeAPI(t)
			f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
				if r.Method+" "+r.URL.Path != "POST /api/v1/repositories/"+repoID+"/pipeline" {
					return false
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]string{
					{"path": githubCIFile, "content": "name: Leuchtfeuer\n"},
					{"path": claudeSkillFile, "content": newSkill},
					{"path": agentsSkillFile, "content": newSkill},
				}})
				return true
			}
			dir := remoteRepo(t, "git@github.com:acme/shop.git")
			if err := os.WriteFile(filepath.Join(dir, ".prettierignore"), []byte("node_modules\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			skills := []string{claudeSkillFile, agentsSkillFile}
			if tt.existing != "" {
				for _, p := range skills {
					full := filepath.Join(dir, filepath.FromSlash(p))
					if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(full, []byte(tt.existing), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			o := &initOpts{dir: dir, remote: "origin", noToken: true, force: tt.force, asJSON: true}
			stdout, stderr, err := runInit(t, o, (&fakeRunner{}).deps(nil))
			if err != nil {
				t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
			}
			var res struct {
				Files  []fileChange `json:"files"`
				Commit []string     `json:"commit"`
			}
			if err := json.Unmarshal([]byte(stdout), &res); err != nil {
				t.Fatalf("%v\n%s", err, stdout)
			}
			for _, p := range skills {
				var ch *fileChange
				for i := range res.Files {
					if res.Files[i].Path == p {
						ch = &res.Files[i]
					}
				}
				if ch == nil || ch.Action != tt.action || !strings.Contains(ch.Detail, tt.detail) {
					t.Errorf("%s: got %+v, want %s (%q)", p, ch, tt.action, tt.detail)
				}
				if b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p))); string(b) != tt.want {
					t.Errorf("%s:\n%s\nwant:\n%s", p, b, tt.want)
				}
				if got := slices.Contains(res.Commit, p); got != tt.committed {
					t.Errorf("%s in commit %v: %v, want %v", p, res.Commit, got, tt.committed)
				}
			}
			ignore, _ := os.ReadFile(filepath.Join(dir, ".prettierignore"))
			for _, p := range skills {
				if got := slices.Contains(strings.Split(string(ignore), "\n"), p); got != tt.ignored {
					t.Errorf("%s in .prettierignore: %v, want %v\n%s", p, got, tt.ignored, ignore)
				}
			}
		})
	}
}

func TestPrintNextStepsAgentSkill(t *testing.T) {
	tests := []struct {
		name   string
		action string
		hint   bool
	}{
		{name: "created", action: fileCreated, hint: true},
		{name: "unchanged", action: fileUnchanged, hint: true},
		{name: "kept", action: fileKept},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			sum := &initSummary{Files: []fileChange{
				{Path: claudeSkillFile, Action: tt.action, Detail: "it is your own version: it has no generated-by line"},
				{Path: agentsSkillFile, Action: tt.action, Detail: "it is your own version: it has no generated-by line"},
			}}
			printNextSteps(&globalOpts{stdout: &out, stderr: &bytes.Buffer{}}, &repoInfo{Provider: "github"}, sum)
			hint := "Coding agents find the Leuchtfeuer skill once it is committed (" + claudeSkillFile + " for Claude Code, " + agentsSkillFile + " for other agents)."
			if got := strings.Contains(out.String(), hint); got != tt.hint {
				t.Errorf("hint shown %v, want %v:\n%s", got, tt.hint, out.String())
			}
			if tt.action == fileCreated && !strings.Contains(out.String(), "git add "+claudeSkillFile+" "+agentsSkillFile) {
				t.Errorf("no git add of the skill:\n%s", out.String())
			}
			if tt.action == fileKept && !strings.Contains(out.String(), "because it is your own version: it has no generated-by line (--force overwrites)") {
				t.Errorf("no reason:\n%s", out.String())
			}
		})
	}
}
