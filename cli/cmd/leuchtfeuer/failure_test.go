package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fake tokens are built at runtime so no secret scanner mistakes them for real ones.
var (
	fakeGitHubToken = "ghs_" + "FAKEFAKEFAKEFAKEFAKEFAKE0000"
	fakeGitLabToken = "glpat-" + "readapi-fake-0000000000"
)

func TestReportFailureGitHub(t *testing.T) {
	clearCI(t)
	srv := newCIServer(t)
	storageAuth := "unset"
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storageAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(strings.Repeat("noise line\n", 5000) + "Run ruff check\nerror: token lfci_abcdefgh12345678 leaked, auth " + fakeGitHubToken + "\nexit 1\n"))
	}))
	defer storage.Close()
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fakeGitHubToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/repos/acme/shop/actions/runs/99/attempts/2/jobs":
			_, _ = w.Write([]byte(`{"jobs":[{"id":1,"name":"Leuchtfeuer: ruff","conclusion":"failure","html_url":"https://github.com/acme/shop/actions/runs/99/job/1"},
			{"id":2,"name":"Leuchtfeuer: report the failed pipeline","conclusion":null},{"id":3,"name":"test","conclusion":"success"}]}`))
		case "/repos/acme/shop/actions/jobs/1/logs":
			http.Redirect(w, r, storage.URL+"/blob/1", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer github.Close()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644)
	for k, v := range map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_SHA": strings.Repeat("b", 40), "GITHUB_REF_NAME": "main", "GITHUB_REPOSITORY": "acme/shop",
		"GITHUB_RUN_ID": "99", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_API_URL": github.URL,
		"GITHUB_TOKEN": fakeGitHubToken, "GITHUB_WORKFLOW_REF": "acme/shop/.github/workflows/ci.yml@refs/heads/main",
	} {
		t.Setenv(k, v)
	}
	stdout, stderr, err := execCLI(t, "report-failure", "--dir", dir)
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if storageAuth != "" {
		t.Fatalf("the token must not follow the redirect to the storage host: %q", storageAuth)
	}
	b := srv.body("/api/v1/ci/failures")
	jobs := b["jobs"].([]any)
	if len(jobs) != 1 || b["system"] != "github" || b["branch"] != "main" || b["ci_path"] != ".github/workflows/ci.yml" || b["ci_content"] != "name: CI\n" ||
		b["pipeline_id"] != "99" || b["commit_sha"] != strings.Repeat("b", 40) {
		t.Fatalf("body %v", b)
	}
	job := jobs[0].(map[string]any)
	tail := job["log_tail"].(string)
	if job["name"] != "Leuchtfeuer: ruff" || job["status"] != "failure" || len(tail) > 16<<10 || !strings.Contains(tail, "Run ruff check") {
		t.Fatalf("job %v (%d bytes)", job["name"], len(tail))
	}
	if strings.Contains(tail, "lfci_abcdefgh") || strings.Contains(tail, fakeGitHubToken) || !strings.Contains(tail, "[masked]") {
		t.Fatalf("log tail not masked: %s", tail[len(tail)-200:])
	}
	if !strings.Contains(stdout, "e-fail") || !strings.Contains(stdout, "ruff failed") {
		t.Fatal(stdout)
	}
}

func TestReportFailureGitLab(t *testing.T) {
	clearCI(t)
	srv := newCIServer(t)
	var traceAuth string
	gitlab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4/projects/42/pipelines/7/jobs":
			if r.URL.Query().Get("scope[]") != "failed" {
				t.Errorf("query %s", r.URL.RawQuery)
			}
			if r.Header.Get("PRIVATE-TOKEN") == "" && r.Header.Get("JOB-TOKEN") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`[{"id":5,"name":"build","status":"failed","web_url":"https://gl/j/5"},{"id":6,"name":"lint","status":"failed","allow_failure":true}]`))
		case "/api/v4/projects/42/jobs/5/trace":
			traceAuth = r.Header.Get("PRIVATE-TOKEN")
			_, _ = w.Write([]byte("$ make build\npassword=hunter2hunter2\nmake: *** Error 2\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gitlab.Close()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".gitlab-ci.yml"), []byte("build:\n  script: make build\n"), 0o644)
	for k, v := range map[string]string{
		"GITLAB_CI": "true", "CI_COMMIT_SHA": strings.Repeat("c", 40), "CI_COMMIT_BRANCH": "main", "CI_API_V4_URL": gitlab.URL + "/api/v4",
		"CI_PROJECT_ID": "42", "CI_PIPELINE_ID": "7", "CI_PIPELINE_URL": "https://gl/p/7", "CI_JOB_TOKEN": "job-token-value",
	} {
		t.Setenv(k, v)
	}
	// With the job token only: names, no traces.
	if _, stderr, err := execCLI(t, "report-failure", "--dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	b := srv.body("/api/v1/ci/failures")
	jobs := b["jobs"].([]any)
	if len(jobs) != 2 || jobs[0].(map[string]any)["name"] != "build" || jobs[0].(map[string]any)["log_tail"] != "" || b["ci_path"] != ".gitlab-ci.yml" {
		t.Fatalf("body %v", b)
	}
	// Jobs allowed to fail are sent too, marked, so a failed scanner job reaches the server.
	if jobs[0].(map[string]any)["allow_failure"] != false || jobs[1].(map[string]any)["name"] != "lint" || jobs[1].(map[string]any)["allow_failure"] != true {
		t.Fatalf("allow_failure: %v", jobs)
	}
	// With LEUCHTFEUER_GITLAB_TOKEN: traces, masked.
	t.Setenv("LEUCHTFEUER_GITLAB_TOKEN", fakeGitLabToken)
	if _, stderr, err := execCLI(t, "report-failure", "--dir", dir); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	tail := srv.body("/api/v1/ci/failures")["jobs"].([]any)[0].(map[string]any)["log_tail"].(string)
	if traceAuth != fakeGitLabToken || !strings.Contains(tail, "make: *** Error 2") || strings.Contains(tail, "hunter2") {
		t.Fatalf("trace %q (auth %q)", tail, traceAuth)
	}
	// No API at all: the names given by --job.
	t.Setenv("CI_API_V4_URL", "")
	if _, _, err := execCLI(t, "report-failure", "--dir", dir, "--job", "deploy"); err != nil {
		t.Fatal(err)
	}
	if j := srv.body("/api/v1/ci/failures")["jobs"].([]any)[0].(map[string]any); j["name"] != "deploy" || j["url"] != "https://gl/p/7" || j["allow_failure"] != nil {
		t.Fatalf("job %v", j)
	}
}

func TestReportFailureOutsideCI(t *testing.T) {
	clearCI(t)
	newCIServer(t)
	if _, _, err := execCLI(t, "report-failure", "--dir", t.TempDir()); exitCode(err) != ExitError || !strings.Contains(err.Error(), "GitHub Actions or GitLab CI") {
		t.Fatalf("%v", err)
	}
}

func TestMasker(t *testing.T) {
	m := newMasker([]string{"MY_API_TOKEN=supersecretvalue", "HOME=/home/x", "SHORT_TOKEN=abc"})
	tests := []struct{ in, gone, keep string }{
		{"value supersecretvalue here", "supersecretvalue", "value [masked] here"},
		{"Authorization: Bearer abcdefghijklmnop123", "abcdefghijklmnop123", "Bearer [masked]"},
		{"clone https://oauth2:" + "glpat-" + "abcdefghijklmnopqrst@gitlab.example.com/x", "glpat-abc", "https://oauth2:[masked]@"},
		{"api_key = 'k-123456'", "k-123456", "api_key = [masked]"},
		{"-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow\n-----END RSA " + "PRIVATE KEY-----", "MIIEow", "[masked]"},
		{"AKIA" + "ABCDEFGHIJKLMNOP in log", "AKIA" + "ABCDEFGHIJKLMNOP", "[masked] in log"},
		{"home is /home/x, abc stays", "", "/home/x, abc stays"},
	}
	for _, tt := range tests {
		t.Run(tt.keep, func(t *testing.T) {
			got := m.apply(tt.in)
			if (tt.gone != "" && strings.Contains(got, tt.gone)) || !strings.Contains(got, tt.keep) {
				t.Fatalf("%q → %q", tt.in, got)
			}
		})
	}
}

func TestCIFilePath(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	tests := []struct {
		name, flag, provider string
		env                  map[string]string
		want                 string
	}{
		{"flag", "ci/pipeline.yml", "gitlab", nil, "ci/pipeline.yml"},
		{"github workflow", "", "github", map[string]string{"GITHUB_WORKFLOW_REF": "o/r/.github/workflows/lf.yml@refs/pull/1/merge"}, ".github/workflows/lf.yml"},
		{"github default", "", "github", nil, ".github/workflows/leuchtfeuer.yml"},
		{"gitlab config path", "", "gitlab", map[string]string{"CI_CONFIG_PATH": "ci/gitlab.yml"}, "ci/gitlab.yml"},
		{"gitlab remote config", "", "gitlab", map[string]string{"CI_CONFIG_PATH": "x.yml@group/other"}, ".gitlab-ci.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ciFilePath(tt.flag, tt.provider, env(tt.env)); got != tt.want {
				t.Fatalf("%s, want %s", got, tt.want)
			}
		})
	}
}
