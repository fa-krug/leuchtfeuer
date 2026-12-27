package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// fakeRuff installs a ruff stand-in that reports one finding in app/main.py.
func fakeRuff(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then echo "ruff 0.17.5"; exit 0; fi
while [ $# -gt 0 ]; do
  if [ "$1" = "--output-file" ]; then shift; out="$1"; fi
  shift
done
cat > "$out" <<'JSON'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ruff","version":"0.17.5","rules":[{"id":"S602"}]}},"results":[{"ruleId":"S602","level":"error","message":{"text":"shell=True"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"app/main.py"},"region":{"startLine":9,"startColumn":12}}}]}]}]}
JSON
`
	if err := os.WriteFile(filepath.Join(bin, "ruff"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func execCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	g := &globalOpts{stdout: &out, stderr: &errb}
	cmd := newRootCmd(g)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), errb.String(), err
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return ExitError
}

func fixture(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "testdata", "fixture-repo"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func clearCI(t *testing.T) {
	for _, k := range []string{"GITLAB_CI", "CI_COMMIT_SHA", "GITHUB_ACTIONS", "GITHUB_SHA", "GITHUB_STEP_SUMMARY", "LEUCHTFEUER_URL", "LEUCHTFEUER_TOKEN",
		"LEUCHTFEUER_ACTOR", "LEUCHTFEUER_TRIGGER", "CI_PIPELINE_SOURCE", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "LEUCHTFEUER_INGEST_TOKEN",
		"GITHUB_HEAD_REF", "GITHUB_BASE_REF",
		"ARCANE_URL", "ARCANE_API_KEY", "ARCANE_ENVIRONMENT", "GITLAB_TOKEN", "LEUCHTFEUER_GITLAB_TOKEN", "LEUCHTFEUER_FAILED_JOBS"} {
		t.Setenv(k, "")
	}
	// Never the developer's own config file.
	t.Setenv("LEUCHTFEUER_CONFIG", filepath.Join(t.TempDir(), "absent.toml"))
	t.Setenv("LEUCHTFEUER_TIMEOUT", "")
	// The status symbols, not their ASCII stand-ins.
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_CTYPE", "")
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("TERM", "xterm")
}

func fakeServer(t *testing.T, gate string, got *map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer lfci_x" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"invalid token","code":"unauthorized"}`))
			return
		}
		switch r.URL.Path {
		case "/api/v1/ci/config":
			_, _ = w.Write([]byte(`{"profile_version":"g1.p1","tools":{"ruff":{"enabled":true}},"catalog_version":"2026.11.1"}`))
		case "/api/v1/ci/scans":
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Error(err)
			}
			_ = json.NewDecoder(zr).Decode(got)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"scan_id":"s1","status":"processing","url":"https://lf/scans/s1","events":[],"prompt":null}`))
		case "/api/v1/ci/scans/s1":
			events, prompt := `[]`, `null`
			if gate == "failed" {
				events = `[{"id":"e1","type":"gate_failed","summary":"The quality gate failed","handoff":"Fix ruff S602: leuchtfeuer prompt e1","prompt":"Fix ruff S602 in app/main.py:9."}]`
				prompt = `"Fix ruff S602 in app/main.py:9."`
			}
			_, _ = w.Write([]byte(`{"scan_id":"s1","status":"done","error":null,"url":"https://lf/scans/s1","sarif_hash":"x","baseline_scan_id":null,
			"gate":{"status":"` + gate + `","results":[{"id":"no_new_critical_high","name":"No new Critical or High","passed":` + map[bool]string{true: "true", false: "false"}[gate == "passed"] + `,"message":"","advisory":false}]},
			"summary":{"new":{"critical":0,"high":1,"medium":0,"low":0,"info":0},"fixed":0,"total_open":1},
			"new_findings":[{"id":"f1","fingerprint":"fp","tool":"ruff","rule_id":"S602","severity":"high","category":"lint","kpi":"security","message":"shell=True","file":"app/main.py","start_line":9,"end_line":9,"url":"https://lf/f/1"}],
			"events":` + events + `,"prompt":` + prompt + `}`))
		case "/api/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/ci/whoami":
			_, _ = w.Write([]byte(`{"project_id":"p","project_name":"Fixture","repository_id":"r","repository_path":"acme/fixture","provider":"gitlab","default_branch":"main","server_version":"1.0.0","scopes":["ci:upload"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunUploadExitCodes(t *testing.T) {
	clearCI(t)
	fakeRuff(t)
	for gate, want := range map[string]int{"passed": ExitOK, "failed": ExitGateFailed, "not_evaluated": ExitOK} {
		t.Run(gate, func(t *testing.T) {
			var got map[string]any
			srv := fakeServer(t, gate, &got)
			t.Setenv("LEUCHTFEUER_URL", srv.URL)
			t.Setenv("LEUCHTFEUER_TOKEN", "lfci_x")
			out := t.TempDir()
			stdout, stderr, err := execCLI(t, "run", "--dir", fixture(t), "--tools", "ruff", "--output-dir", out)
			if exitCode(err) != want {
				t.Fatalf("exit %d want %d: %v\n%s\n%s", exitCode(err), want, err, stdout, stderr)
			}
			runs := got["runs"].([]any)
			if len(runs) != 1 || runs[0].(map[string]any)["tool"] != "ruff" || runs[0].(map[string]any)["category"] != "lint" {
				t.Fatalf("runs: %v", runs)
			}
			if got["tool_versions"].(map[string]any)["ruff"] != "0.17.5" || got["catalog_version"] != catalog.Default().CatalogVersion {
				t.Fatalf("payload: %v", got)
			}
			if !strings.Contains(stdout, "Quality gate: "+strings.ToUpper(gate)) {
				t.Fatalf("summary:\n%s", stdout)
			}
			var rep map[string]any
			b, err := os.ReadFile(filepath.Join(out, "report.json"))
			if err != nil {
				t.Fatal(err)
			}
			_ = json.Unmarshal(b, &rep)
			if rep["exit_code"] != float64(want) || rep["uploaded"] != true || rep["scan_id"] != "s1" {
				t.Fatalf("report.json: %v", rep)
			}
			if events, _ := rep["events"].([]any); (gate == "failed") != (len(events) == 1 && events[0] == "e1") {
				t.Fatalf("report.json events: %v", rep["events"])
			}
		})
	}
}

func TestRunUploadsInactiveTools(t *testing.T) {
	clearCI(t)
	fakeRuff(t)
	var got map[string]any
	srv := fakeServer(t, "passed", &got)
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfci_x")
	run := func(args ...string) map[string]any {
		t.Helper()
		got = nil
		// Reports are imported: nothing but what the pipeline wrote runs here.
		args = append([]string{"run", "--dir", fixture(t), "--output-dir", t.TempDir(), "--reports-dir", t.TempDir()}, args...)
		if stdout, stderr, err := execCLI(t, args...); err != nil {
			t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
		}
		inactive, _ := got["inactive_tools"].(map[string]any)
		return inactive
	}
	inactive := run()
	if inactive["swiftlint"] != "no_files" {
		t.Errorf("a repository without Swift files: %v", inactive)
	}
	for _, r := range got["runs"].([]any) {
		if id := r.(map[string]any)["tool"].(string); inactive[id] != nil {
			t.Errorf("%s ran and is inactive", id)
		}
	}
	if inactive := run("--tools", "ruff"); inactive != nil {
		t.Errorf("--tools: %v", inactive)
	}
}

func TestFindingState(t *testing.T) {
	why := "tool_disabled"
	for want, f := range map[string]api.Finding{
		"open":                  {Status: "open"},
		"fixed":                 {Status: "fixed"},
		"fixed (tool disabled)": {Status: "fixed", FixedReason: &why},
	} {
		if got := findingState(f); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestGatePrompt(t *testing.T) {
	ev := upload.EventRef{ID: "e1", Type: "gate_failed", Summary: "The gate failed", Handoff: "Fix S602 in app/main.py."}
	cases := []struct {
		name string
		acc  *upload.ScanAccepted
		res  *upload.ScanResult
		want []string
	}{
		{name: "result prompt", acc: &upload.ScanAccepted{Prompt: "# upload"}, res: &upload.ScanResult{Prompt: "# result"}, want: []string{"# result"}},
		{name: "upload prompt", acc: &upload.ScanAccepted{Prompt: "# upload"}, res: &upload.ScanResult{}, want: []string{"# upload"}},
		{name: "event prompt", acc: &upload.ScanAccepted{}, res: &upload.ScanResult{Events: []upload.EventRef{{ID: "e1", Type: "gate_failed", Prompt: "# event"}}}, want: []string{"# event"}},
		{name: "handoff", acc: &upload.ScanAccepted{Events: []upload.EventRef{ev}}, res: &upload.ScanResult{Events: []upload.EventRef{ev}},
			want: []string{"The gate failed", "Fix S602 in app/main.py.", "leuchtfeuer prompt e1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := gatePrompt(tc.acc, tc.res)
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("prompt lacks %q:\n%s", w, got)
				}
			}
			if strings.Count(got, "leuchtfeuer prompt e1") > 1 {
				t.Fatalf("an event appears once:\n%s", got)
			}
		})
	}
}

// TestRunTriggerAndGatePrompt: --trigger goes into the upload; a failed gate's prompt goes to the
// GitHub job summary, else to the job log.
func TestRunTriggerAndGatePrompt(t *testing.T) {
	clearCI(t)
	fakeRuff(t)
	var got map[string]any
	srv := fakeServer(t, "failed", &got)
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfci_x")
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	_, _, err := execCLI(t, "run", "--dir", fixture(t), "--tools", "ruff", "--output-dir", t.TempDir(), "--trigger", "schedule", "--format", "json")
	if exitCode(err) != ExitGateFailed {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	if got["trigger"] != "schedule" {
		t.Fatalf("trigger = %v", got["trigger"])
	}
	b, _ := os.ReadFile(summary)
	if !strings.Contains(string(b), "Fix ruff S602 in app/main.py:9.") {
		t.Fatalf("summary:\n%s", b)
	}

	t.Setenv("GITHUB_STEP_SUMMARY", "")
	t.Setenv("LEUCHTFEUER_TRIGGER", "push")
	_, stderr, err := execCLI(t, "run", "--dir", fixture(t), "--tools", "ruff", "--output-dir", t.TempDir(), "--format", "json")
	if exitCode(err) != ExitGateFailed || !strings.Contains(stderr, "Fix ruff S602") || got["trigger"] != "push" {
		t.Fatalf("exit %d trigger %v\n%s", exitCode(err), got["trigger"], stderr)
	}
	if _, _, err := execCLI(t, "run", "--dir", fixture(t), "--trigger", "nightly", "--no-upload"); exitCode(err) != ExitError {
		t.Fatalf("an unknown trigger must fail: %v", err)
	}
}

func TestRunErrors(t *testing.T) {
	clearCI(t)
	fakeRuff(t)
	// No URL/token → error with a hint.
	_, _, err := execCLI(t, "run", "--dir", fixture(t), "--tools", "ruff", "--output-dir", t.TempDir())
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "--no-upload") {
		t.Fatalf("%v", err)
	}
	// Invalid token → error exit 2.
	var got map[string]any
	srv := fakeServer(t, "passed", &got)
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "wrong")
	_, _, err = execCLI(t, "run", "--dir", fixture(t), "--tools", "ruff", "--output-dir", t.TempDir())
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "401") {
		t.Fatalf("%v", err)
	}
	// Unknown tool and format.
	if _, _, err := execCLI(t, "run", "--no-upload", "--dir", fixture(t), "--tools", "nope"); exitCode(err) != ExitError {
		t.Fatal(err)
	}
	if _, _, err := execCLI(t, "run", "--no-upload", "--dir", fixture(t), "--format", "pdf"); exitCode(err) != ExitError {
		t.Fatal(err)
	}
}

func TestRunOfflineAndDryRun(t *testing.T) {
	clearCI(t)
	fakeRuff(t)
	out := t.TempDir()
	stdout, _, err := execCLI(t, "run", "--no-upload", "--dir", fixture(t), "--tools", "ruff", "--output-dir", out, "--format", "sarif,json,text,gitlab-codequality")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"leuchtfeuer.sarif", "sarif/ruff.sarif", "report.json", "summary.txt", "gl-code-quality-report.json", ".gitignore"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if !strings.Contains(stdout, "SARIF set hash: sha256:") {
		t.Fatal(stdout)
	}
	stdout, _, err = execCLI(t, "run", "--dry-run", "--dir", fixture(t))
	if err != nil || !strings.Contains(stdout, "dry run") || !strings.Contains(stdout, "✓ ruff") || !strings.Contains(stdout, "python") {
		t.Fatalf("%v\n%s", err, stdout)
	}
}

func TestInit(t *testing.T) {
	clearCI(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "dist"), 0o755)

	stdout, _, err := execCLI(t, "init", "--json", "--dir", dir)
	if err != nil {
		t.Fatal(err)
	}
	var res detect.Result
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res.Languages["go"] != 2 || res.Languages["dockerfile"] != 1 {
		t.Fatalf("%v %s", err, stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, ".leuchtfeuer.yml")); !os.IsNotExist(err) {
		t.Fatal("--json must not write files")
	}

	// --offline writes a commented .leuchtfeuer.yml from the local detection.
	if _, _, err = execCLI(t, "init", "--dir", dir, "--offline"); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(filepath.Join(dir, ".leuchtfeuer.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Paths.Exclude) != 1 || c.Paths.Exclude[0] != "dist/**" || c.WaitTimeout() != 300 {
		t.Fatalf("%+v", c)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, ".leuchtfeuer.yml"))
	for _, want := range []string{"#   gosec:", "#   hadolint:", "Detected stack: dockerfile (1), go (2)"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("generated config lacks %q:\n%s", want, raw)
		}
	}
	if _, _, err := execCLI(t, "init", "--dir", dir, "--offline"); exitCode(err) != ExitError {
		t.Fatal("existing file must not be overwritten without --force")
	}
	if _, _, err := execCLI(t, "init", "--dir", dir, "--offline", "--force"); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorAndVersion(t *testing.T) {
	clearCI(t)
	fakeRuff(t)
	var got map[string]any
	srv := fakeServer(t, "passed", &got)
	t.Setenv("LEUCHTFEUER_URL", srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfci_x")
	stdout, _, err := execCLI(t, "doctor", "--dir", fixture(t))
	for _, want := range []string{"✓ .leuchtfeuer.yml is valid", "is reachable", "CI token of Fixture / acme/fixture", "measurement profile g1.p1", "ruff           0.17.5"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor output lacks %q:\n%s", want, stdout)
		}
	}
	_ = err // other scanners may be missing on the test machine

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".leuchtfeuer.yml"), []byte("version: 1\nignore:\n  - rule: x\n"), 0o644)
	stdout, _, err = execCLI(t, "doctor", "--offline", "--dir", dir)
	if exitCode(err) != ExitGateFailed || !strings.Contains(stdout, "✗ "+filepath.Join(dir, ".leuchtfeuer.yml")+" is invalid") || !strings.Contains(stdout, "reason") {
		t.Fatalf("%v\n%s", err, stdout)
	}

	stdout, _, err = execCLI(t, "version", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var v versionOutput
	if err := json.Unmarshal([]byte(stdout), &v); err != nil || v.CatalogVersion == "" || len(v.Scanners) == 0 {
		t.Fatalf("%v %s", err, stdout)
	}
}
