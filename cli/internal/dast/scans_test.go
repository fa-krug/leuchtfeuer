package dast

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fa-krug/leuchtfeuer/cli/internal/authcheck"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// leakyResults are what a scanner might report: traffic with the session in it, which must be masked.
func leakyResults() []dynamic.Result {
	return []dynamic.Result{{
		RuleID: "10021", Message: "missing header", Method: "GET",
		URL:      "http://app.staging.test/app/api/orders/7?session=" + fakeSession,
		Evidence: "Authorization: Bearer " + fakeToken,
		Request: &dynamic.Request{Method: "GET", Target: "/api/orders/7", Headers: []dynamic.Header{
			{Name: "Authorization", Value: "Bearer " + fakeToken}, {Name: "Accept", Value: "*/*"},
		}},
		Response:   &dynamic.Response{StatusCode: 200, Body: `{"jwt":"` + fakeJWT() + `"}`},
		Properties: map[string]any{"details": map[string]any{"steps": []any{map[string]any{"note": fakePassword}}}},
	}}
}

type execRecorder struct {
	mu   sync.Mutex
	cmds []Command
	// files are the scan directory's files as the tool saw them.
	files map[string]string
}

func (e *execRecorder) record(cmd Command) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cmds = append(e.cmds, cmd)
	if e.files == nil {
		e.files = map[string]string{}
	}
	_ = filepath.WalkDir(cmd.Dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(p)
			e.files[filepath.Base(p)] = string(data)
		}
		return nil
	})
}

func (e *execRecorder) last() Command {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cmds[len(e.cmds)-1]
}

func argAfter(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

// fakeTools answers like ZAP (writes its report where the plan says) and Nuclei (writes its JSON lines).
func fakeTools(rec *execRecorder) Exec {
	return func(_ context.Context, cmd Command) error {
		rec.record(cmd)
		if plan := argAfter(cmd.Args, "-autorun"); plan != "" {
			data, err := os.ReadFile(plan)
			if err != nil {
				return err
			}
			var p zapPlan
			if err := yaml.Unmarshal(data, &p); err != nil {
				return err
			}
			for _, j := range p.Jobs {
				if j.Type == "report" {
					dir, _ := j.Parameters["reportDir"].(string)
					return os.WriteFile(filepath.Join(dir, "zap-report.json"), []byte(`{"site":[]}`), 0o600)
				}
			}
			return errors.New("no report job")
		}
		if out := argAfter(cmd.Args, "-o"); out != "" {
			return os.WriteFile(out, []byte(`{"template-id":"x"}`+"\n"), 0o600)
		}
		return errors.New("unknown tool")
	}
}

// scan runs a scan that must be accepted and returns its result, which must not leak a fake secret.
func (f *fixture) scan(t *testing.T, run *Run, req ScanRequest) *ScanResult {
	t.Helper()
	out, err := f.srv.Scan(context.Background(), run, &req)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if out.SARIF == nil {
		t.Fatal("a finished scan has a SARIF log")
	}
	assertNoSecretsJSON(t, "scan result", out)
	return out
}

func TestEngine_Scan_zap(t *testing.T) {
	t.Parallel()
	rec := &execRecorder{}
	var report []byte
	f := newFixture(t, func(c *Config) {
		c.Exec = fakeTools(rec)
		c.ImportZAP = func(data []byte) ([]dynamic.Result, error) {
			report = data
			return leakyResults(), nil
		}
	})
	req := f.request()
	req.OpenAPI = &OpenAPISpec{Content: `{"openapi":"3.0.0"}`}
	tk, _ := f.open(t, req)
	out := f.scan(t, tk, ScanRequest{Kind: "zap", Active: true, Routes: []string{"GET /api/orders/{id}", "GET /api/health"}})
	if out.Status != statusDone || out.Kind != "zap" || out.Error != "" || out.SARIF == nil || len(out.SARIF.Runs) != 1 ||
		len(out.SARIF.Runs[0].Results) != 1 || !out.SARIF.Runs[0].Succeeded() {
		t.Fatalf("scan: %+v", out)
	}
	if string(report) != `{"site":[]}` {
		t.Fatalf("report: %q", report)
	}
	run := out.SARIF.Runs[0]
	if run.Tool.Driver.Name != "zap" || run.Properties["baseURL"] != f.targetURL || run.Properties["category"] != "dast" {
		t.Fatalf("build options: %+v %v", run.Tool.Driver, run.Properties)
	}
	cmd := rec.last()
	if cmd.Path != "/nonexistent/zap.sh" || !slices.Contains(cmd.Args, "-silent") || !slices.Contains(cmd.Args, "-cmd") {
		t.Fatalf("zap command: %v", cmd.Args)
	}
	port := strings.TrimPrefix(tk.local.url(), "http://127.0.0.1:")
	if !slices.Contains(cmd.Args, "network.connection.httpProxy.port="+port) {
		t.Fatalf("zap must use the run's local proxy %s: %v", port, cmd.Args)
	}
	env := strings.Join(cmd.Env, "\n")
	if !strings.Contains(env, "HTTPS_PROXY="+tk.local.url()) || strings.Contains(env, "LEUCHTFEUER_") {
		t.Fatalf("zap environment: %s", env)
	}
	assertNoSecrets(t, "zap command line", strings.Join(cmd.Args, " "))
	plan := rec.files["plan.yaml"]
	for _, want := range []string{"type: replacer", "matchString: Authorization", "type: openapi", "type: activeScan",
		"template: traditional-json", "type: requestor", "delayInMs: 20", `api/orders/[^/?#]+`} {
		if !strings.Contains(plan, want) {
			t.Errorf("plan lacks %q:\n%s", want, plan)
		}
	}
	if strings.Contains(plan, "type: spider") {
		t.Error("with an OpenAPI document the plan imports it instead of spidering")
	}
	if _, err := os.Stat(cmd.Dir); !os.IsNotExist(err) {
		t.Fatalf("the scan directory (it holds the session) must be removed: %v", err)
	}
	tk.Close()
	assertNoSecrets(t, "the engine's log", f.logs.String())
}

func TestEngine_Scan_nuclei(t *testing.T) {
	t.Parallel()
	rec := &execRecorder{}
	var input []byte
	f := newFixture(t, func(c *Config) {
		c.Exec = fakeTools(rec)
		c.ImportNuclei = func(data []byte) ([]dynamic.Result, error) {
			input = data
			return leakyResults(), nil
		}
	})
	tk, _ := f.open(t, f.request())
	out := f.scan(t, tk, ScanRequest{Kind: "nuclei", Identity: "bob"})
	if out.Status != statusDone || len(out.SARIF.Runs[0].Results) != 1 || !strings.Contains(string(input), "template-id") {
		t.Fatalf("scan: %+v", out)
	}
	cmd := rec.last()
	if slices.Contains(cmd.Args, "-dast") || argAfter(cmd.Args, "-u") != f.targetURL || argAfter(cmd.Args, "-t") != "/opt/nuclei-templates" {
		t.Fatalf("nuclei command: %v", cmd.Args)
	}
	assertNoSecrets(t, "nuclei command line", strings.Join(cmd.Args, " "))
	if rec.files["headers.txt"] != "X-Test-Key: "+fakeAPIKey+"\n" {
		t.Fatalf("header file: %q", rec.files["headers.txt"])
	}
	f.scan(t, tk, ScanRequest{Kind: "nuclei", Active: true, Routes: []string{"POST /api/orders/{id}"}})
	cmd = rec.last()
	if !slices.Contains(cmd.Args, "-dast") || argAfter(cmd.Args, "-l") == "" || rec.files["targets.txt"] != f.targetURL+"/api/orders/1\n" {
		t.Fatalf("active nuclei: %v %q", cmd.Args, rec.files["targets.txt"])
	}
}

// Closing a run cancels its running scans at once: the tool's context ends (the default Exec kills the process
// group, see exec_test.go).
func TestEngine_Scan_cancelOnClose(t *testing.T) {
	t.Parallel()
	started := make(chan struct{}, 1)
	stopped := make(chan error, 1)
	f := newFixture(t, func(c *Config) {
		c.Exec = func(ctx context.Context, _ Command) error {
			started <- struct{}{}
			<-ctx.Done()
			stopped <- ctx.Err()
			return ctx.Err()
		}
	})
	tk, _ := f.open(t, f.request())
	done := make(chan *ScanResult, 1)
	go func() {
		out, err := f.srv.Scan(context.Background(), tk, &ScanRequest{Kind: "zap"})
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	<-started
	if _, err := f.srv.Scan(context.Background(), tk, &ScanRequest{Kind: "zap"}); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("a second ZAP scan: %v", err)
	}
	tk.Close()
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the tool's context: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("closing the run did not stop the scan")
	}
	out := <-done
	if out == nil || out.Status != statusCancelled || out.SARIF == nil || out.SARIF.Runs[0].Succeeded() {
		t.Fatalf("cancelled scan: %+v", out)
	}
}

// Cancelling the caller's context cancels the scan too.
func TestEngine_Scan_cancelContext(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *Config) {
		c.Exec = func(ctx context.Context, _ Command) error {
			<-ctx.Done()
			return ctx.Err()
		}
	})
	tk, _ := f.open(t, f.request())
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	out, err := f.srv.Scan(ctx, tk, &ScanRequest{Kind: "nuclei"})
	if err != nil || out.Status != statusCancelled || out.SARIF.Runs[0].Succeeded() {
		t.Fatalf("cancelled scan: %+v %v", out, err)
	}
}

func TestEngine_Scan_failures(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *Config) {
		c.Exec = func(ctx context.Context, cmd Command) error {
			if argAfter(cmd.Args, "-o") != "" { // nuclei: runs into the time limit
				<-ctx.Done()
				return ctx.Err()
			}
			_, _ = cmd.Stdout.Write([]byte("job failed for token=" + fakeToken))
			return errors.New("exit status 1")
		}
	})
	tk, _ := f.open(t, f.request())
	out := f.scan(t, tk, ScanRequest{Kind: "zap"})
	if out.Status != statusFailed || !strings.Contains(out.Error, "zap failed") || out.SARIF.Runs[0].Succeeded() {
		t.Fatalf("failed zap: %+v", out)
	}
	out = f.scan(t, tk, ScanRequest{Kind: "nuclei", MaxSeconds: 1})
	if out.Status != statusFailed || !strings.Contains(out.Error, "ran out of time") || out.SARIF.Runs[0].Succeeded() {
		t.Fatalf("timed out nuclei: %+v", out)
	}
}

func TestEngine_Scan_buildFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *Config) {
		c.Exec = fakeTools(&execRecorder{})
		c.Build = func([]dynamic.Result, dynamic.Options) (*sarif.Log, error) {
			return nil, errors.New("no SARIF in tests")
		}
	})
	tk, _ := f.open(t, f.request())
	out := f.scan(t, tk, ScanRequest{Kind: "nuclei"})
	if out.Status != statusFailed || !strings.Contains(out.Error, "no SARIF in tests") || len(out.SARIF.Runs) != 1 || out.SARIF.Runs[0].Succeeded() {
		t.Fatalf("build failure: %+v", out)
	}
}

func TestEngine_Scan_authcheck(t *testing.T) {
	t.Parallel()
	var got authcheck.Config
	f := newFixture(t, func(c *Config) {
		c.AuthCheck = func(_ context.Context, cfg authcheck.Config) ([]dynamic.Result, []authcheck.Outcome, error) {
			got = cfg
			return leakyResults(), []authcheck.Outcome{
				{RuleID: "LF-AUTH-ALG-NONE", Status: "failed", Reason: "accepted " + fakeToken},
				{RuleID: "LF-AUTH-TENANT", Status: "skipped", Reason: "no foreign_tenant_token"},
			}, nil
		}
	})
	req := f.request()
	req.LogoutPath = "/logout"
	req.AuthChecks = AuthChecks{ExpiredToken: "fake-expired-token-for-tests", PostLogoutParam: "post_logout_redirect_uri"}
	tk, _ := f.open(t, req)
	out := f.scan(t, tk, ScanRequest{Kind: "authcheck"})
	if out.Status != statusDone || out.SARIF.Runs[0].Tool.Driver.Name != authcheck.Tool {
		t.Fatalf("authcheck: %+v", out)
	}
	outcomes, _ := json.Marshal(out.SARIF.Runs[0].Properties[outcomesKey])
	if !strings.Contains(string(outcomes), `"rule_id":"LF-AUTH-ALG-NONE"`) || !strings.Contains(string(outcomes), "accepted ****") {
		t.Fatalf("outcomes: %s", outcomes)
	}
	if got.Client == nil || got.Client.CheckRedirect == nil || got.IdPClient == nil || got.ProtectedPath != "/api/me" ||
		got.BaseURL != f.targetURL || len(got.Identities) != 4 || got.ExpiredToken != "fake-expired-token-for-tests" ||
		got.Identities[0].AccessToken != fakeToken || got.Identities[3].LogoutPath != "/logout" || len(got.Identities[3].LoginCookies) != 1 {
		t.Fatalf("authcheck config: %+v", got)
	}
	// The expired token is a credential too: masked wherever it shows up.
	if tk.masker.String("x fake-expired-token-for-tests") != "x ****" {
		t.Fatal("auth check tokens must be masked")
	}
}

func TestEngine_Scan_refusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *Config) { c.Exec = fakeTools(&execRecorder{}) })
	passive := f.request()
	passive.Modes = []string{"passive"}
	passiveRun, _ := f.open(t, passive)
	prod := f.request()
	prod.Production, prod.Modes = true, []string{"passive"}
	prodRun, _ := f.open(t, prod)
	staging, _ := f.open(t, f.request())
	tests := []struct {
		name string
		run  *Run
		req  ScanRequest
	}{
		{name: "production active", run: prodRun, req: ScanRequest{Kind: "zap", Active: true}},
		{name: "production authcheck", run: prodRun, req: ScanRequest{Kind: "authcheck"}},
		{name: "active without the mode", run: passiveRun, req: ScanRequest{Kind: "nuclei", Active: true}},
		{name: "unknown kind", run: staging, req: ScanRequest{Kind: "sqlmap"}},
		{name: "excluded route", run: staging, req: ScanRequest{Kind: "zap", Routes: []string{"GET /admin/users"}}},
		{name: "bad route", run: staging, req: ScanRequest{Kind: "zap", Routes: []string{"/api/x"}}},
		{name: "unknown identity", run: staging, req: ScanRequest{Kind: "zap", Identity: "mallory"}},
		{name: "negative time", run: staging, req: ScanRequest{Kind: "zap", MaxSeconds: -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if out, err := f.srv.Scan(context.Background(), tt.run, &tt.req); err == nil {
				t.Fatalf("the scan must be refused: %+v", out)
			}
		})
	}
	// A production target still allows passive scans.
	if out := f.scan(t, prodRun, ScanRequest{Kind: "zap"}); out.Status != statusDone {
		t.Fatalf("passive scan of a production target: %+v", out)
	}
}
