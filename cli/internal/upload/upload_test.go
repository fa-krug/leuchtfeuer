package upload

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

func s(v string) *string { return &v }

func noSleep(context.Context, time.Duration) error { return nil }

func testClient(url string) *Client {
	c := New(url, "lfci_test")
	c.Sleep = noSleep
	return c
}

func sampleRequest(t *testing.T) *ScanRequest {
	t.Helper()
	run := sarif.NewRun("Ruff", "0.17.5", "https://docs.astral.sh/ruff")
	run.Results = []*sarif.Result{sarif.NewResult("S602", "error", "subprocess call with shell=True", "src/app.py", 12, 5, 12, 40)}
	normalize.Run(run, normalize.Options{Root: t.TempDir(), Tool: "ruff"})
	return &ScanRequest{
		CommitSHA:          strings.Repeat("a", 40),
		Branch:             "feature/x",
		TargetBranch:       s("main"),
		MergeBaseSHA:       s(strings.Repeat("b", 40)),
		MRID:               s("17"),
		PipelineID:         s("123456"),
		PipelineURL:        s("https://gitlab.example.com/p/-/pipelines/123456"),
		CLIVersion:         "0.1.0",
		ScannerImage:       s("registry.example.com/leuchtfeuer-scanner:2026.11.0"),
		CatalogVersion:     "2026.11.0",
		ToolVersions:       map[string]string{"ruff": "0.17.5", "gitleaks": "8.30.1"},
		DBVersions:         map[string]string{"grype": "v6:2026-11-13T00:00:00Z"},
		FullHistorySecrets: false,
		Runs:               []RunUpload{{Tool: "ruff", Category: "lint", SARIF: sarif.NewLog(run)}},
		JUnit:              []FileContent{{Path: "reports/junit.xml", Content: "<testsuites/>"}},
		Coverage:           []CoverageContent{{Format: "cobertura", Path: "coverage.xml", Content: "<coverage/>"}},
		ChangedLines:       map[string][][2]int{"src/app.py": {{10, 14}, {30, 30}}},
		SBOM:               json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`),
		Stats:              Stats{Files: 120, LOC: 9800},
	}
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestScanUploadPayloadShape verifies the exact JSON payload of docs/api.md "POST /api/v1/ci/scans".
func TestScanUploadPayloadShape(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/ci/scans" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer lfci_test" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("headers %v", r.Header)
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(zr)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"scan_id":"5f0c","status":"processing","url":"https://lf/scans/5f0c"}`))
	}))
	defer srv.Close()

	acc, err := testClient(srv.URL).UploadScan(context.Background(), sampleRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if acc.ScanID != "5f0c" || acc.Status != "processing" || acc.URL == "" {
		t.Fatalf("%+v", acc)
	}

	wantKeys := []string{"branch", "catalog_version", "changed_lines", "cli_version", "commit_sha", "coverage", "db_versions",
		"full_history_secrets", "junit", "merge_base_sha", "mr_id", "pipeline_id", "pipeline_url", "runs", "sbom",
		"scanner_image", "stats", "target_branch", "tool_versions"}
	if !reflect.DeepEqual(keys(got), wantKeys) {
		t.Fatalf("payload keys\n got %v\nwant %v", keys(got), wantKeys)
	}
	str := func(k string) string { v, _ := got[k].(string); return v }
	if len(str("commit_sha")) != 40 || str("branch") != "feature/x" || str("target_branch") != "main" || len(str("merge_base_sha")) != 40 ||
		str("mr_id") != "17" || str("pipeline_id") != "123456" || str("cli_version") != "0.1.0" || str("catalog_version") != "2026.11.0" {
		t.Fatalf("scalar fields: %v", got)
	}
	if got["full_history_secrets"] != false {
		t.Fatal("full_history_secrets must be a boolean")
	}
	if tv := got["tool_versions"].(map[string]any); tv["ruff"] != "0.17.5" {
		t.Fatal(tv)
	}
	if dv := got["db_versions"].(map[string]any); dv["grype"] != "v6:2026-11-13T00:00:00Z" {
		t.Fatal(dv)
	}
	runs := got["runs"].([]any)
	run := runs[0].(map[string]any)
	if !reflect.DeepEqual(keys(run), []string{"category", "sarif", "tool"}) || run["tool"] != "ruff" || run["category"] != "lint" {
		t.Fatalf("run entry: %v", run)
	}
	log := run["sarif"].(map[string]any)
	if log["version"] != "2.1.0" || len(log["runs"].([]any)) != 1 {
		t.Fatalf("sarif must be a 2.1.0 log with exactly one run: %v", log)
	}
	res := log["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
	loc := res["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)
	if loc["uri"] != "src/app.py" || loc["uriBaseId"] != "%SRCROOT%" {
		t.Fatalf("artifact location %v", loc)
	}
	if fp := res["partialFingerprints"].(map[string]any)["leuchtfeuer/v1"].(string); len(fp) != 64 {
		t.Fatalf("fingerprint %v", fp)
	}
	junit := got["junit"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(keys(junit), []string{"content", "path"}) {
		t.Fatal(junit)
	}
	cov := got["coverage"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(keys(cov), []string{"content", "format", "path"}) || cov["format"] != "cobertura" {
		t.Fatal(cov)
	}
	cl, _ := json.Marshal(got["changed_lines"])
	if string(cl) != `{"src/app.py":[[10,14],[30,30]]}` {
		t.Fatalf("changed_lines %s", cl)
	}
	st := got["stats"].(map[string]any)
	if st["files"] != float64(120) || st["loc"] != float64(9800) {
		t.Fatal(st)
	}
	if got["sbom"].(map[string]any)["bomFormat"] != "CycloneDX" {
		t.Fatal("sbom")
	}
}

func TestNullsOnDefaultBranch(t *testing.T) {
	req := sampleRequest(t)
	req.TargetBranch, req.MergeBaseSHA, req.MRID, req.SBOM = nil, nil, nil, nil
	req.ChangedLines = map[string][][2]int{}
	b, _ := json.Marshal(req)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"target_branch", "merge_base_sha", "mr_id"} {
		if v, ok := m[k]; !ok || v != nil {
			t.Errorf("%s must be present and null, got %v", k, v)
		}
	}
	if _, ok := m["sbom"]; ok {
		t.Error("sbom is optional and omitted when absent")
	}
	if string(mustJSON(m["changed_lines"])) != "{}" {
		t.Error("changed_lines must be an empty object")
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestRetryOn5xxAndNoRetryOn4xx(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 3 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"scan_id":"x","status":"done","url":"u"}`))
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	var slept []time.Duration
	c.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	if _, err := c.UploadScan(context.Background(), sampleRequest(t)); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(slept) != 2 || slept[0] < time.Second {
		t.Fatalf("calls=%d slept=%v", calls, slept)
	}

	calls = 0
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"detail":"commit_sha must be 40 hex characters","code":"validation_error"}`))
	}))
	defer srv2.Close()
	_, err := testClient(srv2.URL).UploadScan(context.Background(), sampleRequest(t))
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 422 || ae.Code != "validation_error" || !strings.Contains(err.Error(), "40 hex") || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestRetryGivesUp(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	c.MaxRetries = 2
	if _, err := c.WhoAmI(context.Background()); err == nil || calls != 3 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestWaitWhoAmIConfigAndSBOM(t *testing.T) {
	var polls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/ci/whoami":
			_, _ = w.Write([]byte(`{"project_id": 7, "project_name": "Shop", "repository_id": "r1", "repository_path": "acme/shop", "provider": "gitlab", "default_branch": "main", "server_version": "1.0.0", "scopes": ["ci:upload"]}`))
		case r.URL.Path == "/api/v1/ci/config":
			_, _ = w.Write([]byte(`{"profile_version": "g3.p1", "tools": {"ruff": {"enabled": true}, "biome": {"enabled": false}}, "catalog_version": "2026.11.0",
				"dependency_holds": [{"ecosystem": "npm", "name": "typescript", "below": "7", "reason": "ESLint's TS plugin refuses TS 7", "expires_at": null},
				{"ecosystem": "pypi", "name": "jsdom-ish", "below": null, "reason": "r", "expires_at": "2027-01-31T23:59:59Z"}]}`))
		case r.URL.Path == "/api/v1/ci/scans/abc":
			if atomic.AddInt32(&polls, 1) < 3 {
				_, _ = w.Write([]byte(`{"scan_id": "abc", "status": "processing"}`))
				return
			}
			_, _ = w.Write([]byte(`{"scan_id": "abc", "status": "done", "error": null, "url": "https://lf/scans/abc", "sarif_hash": "00",
				"baseline_scan_id": null, "gate": {"status": "failed", "results": [{"id": "no_new_critical_high", "name": "No new Critical or High", "passed": false, "message": "2 new findings ≥ high", "advisory": false}, {"id": "coverage_overall", "name": "Coverage", "passed": true, "message": "No coverage data", "advisory": false, "evaluated": false}]},
				"summary": {"new": {"critical": 0, "high": 2, "medium": 1, "low": 0, "info": 0}, "fixed": 3, "total_open": 41},
				"new_findings": [{"id": "f1", "fingerprint": "fp", "tool": "ruff", "rule_id": "S602", "severity": "high", "category": "lint", "kpi": "security", "message": "m", "file": "src/app.py", "start_line": 12, "end_line": 12, "url": "u"}]}`))
		case r.URL.Path == "/api/v1/ci/sbom":
			zr, _ := gzip.NewReader(r.Body)
			var body map[string]any
			_ = json.NewDecoder(zr).Decode(&body)
			if !reflect.DeepEqual(keys(body), []string{"content", "digest", "format", "image_ref"}) || body["format"] != "cyclonedx" {
				t.Errorf("sbom body %v", body)
			}
			_, _ = w.Write([]byte(`{"release_image_id": null, "stored": true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	ctx := context.Background()
	who, err := c.WhoAmI(ctx)
	if err != nil || who.ProjectID != "7" || who.RepositoryPath != "acme/shop" {
		t.Fatalf("%v %+v", err, who)
	}
	cfg, err := c.Config(ctx)
	if err != nil || !cfg.Tools["ruff"].Enabled || cfg.Tools["biome"].Enabled || cfg.ProfileVersion != "g3.p1" {
		t.Fatalf("%v %+v", err, cfg)
	}
	if h := cfg.DependencyHolds; len(h) != 2 || h[0].Name != "typescript" || h[0].Below == nil || *h[0].Below != "7" || h[1].Below != nil ||
		h[1].ExpiresAt == nil || h[0].Reason == "" {
		t.Fatalf("dependency holds %+v", h)
	}
	res, err := c.Wait(ctx, "abc", time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Gate.Status != "failed" || res.Summary.New.High != 2 || res.Summary.New.Total() != 3 || len(res.NewFindings) != 1 || res.NewFindings[0].StartLine != 12 {
		t.Fatalf("%+v", res)
	}
	if g := res.Gate.Results; len(g) != 2 || g[0].NotEvaluated() || !g[1].NotEvaluated() {
		t.Fatalf("evaluated flags: %+v", g)
	}
	sb, err := c.UploadSBOM(ctx, &SBOMRequest{ImageRef: "registry/app:1", Digest: "sha256:00", Format: "cyclonedx", Content: json.RawMessage(`{}`)})
	if err != nil || !sb.Stored || sb.ReleaseImageID != nil {
		t.Fatalf("%v %+v", err, sb)
	}
}

func TestWaitTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"scan_id": "abc", "status": "processing"}`))
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	if _, err := c.Wait(context.Background(), "abc", 0, nil); !errors.Is(err, ErrTimeout) {
		t.Fatalf("expected timeout, got %v", err)
	}
}

func TestNoServerURL(t *testing.T) {
	if _, err := New("", "x").WhoAmI(context.Background()); err == nil || !strings.Contains(err.Error(), EnvURL) {
		t.Fatal(err)
	}
}

func TestDoActorAndRetries(t *testing.T) {
	var calls atomic.Int32
	var actor string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		actor = r.Header.Get(HeaderActor)
		switch r.URL.Path {
		case "/fail":
			w.WriteHeader(http.StatusBadGateway)
		case "/busy":
			if n == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/invalid":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"detail":[{"loc":["body","name"],"msg":"Field required"},{"loc":["query","page"],"msg":"too small"}],"code":"invalid"}`))
		}
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	c.Actor = "Jane Doe"

	// A POST is not retried after a 5xx: the server may have done it.
	if err := c.Do(context.Background(), http.MethodPost, "/fail", map[string]string{"a": "b"}, nil); err == nil || calls.Load() != 1 {
		t.Fatalf("err %v, calls %d", err, calls.Load())
	}
	if actor != "Jane Doe" {
		t.Fatalf("actor %q", actor)
	}
	// A GET is.
	calls.Store(0)
	if err := c.Do(context.Background(), http.MethodGet, "/fail", nil, nil); err == nil || calls.Load() != int32(c.MaxRetries+1) {
		t.Fatalf("err %v, calls %d", err, calls.Load())
	}
	// 429 is retried for every method.
	calls.Store(0)
	var out map[string]bool
	if err := c.Do(context.Background(), http.MethodPost, "/busy", nil, &out); err != nil || !out["ok"] || calls.Load() != 2 {
		t.Fatalf("err %v, calls %d", err, calls.Load())
	}
	err := c.Do(context.Background(), http.MethodPost, "/invalid", nil, nil)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Detail != "name: Field required; page: too small" || ae.Code != "invalid" {
		t.Fatalf("%v", err)
	}
}

func TestEventRefs(t *testing.T) {
	var acc ScanAccepted
	if err := json.Unmarshal([]byte(`{"scan_id":"s","status":"done","url":"u","events":["e1",{"id":"e2","type":"gate_failed","prompt":"Fix it"}]}`), &acc); err != nil {
		t.Fatal(err)
	}
	if len(acc.Events) != 2 || acc.Events[0].ID != "e1" || acc.Events[1].Prompt != "Fix it" || strings.Join(EventIDs(acc.Events), ",") != "e1,e2" {
		t.Fatalf("%+v", acc.Events)
	}
	// The current shape (ScanAccepted / CiScanResult): RaisedEvent objects and the gate's prompt.
	var res ScanResult
	if err := json.Unmarshal([]byte(`{"scan_id":"s","status":"done","url":"u","gate":{"status":"failed","results":[]},"summary":{},"new_findings":[],
		"events":[{"id":"e2","type":"gate_failed","summary":"The gate failed","handoff":"Fix it: leuchtfeuer prompt e2","prompt":"# Fix it"}],"prompt":"# Fix it"}`), &res); err != nil {
		t.Fatal(err)
	}
	if e := res.Events[0]; e.Type != "gate_failed" || e.Summary != "The gate failed" || e.Handoff == "" || res.Prompt != "# Fix it" {
		t.Fatalf("%+v", res)
	}
	if err := json.Unmarshal([]byte(`{"scan_id":"s","status":"processing","url":"u","events":[],"prompt":null}`), &acc); err != nil || acc.Prompt != "" {
		t.Fatalf("%v %+v", err, acc)
	}
}

// closedURL is the URL of a loopback port nothing listens on.
func closedURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := "http://" + ln.Addr().String()
	_ = ln.Close()
	return u
}

func TestRefusedConnection(t *testing.T) {
	u := closedURL(t)
	// Interactive commands fail at once with a short message.
	c := testClient(u)
	c.FailFast = true
	slept := 0
	c.Sleep = func(context.Context, time.Duration) error { slept++; return nil }
	_, err := c.WhoAmI(context.Background())
	var ue *UnreachableError
	if !errors.As(err, &ue) || ue.Cause != "connection refused" || !ue.Permanent || slept != 0 {
		t.Fatalf("err=%v slept=%d", err, slept)
	}
	// Go's own wording stays after the short cause: the server matches it in CI logs.
	if want := "cannot reach " + u + " (connection refused): dial tcp "; !strings.HasPrefix(err.Error(), want) ||
		!strings.HasSuffix(err.Error(), "connect: connection refused") || strings.Contains(err.Error(), "/api/") {
		t.Fatalf("message %q, want %q…", err.Error(), want)
	}
	// CI uploads retry it (the server may be restarting) and say how often they tried.
	c = testClient(u)
	c.MaxRetries = 2
	_, err = c.WhoAmI(context.Background())
	if !errors.As(err, &ue) || ue.Attempts != 3 || !strings.Contains(err.Error(), "gave up after 3 attempts") {
		t.Fatalf("err=%v", err)
	}
}

func TestUnknownHostAndTLSAreNotRetried(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	// https:// against a plain HTTP server: a TLS failure, never retried.
	c := testClient(strings.Replace(srv.URL, "http://", "https://", 1))
	c.MaxRetries = 3
	_, err := c.WhoAmI(context.Background())
	var ue *UnreachableError
	if !errors.As(err, &ue) || !strings.Contains(ue.Cause, "plain HTTP") || ue.Attempts != 1 {
		t.Fatalf("err=%v", err)
	}
	ue = (&Client{BaseURL: "https://nowhere.invalid"}).unreachable(&url.Error{Op: "Get", URL: "https://nowhere.invalid/x",
		Err: &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "nowhere.invalid", IsNotFound: true}}})
	if ue.Cause != "unknown host nowhere.invalid" || !ue.Permanent || strings.Contains(ue.Error(), "/x") {
		t.Fatalf("%+v %v", ue, ue)
	}
}

func TestTimeoutIsRetriedAndNamed(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	c := testClient(srv.URL)
	c.FailFast = true
	c.MaxRetries = 1
	c.HTTP.Timeout = 50 * time.Millisecond
	_, err := c.WhoAmI(context.Background())
	var ue *UnreachableError
	if !errors.As(err, &ue) || !ue.Timeout || ue.Cause != "no answer within 50ms" || calls.Load() != 2 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestGaveUpWording(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	c.MaxRetries = 0
	_, err := c.WhoAmI(context.Background())
	if err == nil || !strings.Contains(err.Error(), "gave up after 1 attempt)") || strings.Contains(err.Error(), "1 attempts") {
		t.Fatalf("err=%v", err)
	}
	if _, err := New("localhost:8000", "x").WhoAmI(context.Background()); err == nil || !strings.Contains(err.Error(), `invalid server URL "localhost:8000"`) {
		t.Fatalf("err=%v", err)
	}
}
