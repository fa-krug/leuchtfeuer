package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

var update = flag.Bool("update", false, "rewrite golden files")

// goldenRequest is a merge request scan of the normalizer's golden SARIF (bandit), as the CLI
// uploads it. The backend's tests post testdata/scan-request.golden.json to the server, so both
// sides agree on the payload.
func goldenRequest(t *testing.T) *ScanRequest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "normalize", "testdata", "golden.sarif.json"))
	if err != nil {
		t.Fatal(err)
	}
	var log sarif.Log
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	return &ScanRequest{
		CommitSHA:      strings.Repeat("c", 40),
		Branch:         "feature/eval",
		TargetBranch:   s("main"),
		MergeBaseSHA:   s(strings.Repeat("a", 40)),
		MRID:           s("12"),
		PipelineID:     s("4711"),
		PipelineURL:    s("https://gitlab.example.com/group/demo-api/-/pipelines/4711"),
		Trigger:        s(TriggerMergeRequest),
		CLIVersion:     "0.1.0",
		CatalogVersion: "2026.11.0",
		ToolVersions:   map[string]string{"bandit": "1.8.6"},
		DBVersions:     map[string]string{},
		Runs:           []RunUpload{{Tool: "bandit", Category: "sast", SARIF: &log}},
		JUnit:          []FileContent{{Path: "reports/junit.xml", Content: `<testsuite tests="2"><testcase name="ok"/><testcase name="bad"><failure message="boom"/></testcase></testsuite>`}},
		Coverage:       []CoverageContent{{Format: "lcov", Path: "coverage/lcov.info", Content: "SF:src/app.py\nDA:9,1\nDA:14,0\nend_of_record\n"}},
		TestJobs:       []TestJob{{ID: "python", Status: "success"}},
		ChangedLines:   map[string][][2]int{"src/app.py": {{9, 9}, {14, 14}}},
		Stats:          Stats{Files: 2, LOC: 18},
	}
}

func TestGoldenScanRequest(t *testing.T) {
	got, err := json.MarshalIndent(goldenRequest(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "scan-request.golden.json")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("scan request differs from %s (go test ./internal/upload -update)\n got: %s", path, got)
	}
}

func TestBusyServerIsWaitedForUntilBusyUntil(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) <= 6 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"busy","code":"rate_limited"}`))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"scan_id":"7","status":"done","url":"u"}`))
	}))
	defer srv.Close()

	c := testClient(srv.URL)
	c.MaxRetries = 1
	var slept []time.Duration
	c.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	if _, err := c.UploadScan(context.Background(), goldenRequest(t)); err == nil || calls != 2 {
		t.Fatalf("without BusyUntil only MaxRetries: err=%v calls=%d", err, calls)
	}

	atomic.StoreInt32(&calls, 0)
	slept = nil
	c.BusyUntil = time.Now().Add(time.Hour)
	acc, err := c.UploadScan(context.Background(), goldenRequest(t))
	if err != nil || acc.ScanID != "7" || calls != 7 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	for _, d := range slept {
		if d < 30*time.Second {
			t.Fatalf("Retry-After not honoured: %v", slept)
		}
	}

	atomic.StoreInt32(&calls, 0)
	c.BusyUntil = time.Now().Add(10 * time.Second) // shorter than Retry-After: gives up
	if _, err := c.UploadScan(context.Background(), goldenRequest(t)); err == nil || calls != 2 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}
