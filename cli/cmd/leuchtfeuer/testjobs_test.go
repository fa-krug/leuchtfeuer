package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

func TestCollectTestJobsReadsTheRecordedResults(t *testing.T) {
	root := t.TempDir()
	write := func(job, content string) {
		dir := filepath.Join(root, ".leuchtfeuer", "tests", job)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("unit-0", "failure\n")
	write("unit-1", "success\n")
	write("python", "failed allowed\n")
	write("empty", "\n")
	if err := os.MkdirAll(filepath.Join(root, ".leuchtfeuer", "tests", "skipped", "lcov"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := collectTestJobs(root, catalog.Default().Tests.ReportsDir)
	want := []upload.TestJob{
		{ID: "python", Status: "failed", AllowFailure: true},
		{ID: "unit-0", Status: "failure"},
		{ID: "unit-1", Status: "success"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("test jobs = %+v, want %+v", got, want)
	}
	if catalog.Default().Tests.ReportsDir != ".leuchtfeuer/tests" {
		t.Fatalf("reports dir = %q", catalog.Default().Tests.ReportsDir)
	}
}

// The test jobs' reports reach the server also when .leuchtfeuer.yml lists none (a file written before
// the test jobs were added): the globs of the formats present, each file once.
func TestTestJobReportsAreCollectedWithoutConfig(t *testing.T) {
	root := t.TempDir()
	for rel, content := range map[string]string{
		".leuchtfeuer/tests/test/lcov/js-1-1.info":   "SF:server/src/a.ts\nDA:1,1\nend_of_record\n",
		".leuchtfeuer/tests/test-2/lcov/js-1-1.info": "SF:relay/src/b.ts\nDA:1,0\nend_of_record\n",
		".leuchtfeuer/tests/test/junit/vitest-1.xml": "<testsuites/>",
		".leuchtfeuer/tests/go-cli/junit/go-1.xml":   "<testsuites/>",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	junit, coverage := testJobReports(root, catalog.Default().Tests.ReportsDir)
	if !reflect.DeepEqual(junit, []string{".leuchtfeuer/tests/*/junit/*.xml"}) ||
		!reflect.DeepEqual(coverage, []config.CoverageReport{{Format: "lcov", Path: ".leuchtfeuer/tests/*/lcov/*.info"}}) {
		t.Fatalf("globs: %v %v", junit, coverage)
	}
	// Every job's JUnit report (Vitest, gotestsum), each once.
	reports, err := collectJUnit(root, appendNew([]string{".leuchtfeuer/tests/*/junit/*.xml"}, junit, func(p string) string { return p }))
	if err != nil || len(reports) != 2 {
		t.Fatalf("junit %d reports: %v", len(reports), err)
	}
	// Listed in .leuchtfeuer.yml as well: still each report once.
	listed := []config.CoverageReport{{Format: "lcov", Path: ".leuchtfeuer/tests/*/lcov/*.info"}, {Format: "lcov", Path: ".leuchtfeuer/tests/test/lcov/*.info"}}
	all := appendNew(listed, coverage, func(r config.CoverageReport) string { return r.Path })
	got, err := collectCoverage(root, all)
	if err != nil || len(got) != 2 || len(all) != 2 {
		t.Fatalf("coverage %d reports from %d globs: %v", len(got), len(all), err)
	}
	if junit, coverage := testJobReports(t.TempDir(), ""); junit != nil || coverage != nil {
		t.Fatalf("no test jobs: %v %v", junit, coverage)
	}
}
