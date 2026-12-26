package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

func runs(t *testing.T) []upload.RunUpload {
	t.Helper()
	r := sarif.NewRun("Ruff", "0.17.5", "")
	r.EnsureRule(sarif.RuleSpec{ID: "S602"})
	r.Results = []*sarif.Result{
		sarif.NewResult("S602", "error", "subprocess call: check for execution of untrusted input,\nsecond line", "src/a, b.py", 3, 1, 4, 0),
		sarif.NewResult("E501", "warning", "Line too long", "src/b.py", 10, 1, 0, 0),
		sarif.NewResult("D100", "note", "Missing docstring", "src/b.py", 1, 1, 0, 0),
	}
	r.Results[2].Suppressions = []*sarif.Suppression{{Kind: "inSource", Justification: "generated"}}
	normalize.Run(r, normalize.Options{Root: t.TempDir(), Tool: "ruff"})
	g := sarif.NewRun("grype", "0.121.3", "")
	g.EnsureRule(sarif.RuleSpec{ID: "CVE-2026-1", Properties: map[string]any{"security-severity": "9.8"}})
	g.Results = []*sarif.Result{sarif.NewResult("CVE-2026-1", "error", "pkg 1.0 is vulnerable", "requirements.txt", 1, 0, 0, 0)}
	normalize.Run(g, normalize.Options{Root: t.TempDir(), Tool: "grype"})
	return []upload.RunUpload{{Tool: "ruff", Category: "lint", SARIF: sarif.NewLog(r)}, {Tool: "grype", Category: "sca", SARIF: sarif.NewLog(g)}}
}

func TestCollectAndSeverity(t *testing.T) {
	rs := runs(t)
	fs := Collect(rs, nil)
	if len(fs) != 4 {
		t.Fatal(len(fs))
	}
	if fs[0].Tool != "grype" || fs[0].Severity != "critical" {
		t.Fatalf("security-severity 9.8 must be critical and sorted first: %+v", fs[0])
	}
	counts, sup := Counts(fs)
	// ruff is a lint tool: error → medium, warning → low.
	if counts["critical"] != 1 || counts["high"] != 0 || counts["medium"] != 1 || counts["low"] != 1 || sup != 1 {
		t.Fatalf("%v %d", counts, sup)
	}
	// Server findings override severity and mark findings as new.
	srv := &upload.ScanResult{NewFindings: []upload.Finding{{Fingerprint: fs[2].Fingerprint, Severity: "low", URL: "https://lf/f/1"}}}
	fs2 := Collect(rs, srv)
	found := false
	for _, f := range fs2 {
		if f.Fingerprint == fs[2].Fingerprint {
			found = f.New && f.Severity == "low" && f.URL == "https://lf/f/1"
		}
	}
	if !found {
		t.Fatal("server override not applied")
	}
}

func TestGitLabCodeQuality(t *testing.T) {
	issues := GitLabCodeQuality(Collect(runs(t), nil))
	if len(issues) != 3 {
		t.Fatalf("suppressed findings are not reported: %d", len(issues))
	}
	b, _ := json.Marshal(issues)
	var generic []map[string]any
	_ = json.Unmarshal(b, &generic)
	first := generic[0]
	for _, k := range []string{"description", "check_name", "fingerprint", "severity", "location"} {
		if _, ok := first[k]; !ok {
			t.Fatalf("missing %s in %v", k, first)
		}
	}
	if first["severity"] != "blocker" || first["check_name"] != "grype:CVE-2026-1" {
		t.Fatal(first)
	}
	loc := first["location"].(map[string]any)
	if loc["path"] != "requirements.txt" || loc["lines"].(map[string]any)["begin"] != float64(1) {
		t.Fatal(loc)
	}
	if GitLabCodeQuality(nil) == nil {
		t.Fatal("empty report must be [] not null")
	}
	for in, out := range map[string]string{"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"} {
		if GitLabSeverity(in) != out {
			t.Error(in)
		}
	}
}

func TestGitHubAnnotations(t *testing.T) {
	var buf bytes.Buffer
	GitHubAnnotations(&buf, Collect(runs(t), nil))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%q", buf.String())
	}
	if !strings.HasPrefix(lines[0], "::error file=requirements.txt,line=1,title=grype CVE-2026-1 (critical)::pkg 1.0 is vulnerable") {
		t.Fatal(lines[0])
	}
	want := "::warning file=src/a%2C b.py,line=3,endLine=4,title=ruff S602 (medium)::subprocess call: check for execution of untrusted input,%0Asecond line"
	if lines[1] != want {
		t.Fatalf("\n got %s\nwant %s", lines[1], want)
	}
	if !strings.HasPrefix(lines[2], "::notice file=src/b.py,line=10") {
		t.Fatal(lines[2])
	}
}

func TestText(t *testing.T) {
	fs := Collect(runs(t), nil)
	counts, sup := Counts(fs)
	target := "main"
	r := &Report{CLIVersion: "0.1.0", CatalogVersion: "2026.11.0", CommitSHA: strings.Repeat("a", 40), Branch: "feature/x", TargetBranch: &target,
		SARIFHash: "00ff", Counts: counts, Suppressed: sup, Findings: fs,
		Tools:    []ToolSummary{{Tool: "ruff", Version: "0.17.5", Status: "ok", Results: 3, Suppressed: 1}, {Tool: "gosec", Status: "failed", Message: "gosec not found\nmore"}, {Tool: "tsc", Status: "skipped", Message: "no tsconfig.json"}},
		Warnings: []string{"src/a.py:3: leuchtfeuer:ignore x has no reason"}}
	var buf bytes.Buffer
	Text(&buf, r, 10)
	out := buf.String()
	for _, want := range []string{"aaaaaaaaaaaa on feature/x → main", "✓ ruff", "✗ gosec", "failed: gosec not found", "– tsc", "critical 1, high 0, medium 1, low 1", "sha256:00ff", "! src/a.py:3", "CRITICAL requirements.txt:1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	r.Server = &upload.ScanResult{Status: "done", URL: "https://lf/s/1", Gate: upload.Gate{Status: "failed", Results: []upload.GateResult{{Name: "No new Critical or High", Passed: false, Message: "2 new findings ≥ high"}, {Name: "Coverage", Passed: true, Message: "No coverage data", Evaluated: new(false)}, {Name: "Old server gate", Passed: true, Message: "ok"}}},
		Summary: upload.Summary{New: upload.Severity{High: 2}, Fixed: 3, TotalOpen: 41}, NewFindings: []upload.Finding{{Severity: "high", File: "a.py", StartLine: 3, Tool: "ruff", RuleID: "S602", Message: "m"}}}
	buf.Reset()
	Text(&buf, r, 10)
	out = buf.String()
	for _, want := range []string{"Quality gate: FAILED", "✗ No new Critical or High: 2 new findings ≥ high", "– Coverage: not evaluated (No coverage data)", "✓ Old server gate: ok", "high 2", "fixed 3", "HIGH     a.py:3", "Details: https://lf/s/1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}
