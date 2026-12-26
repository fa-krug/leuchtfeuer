package normalize

import (
	"bytes"
	"encoding/json"
	"flag"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

var update = flag.Bool("update", false, "rewrite golden files")

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", "repo"))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func loadRaw(t *testing.T, root string) *sarif.Run {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "raw.sarif.json"))
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("@ROOT@"), []byte(filepath.ToSlash(root)))
	l, err := sarif.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return l.Runs[0]
}

func goldenOpts(root string) Options {
	return Options{
		Root:    root,
		Tool:    "bandit",
		Exclude: []string{"generated"},
		Ignores: []config.Ignore{{Rule: "ruff:*", Reason: "not relevant"}},
	}
}

func normalized(t *testing.T, run *sarif.Run, opts Options) ([]byte, string, []string) {
	t.Helper()
	warnings := Run(run, opts)
	h, b, err := Hash(sarif.NewLog(run))
	if err != nil {
		t.Fatal(err)
	}
	return b, h, warnings
}

func TestGolden(t *testing.T) {
	root := repoRoot(t)
	out, hash, warnings := normalized(t, loadRaw(t, root), goldenOpts(root))
	golden := filepath.Join("testdata", "golden.sarif.json")
	if *update {
		if err := os.WriteFile(golden, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run `go test ./internal/normalize -update`)", err)
	}
	if !bytes.Equal(bytes.TrimSuffix(want, []byte("\n")), out) {
		t.Fatalf("normalized output differs from golden file:\n got: %s\nwant: %s", out, want)
	}
	s := string(out)
	for _, forbidden := range []string{root, "TimeUtc", "guid", "Guid", "runner-abc-123", "gitlab-runner", "processId", "ruleIndex", "artifacts", "B999", "metrics", "generated/gen.py", "node_modules", `"index"`} {
		if strings.Contains(s, forbidden) {
			t.Errorf("normalized output contains %q", forbidden)
		}
	}
	for _, required := range []string{`"uriBaseId":"%SRCROOT%"`, `"originalUriBaseIds":{"%SRCROOT%"`, `"executionSuccessful":true`, `"leuchtfeuer/v1"`, `"kind":"inSource"`} {
		if !strings.Contains(s, required) {
			t.Errorf("normalized output lacks %s", required)
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "src/app.py:13") || !strings.Contains(warnings[0], "no reason") {
		t.Errorf("warnings: %v", warnings)
	}
	if len(hash) != 64 {
		t.Fatal(hash)
	}
}

func TestReproducibleUnderShuffleAndRerun(t *testing.T) {
	root := repoRoot(t)
	ref, refHash, _ := normalized(t, loadRaw(t, root), goldenOpts(root))
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 25; i++ {
		run := loadRaw(t, root)
		rng.Shuffle(len(run.Results), func(a, b int) { run.Results[a], run.Results[b] = run.Results[b], run.Results[a] })
		rules := run.Tool.Driver.Rules
		rng.Shuffle(len(rules), func(a, b int) { rules[a], rules[b] = rules[b], rules[a] })
		out, h, _ := normalized(t, run, goldenOpts(root))
		if !bytes.Equal(out, ref) || h != refHash {
			t.Fatalf("shuffle %d produced different output", i)
		}
	}
	// Normalizing already normalized SARIF is a no-op (idempotent).
	l, err := sarif.Parse(ref)
	if err != nil {
		t.Fatal(err)
	}
	out, h, _ := normalized(t, l.Runs[0], goldenOpts(root))
	if !bytes.Equal(out, ref) || h != refHash {
		t.Fatalf("second normalization changed the output:\n%s\n%s", out, ref)
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fp(r *sarif.Result) string { return r.PartialFingerprints[FingerprintKey] }

func TestFingerprintStableUnderLineShift(t *testing.T) {
	dir := t.TempDir()
	code := "def f(cmd):\n    return eval(cmd)\n"
	writeFile(t, dir, "a.py", code)
	run := sarif.NewRun("Bandit", "1", "")
	run.Results = []*sarif.Result{sarif.NewResult("B307", "warning", "eval", "a.py", 2, 12, 2, 21)}
	Run(run, Options{Root: dir, Tool: "bandit"})
	before := fp(run.Results[0])

	// Same code, 3 lines further down and re-indented.
	dir2 := t.TempDir()
	writeFile(t, dir2, "a.py", "import os\n\n\ndef f(cmd):\n        return   eval(cmd)\n")
	run2 := sarif.NewRun("Bandit", "1", "")
	run2.Results = []*sarif.Result{sarif.NewResult("B307", "warning", "eval at line 5", "a.py", 5, 16, 5, 25)}
	Run(run2, Options{Root: dir2, Tool: "bandit"})
	if fp(run2.Results[0]) != before {
		t.Fatal("line shift / whitespace changed the fingerprint")
	}

	// Different tool, rule or file → different fingerprint.
	run3 := sarif.NewRun("Bandit", "1", "")
	run3.Results = []*sarif.Result{sarif.NewResult("B308", "warning", "eval", "a.py", 2, 12, 2, 21)}
	Run(run3, Options{Root: dir, Tool: "bandit"})
	if fp(run3.Results[0]) == before {
		t.Fatal("rule id must be part of the fingerprint")
	}

	// Expected value: tool \0 rule \0 uri \0 sha256(region).
	want := SHA256Hex("bandit\x00B307\x00a.py\x00" + SHA256Hex("return eval(cmd)"))
	if before != want {
		t.Fatalf("fingerprint %s, want %s", before, want)
	}
}

func TestFingerprintFallsBackToMessage(t *testing.T) {
	run := sarif.NewRun("grype", "1", "")
	run.Results = []*sarif.Result{sarif.NewResult("CVE-1", "error", "  pkg   1.0  vulnerable ", "missing/requirements.txt", 3, 0, 0, 0)}
	Run(run, Options{Root: t.TempDir(), Tool: "grype"})
	want := SHA256Hex("grype\x00CVE-1\x00missing/requirements.txt\x00" + SHA256Hex("pkg 1.0 vulnerable"))
	if fp(run.Results[0]) != want {
		t.Fatal("message fallback not used")
	}
}

func TestRegionCappedAt20Lines(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString("line\n")
	}
	writeFile(t, dir, "x.go", b.String())
	res := sarif.NewResult("r", "note", "m", "x.go", 1, 0, 40, 0)
	got, ok := RegionText(NewFiles(dir), res)
	if !ok || got != strings.TrimSpace(strings.Repeat("line ", 20)) {
		t.Fatalf("region: %q", got)
	}
}

func TestDuplicateFingerprintsGetOccurrenceIndex(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.js", "x()\nx()\nx()\n")
	mk := func() *sarif.Run {
		run := sarif.NewRun("ESLint", "1", "")
		run.Results = []*sarif.Result{
			sarif.NewResult("no-x", "warning", "x", "a.js", 3, 1, 0, 0),
			sarif.NewResult("no-x", "warning", "x", "a.js", 1, 1, 0, 0),
			sarif.NewResult("no-x", "warning", "x", "a.js", 2, 1, 0, 0),
		}
		return run
	}
	run := mk()
	Run(run, Options{Root: dir, Tool: "eslint"})
	seen := map[string]bool{}
	for _, r := range run.Results {
		seen[fp(r)] = true
	}
	if len(seen) != 3 {
		t.Fatal("duplicate fingerprints must be made distinct")
	}
	base := SHA256Hex("eslint\x00no-x\x00a.js\x00" + SHA256Hex("x()"))
	if fp(run.Results[0]) != base {
		t.Fatal("first occurrence keeps the plain fingerprint")
	}
	if fp(run.Results[1]) != SHA256Hex("eslint\x00no-x\x00a.js\x00"+SHA256Hex("x()")+"\x001") {
		t.Fatal("second occurrence gets index 1")
	}
	if l, _ := run.Results[0].Lines(); l != 1 {
		t.Fatal("results must be sorted by line")
	}
	run2 := mk()
	run2.Results[0], run2.Results[2] = run2.Results[2], run2.Results[0]
	Run(run2, Options{Root: dir, Tool: "eslint"})
	for i := range run.Results {
		if fp(run.Results[i]) != fp(run2.Results[i]) {
			t.Fatal("occurrence index must not depend on input order")
		}
	}
}

func TestSecretMasking(t *testing.T) {
	dir := t.TempDir()
	const secret = "AKIA" + "Z7Q3XW5NV2LKP4TR"
	writeFile(t, dir, "cfg.py", "key = \""+secret+"\"\n")
	run := sarif.NewRun("gitleaks", "8.30.1", "")
	res := sarif.NewResult("aws-access-token", "error", "aws-access-token has detected secret "+secret+" for file cfg.py.", "cfg.py", 1, 8, 1, 28)
	res.Locations[0].PhysicalLocation.Region.Snippet = &sarif.ArtifactContent{Text: secret}
	res.Locations[0].PhysicalLocation.ContextRegion = &sarif.Region{StartLine: 1, Snippet: &sarif.ArtifactContent{Text: "key = \"" + secret + "\""}}
	res.Properties = map[string]any{"Match": "key = \"" + secret + "\"", "Secret": secret, "tags": []any{"aws"}}
	res.PartialFingerprints = map[string]string{"commitSha": "abc", "email": "dev@example.com", "author": "Dev", "date": "2026-01-01", "commitMessage": "oops"}
	run.Results = []*sarif.Result{res}
	Run(run, Options{Root: dir, Tool: "gitleaks", Category: "secrets"})
	out, _ := Canonical(run)
	if strings.Contains(string(out), secret) {
		t.Fatalf("raw secret leaked: %s", out)
	}
	for _, f := range []string{"dev@example.com", "oops", `"Match"`, `"Secret"`} {
		if strings.Contains(string(out), f) {
			t.Errorf("output contains %s", f)
		}
	}
	r := run.Results[0]
	if r.Locations[0].PhysicalLocation.Region.Snippet.Text != MaskedSnippet || r.Locations[0].PhysicalLocation.ContextRegion.Snippet.Text != MaskedSnippet {
		t.Fatal("snippets not masked")
	}
	if r.Properties[SecretHashKey] != SHA256Hex(secret) {
		t.Fatalf("secret hash: %v", r.Properties)
	}
	if r.PartialFingerprints["commitSha"] != "abc" {
		t.Fatal("commit sha should be kept")
	}
	// Fingerprint follows the secret, not the line.
	if fp(r) != SHA256Hex("gitleaks\x00aws-access-token\x00cfg.py\x00"+SHA256Hex(SHA256Hex(secret))) {
		t.Fatal("secret fingerprint")
	}
}

func TestSecretLookupAndRedactedInput(t *testing.T) {
	run := sarif.NewRun("gitleaks", "8.30.1", "")
	res := sarif.NewResult("generic-api-key", "error", "generic-api-key has detected secret for file a.env.", "a.env", 2, 1, 2, 30)
	res.Locations[0].PhysicalLocation.Region.Snippet = &sarif.ArtifactContent{Text: "REDACTED"}
	run.Results = []*sarif.Result{res}
	Run(run, Options{Root: t.TempDir(), Tool: "gitleaks", Secret: func(r *sarif.Result) string {
		if r.URI() == "a.env" {
			return "s3cr3t-value"
		}
		return ""
	}})
	if run.Results[0].Properties[SecretHashKey] != SHA256Hex("s3cr3t-value") {
		t.Fatal("lookup not used")
	}
	if run.Results[0].Locations[0].PhysicalLocation.Region.Snippet.Text != MaskedSnippet {
		t.Fatal("REDACTED must become ****")
	}
	// Without any source of the raw secret there is no hash, but masking still happens.
	run2 := sarif.NewRun("custom", "1", "")
	r2 := sarif.NewResult("x", "error", "m", "b.txt", 1, 0, 0, 0)
	r2.Locations[0].PhysicalLocation.Region.Snippet = &sarif.ArtifactContent{Text: "REDACTED"}
	run2.Results = []*sarif.Result{r2}
	Run(run2, Options{Root: t.TempDir(), Tool: "custom", Category: "secrets"})
	if _, ok := run2.Results[0].Properties[SecretHashKey]; ok {
		t.Fatal("no hash expected")
	}
}

func TestInlineSuppressionSyntaxes(t *testing.T) {
	cases := []struct {
		name, line, above string
		suppressed        bool
		reason            string
	}{
		{"hash same line", `x = 1  # leuchtfeuer:ignore eslint:no-foo long URL`, "", true, "long URL"},
		{"slash same line", `foo(); // leuchtfeuer:ignore no-foo legacy API`, "", true, "legacy API"},
		{"block comment", `foo(); /* leuchtfeuer:ignore no-foo   generated code */`, "", true, "generated code"},
		{"sql dashes", `SELECT * FROM t; -- leuchtfeuer:ignore *:no-foo reviewed by DBA`, "", true, "reviewed by DBA"},
		{"html", `<b>x</b> <!-- leuchtfeuer:ignore no-foo design decision -->`, "", true, "design decision"},
		{"line above", `foo();`, `  // leuchtfeuer:ignore eslint:no-* whole family is noisy here`, true, "whole family is noisy here"},
		{"no reason", `foo(); // leuchtfeuer:ignore no-foo`, "", false, ""},
		{"other rule", `foo(); // leuchtfeuer:ignore no-bar because`, "", false, ""},
		{"other tool", `foo(); // leuchtfeuer:ignore ruff:no-foo because`, "", false, ""},
		{"not a comment", `print("leuchtfeuer:ignore no-foo because")`, "", false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			content := c.above + "\n" + c.line + "\n"
			writeFile(t, dir, "f.txt", content)
			run := sarif.NewRun("ESLint", "1", "")
			run.Results = []*sarif.Result{sarif.NewResult("no-foo", "error", "m", "f.txt", 2, 1, 0, 0)}
			warnings := Run(run, Options{Root: dir, Tool: "eslint"})
			s := run.Results[0].Suppressions
			if c.suppressed != (len(s) == 1) {
				t.Fatalf("suppressed=%v want %v (%v)", len(s) == 1, c.suppressed, warnings)
			}
			if c.suppressed && (s[0].Kind != SuppressInSource || s[0].Justification != c.reason) {
				t.Fatalf("suppression %+v", s[0])
			}
			if c.name == "no reason" && len(warnings) != 1 {
				t.Fatalf("expected a warning, got %v", warnings)
			}
		})
	}
}

func TestExternalSuppressionAndExclude(t *testing.T) {
	run := sarif.NewRun("Ruff", "1", "")
	run.Results = []*sarif.Result{
		sarif.NewResult("S105", "error", "password", "tests/test_a.py", 1, 0, 0, 0),
		sarif.NewResult("S105", "error", "password", "src/a.py", 1, 0, 0, 0),
		sarif.NewResult("E501", "error", "long", "vendor/lib/x.py", 1, 0, 0, 0),
		sarif.NewResult("E501", "error", "long", "src/gen/x_pb2.py", 1, 0, 0, 0),
	}
	Run(run, Options{
		Root: t.TempDir(), Tool: "ruff",
		Exclude: []string{"vendor", "**/*_pb2.py"},
		Ignores: []config.Ignore{{Rule: "ruff:S1*", Paths: []string{"tests/**"}, Reason: "fake passwords are fine in tests"}},
	})
	if len(run.Results) != 2 {
		t.Fatalf("excluded results must be dropped, got %d", len(run.Results))
	}
	for _, r := range run.Results {
		if r.URI() == "tests/test_a.py" {
			if len(r.Suppressions) != 1 || r.Suppressions[0].Kind != SuppressExternal || r.Suppressions[0].Justification != "fake passwords are fine in tests" {
				t.Fatalf("external suppression missing: %+v", r.Suppressions)
			}
		} else if len(r.Suppressions) != 0 {
			t.Fatal("src/a.py must not be suppressed")
		}
	}
}

func TestTestFileRulesDroppedInTestFiles(t *testing.T) {
	for _, tc := range []struct {
		tool, rule, uri string
		kept            bool
	}{
		{"bandit", "B101", "tests/test_api.py", false},
		{"bandit", "B101", "pkg/sub/tests/helpers.py", false},
		{"bandit", "B101", "app/test_models.py", false},
		{"bandit", "B101", "app/models_test.py", false},
		{"bandit", "B101", "conftest.py", false},
		{"ruff", "S101", "src/app/tests/test_x.py", false},
		{"bandit", "B101", "app/models.py", true},       // an assert in production code still counts
		{"bandit", "B101", "app/contest.py", true},      // not a test file by name
		{"bandit", "B105", "tests/test_api.py", true},   // other rules count in tests
		{"opengrep", "B101", "tests/test_api.py", true}, // the rule id belongs to its tool
	} {
		run := sarif.NewRun(tc.tool, "1", "")
		run.Results = []*sarif.Result{sarif.NewResult(tc.rule, "warning", "msg", tc.uri, 1, 0, 0, 0)}
		Run(run, Options{Root: t.TempDir(), Tool: tc.tool})
		if kept := len(run.Results) == 1; kept != tc.kept {
			t.Errorf("%s %s in %s: kept=%v, want %v", tc.tool, tc.rule, tc.uri, kept, tc.kept)
		}
	}
}

func TestIsTestFile(t *testing.T) {
	for uri, want := range map[string]bool{
		"tests/a.py": true, "test/a.go": true, "web/src/__tests__/a.js": true, "spec/models/a_spec.rb": true,
		"a_test.go": true, "web/a.test.ts": true, "web/a.spec.js": true, "lib/test_util.py": true,
		"src/a.py": false, "src/testing.py": false, "latest/a.py": false, "contest.py": false, "": false,
	} {
		if got := IsTestFile(uri); got != want {
			t.Errorf("IsTestFile(%q) = %v, want %v", uri, got, want)
		}
	}
}

func TestURINormalization(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", "x==1\n")
	n := newNormalizer(Options{Root: dir})
	n.bases = map[string]string{"SRC": "file://" + filepath.ToSlash(dir) + "/src/"}
	d := filepath.ToSlash(dir)
	cases := map[[2]string]string{
		{"file://" + d + "/a/b.py", ""}: "a/b.py",
		{"file:" + d + "/a/b.py", ""}:   "a/b.py",
		{d + "/a/../c.py", ""}:          "c.py",
		{"./a/b.py", ""}:                "a/b.py",
		{"/requirements.txt", ""}:       "requirements.txt",
		{"/usr/lib/python3/x.py", ""}:   "usr/lib/python3/x.py",
		{"x.py", "SRC"}:                 "src/x.py",
		{"my%20file.py", ""}:            "my file.py",
		{"a\\b.py", ""}:                 "a/b.py",
		{"file://" + d + "/", ""}:       "",
		{"lib/x.py", sarif.SrcRoot}:     "lib/x.py",
	}
	for in, want := range cases {
		if got := n.relURI(in[0], in[1]); got != want {
			t.Errorf("relURI(%q,%q) = %q, want %q", in[0], in[1], got, want)
		}
	}
	if got := n.scrub("see " + d + "/a.py and " + d + "-other/x and " + d); got != "see a.py and "+d+"-other/x and ." {
		t.Errorf("scrub: %q", got)
	}
}

func TestRuleMatches(t *testing.T) {
	cases := []struct {
		p, tool, rule string
		want          bool
	}{
		{"ruff:S101", "ruff", "S101", true},
		{"S101", "ruff", "S101", true},
		{"ruff:*", "ruff", "E501", true},
		{"opengrep:*", "ruff", "E501", false},
		{"*", "x", "y", true},
		{"lint/*/noDebugger", "biome", "lint/suspicious/noDebugger", true},
		{"ruff:S1*1", "ruff", "S1011", true},
		{"ruff:S1*2", "ruff", "S1011", false},
		{"", "ruff", "S101", false},
	}
	for _, c := range cases {
		if got := RuleMatches(c.p, c.tool, c.rule); got != c.want {
			t.Errorf("RuleMatches(%q,%q,%q)=%v", c.p, c.tool, c.rule, got)
		}
	}
}

func TestCanonical(t *testing.T) {
	b, err := Canonical(map[string]any{"b": 1, "a": []any{"<x>", 2.5}, "c": map[string]any{"z": true, "y": nil}})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"a":["<x>",2.5],"b":1,"c":{"y":null,"z":true}}` {
		t.Fatal(string(b))
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	h1, _, _ := Hash(v)
	h2, _, _ := Hash(map[string]any{"c": map[string]any{"z": true, "y": nil}, "b": 1, "a": []any{"<x>", 2.5}})
	if h1 != h2 {
		t.Fatal("hash must not depend on key order")
	}
}

func TestFailedRunKeepsExecutionState(t *testing.T) {
	run := sarif.FailedRun("gosec", "2.30.0", "gosec not found in PATH")
	Run(run, Options{Root: t.TempDir(), Tool: "gosec"})
	if run.Succeeded() || len(run.Invocations) != 1 || run.Invocations[0].ToolExecutionNotifications[0].Message.Text != "gosec not found in PATH" {
		t.Fatalf("%+v", run.Invocations[0])
	}
	again := sarif.FailedRun("gosec", "2.30.0", "gosec not found in PATH")
	Run(again, Options{Root: t.TempDir(), Tool: "gosec"})
	h1, _, _ := SetHash([]*sarif.Run{run})
	h2, _, _ := SetHash([]*sarif.Run{again})
	if h1 != h2 {
		t.Fatal("failed runs must normalize identically")
	}
}

// dastRun builds a run of dynamic results like package dynamic does: a logical location, no physical
// location, the route and parameter as properties, the handler as a related location and the traffic.
type dastResult struct {
	rule, route, place, param, host, payload, evidence, handler string
	line                                                        int
}

func dastRun(results ...dastResult) *sarif.Run {
	run := sarif.NewRun("ZAP", "2.17.0", "https://www.zaproxy.org")
	for _, d := range results {
		res := &sarif.Result{
			RuleID:  d.rule,
			Level:   "warning",
			Message: sarif.Message{Text: "Cross Site Scripting (Reflected)"},
			Locations: []*sarif.Location{{
				LogicalLocations: []*sarif.LogicalLocation{{Name: d.route, Kind: "resource"}},
			}},
			Properties: map[string]any{
				RouteKey:               d.route,
				ParameterKey:           d.param,
				ParameterInKey:         d.place,
				"leuchtfeuer/evidence": d.evidence,
				"leuchtfeuer/severity": "high",
				"attack":               d.payload,
			},
			WebRequest: &sarif.WebRequest{
				Protocol: "HTTP", Method: "GET", Target: "/search?" + d.param + "=" + d.payload,
				Headers: map[string]string{"Referer": d.host},
			},
			WebResponse: &sarif.WebResponse{Protocol: "HTTP", StatusCode: 200, Body: &sarif.ArtifactContent{Text: d.evidence}},
		}
		if d.handler != "" {
			loc := sarif.NewLocation(d.handler, d.line, 0, 0, 0)
			res.RelatedLocations = []*sarif.Location{loc}
		}
		run.Results = append(run.Results, res)
	}
	return run
}

func dastOpts() Options { return Options{Tool: "zap", Category: "dast"} }

func dastFingerprints(t *testing.T, run *sarif.Run, opts Options) []string {
	t.Helper()
	Run(run, opts)
	out := make([]string, len(run.Results))
	for i, r := range run.Results {
		out[i] = fp(r)
	}
	return out
}

var dastBase = []dastResult{
	{rule: "zap/40012", route: "GET /search", place: "query", param: "q", host: "https://staging.example.com", payload: "<script>alert(1)</script>", evidence: "<script>alert(1)</script>", handler: "src/search.py", line: 10},
	{rule: "zap/40012", route: "GET /search", place: "query", param: "page", host: "https://staging.example.com", payload: "<img src=x>", evidence: "<img src=x>", handler: "src/search.py", line: 10},
	{rule: "zap/10202", route: "POST /users/{id}", place: "body", param: "csrf", host: "https://staging.example.com", evidence: "<form>"},
	{rule: "zap/10038", route: "GET /", host: "https://staging.example.com"},
}

func TestRouteFingerprintGolden(t *testing.T) {
	out, hash, _ := normalized(t, dastRun(dastBase...), dastOpts())
	golden := filepath.Join("testdata", "golden-dast.sarif.json")
	if *update {
		if err := os.WriteFile(golden, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run `go test ./internal/normalize -update`)", err)
	}
	if !bytes.Equal(bytes.TrimSuffix(want, []byte("\n")), out) {
		t.Fatalf("normalized output differs from golden file:\n got: %s\nwant: %s", out, want)
	}
	// Same results twice (and in another order) ⇒ same bytes and hash.
	in := slices.Clone(dastBase)
	slices.Reverse(in)
	again, hash2, _ := normalized(t, dastRun(in...), dastOpts())
	if !bytes.Equal(out, again) || hash != hash2 {
		t.Fatal("same dynamic results must give the same bytes and hash")
	}
	// Normalizing the normalized log again changes nothing.
	l, err := sarif.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	third, hash3, _ := normalized(t, l.Runs[0], dastOpts())
	if !bytes.Equal(out, third) || hash != hash3 {
		t.Fatal("second normalization changed the output")
	}
}

func TestRouteFingerprintPreimage(t *testing.T) {
	fps := dastFingerprints(t, dastRun(dastBase[0]), dastOpts())
	want := SHA256Hex("zap\x00zap/40012\x00\x00" + SHA256Hex("GET /search\x00query\x00q"))
	if fps[0] != want {
		t.Fatalf("fingerprint %s, want %s", fps[0], want)
	}
	// Without a parameter: empty place and name.
	fps = dastFingerprints(t, dastRun(dastBase[3]), dastOpts())
	if want := SHA256Hex("zap\x00zap/10038\x00\x00" + SHA256Hex("GET /\x00\x00")); fps[0] != want {
		t.Fatalf("fingerprint %s, want %s", fps[0], want)
	}
}

func TestRouteFingerprintIgnoresHostPayloadEvidenceAndHandler(t *testing.T) {
	ref := dastFingerprints(t, dastRun(dastBase...), dastOpts())
	changed := slices.Clone(dastBase)
	for i := range changed {
		changed[i].host = "http://10.20.0.5:8080"
		changed[i].payload += "-other"
		changed[i].evidence = "different evidence " + changed[i].evidence
	}
	if got := dastFingerprints(t, dastRun(changed...), dastOpts()); !slices.Equal(got, ref) {
		t.Fatalf("host, port, payload or evidence changed the fingerprints:\n%v\n%v", got, ref)
	}
	moved := slices.Clone(dastBase)
	for i := range moved {
		moved[i].handler, moved[i].line = "app/views/search.py", 99
	}
	if got := dastFingerprints(t, dastRun(moved...), dastOpts()); !slices.Equal(got, ref) {
		t.Fatal("a changed handler changed the fingerprints")
	}
}

func TestRouteFingerprintSeparatesParametersAndRoutes(t *testing.T) {
	fps := dastFingerprints(t, dastRun(dastBase[0], dastBase[1]), dastOpts())
	if fps[0] == fps[1] {
		t.Fatal("two parameters on one route must give two fingerprints")
	}
	other := dastBase[0]
	other.route = "GET /search/advanced"
	fps2 := dastFingerprints(t, dastRun(dastBase[0], other), dastOpts())
	if fps2[0] == fps2[1] {
		t.Fatal("two routes must give two fingerprints")
	}
	inBody := dastBase[0]
	inBody.place = "body"
	fps3 := dastFingerprints(t, dastRun(dastBase[0], inBody), dastOpts())
	if fps3[0] == fps3[1] {
		t.Fatal("one name in two places must give two fingerprints")
	}
}

func TestRouteFingerprintOnlyForDynamicCategories(t *testing.T) {
	// The same result in another category keeps today's preimage (message fallback, empty uri).
	fps := dastFingerprints(t, dastRun(dastBase[0]), Options{Tool: "zap", Category: "sast"})
	want := SHA256Hex("zap\x00zap/40012\x00\x00" + SHA256Hex("Cross Site Scripting (Reflected)"))
	if fps[0] != want {
		t.Fatalf("fingerprint %s, want %s", fps[0], want)
	}
	// A dynamic result without a route falls back the same way.
	noRoute := dastRun(dastBase[0])
	delete(noRoute.Results[0].Properties, RouteKey)
	if got := dastFingerprints(t, noRoute, dastOpts()); got[0] != want {
		t.Fatalf("fingerprint without route %s, want %s", got[0], want)
	}
}

func TestRouteSortOrder(t *testing.T) {
	run := dastRun(
		dastResult{rule: "zap/1", route: "GET /b", param: "x", place: "query"},
		dastResult{rule: "zap/1", route: "GET /a", param: "x", place: "query"},
	)
	Run(run, dastOpts())
	if run.Results[0].Properties[RouteKey] != "GET /a" {
		t.Fatal("results of one rule must be sorted by route")
	}
}

func TestContinuityKeysRecognizeMovedCodeAndEditedFunctions(t *testing.T) {
	// The same flagged code in another file: a new fingerprint, the same moved key.
	dir := t.TempDir()
	writeFile(t, dir, "a.py", "def f(cmd):\n    return eval(cmd)\n")
	writeFile(t, dir, "b.py", "import os\n\n\ndef g(cmd):\n  return  eval(cmd)\n")
	run := sarif.NewRun("Bandit", "1", "")
	run.Results = []*sarif.Result{
		sarif.NewResult("B307", "warning", "eval", "a.py", 2, 12, 2, 21),
		sarif.NewResult("B307", "warning", "eval", "b.py", 5, 12, 5, 21),
	}
	Run(run, Options{Root: dir, Tool: "bandit"})
	a, b := run.Results[0].PartialFingerprints, run.Results[1].PartialFingerprints
	if a[FingerprintKey] == b[FingerprintKey] {
		t.Fatal("the file must stay part of the fingerprint")
	}
	want := SHA256Hex("bandit\x00B307\x00" + SHA256Hex("return eval(cmd)"))
	if a[MovedKey] != want || b[MovedKey] != want {
		t.Fatalf("moved keys %q, %q, want %q", a[MovedKey], b[MovedKey], want)
	}
	if _, ok := a[ScopeKey]; ok {
		t.Fatal("a result without a function has no scope key")
	}

	// A function-level result whose body was edited: a new fingerprint, the same scope key.
	scoped := func(body string) map[string]string {
		d := t.TempDir()
		writeFile(t, d, "c.swift", "func load() {\n"+body+"}\n\nlet other = 2\n")
		r := sarif.NewRun("lizard", "1", "")
		res := sarif.NewResult("CCN", "warning", "Function load has a cyclomatic complexity of 19", "c.swift", 1, 0, 3, 0)
		res.Locations[0].LogicalLocations = []*sarif.LogicalLocation{{Name: "load", Kind: "function"}}
		r.Results = []*sarif.Result{res}
		Run(r, Options{Root: d, Tool: "lizard"})
		return r.Results[0].PartialFingerprints
	}
	before, after := scoped("    let a = 1\n"), scoped("    let answer = 1\n")
	if before[FingerprintKey] == after[FingerprintKey] {
		t.Fatal("editing the flagged lines changes the fingerprint")
	}
	if before[ScopeKey] == "" || before[ScopeKey] != after[ScopeKey] {
		t.Fatalf("scope keys %q, %q must be equal", before[ScopeKey], after[ScopeKey])
	}
	if before[ScopeKey] != SHA256Hex("lizard\x00CCN\x00c.swift\x00load") {
		t.Fatal("scope key is tool \\0 ruleId \\0 uri \\0 function")
	}
}

func TestSecretsGetNoContinuityKeys(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "x.env", "KEY=value\n")
	run := sarif.NewRun("gitleaks", "1", "")
	res := sarif.NewResult("generic-api-key", "error", "secret", "x.env", 1, 0, 1, 0)
	res.Properties = map[string]any{SecretHashKey: SHA256Hex("value")}
	run.Results = []*sarif.Result{res}
	Run(run, Options{Root: dir, Tool: "gitleaks"})
	keys := run.Results[0].PartialFingerprints
	if _, moved := keys[MovedKey]; moved {
		t.Fatal("a secret in another file stays a new finding")
	}
}
