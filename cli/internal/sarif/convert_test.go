package sarif

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type want struct {
	rule, level, uri string
	sl, sc, el, ec   int
	msg              string // substring
}

func check(t *testing.T, run *Run, wants []want) {
	t.Helper()
	if len(run.Results) != len(wants) {
		b, _ := json.MarshalIndent(run.Results, "", " ")
		t.Fatalf("got %d results, want %d:\n%s", len(run.Results), len(wants), b)
	}
	for i, w := range wants {
		r := run.Results[i]
		sl, el := r.Lines()
		if r.RuleID != w.rule || r.Level != w.level || r.URI() != w.uri || sl != w.sl || r.Column() != w.sc {
			t.Errorf("result %d: got rule=%s level=%s uri=%s line=%d col=%d, want %+v", i, r.RuleID, r.Level, r.URI(), sl, r.Column(), w)
		}
		if w.el != 0 && el != w.el {
			t.Errorf("result %d: endLine %d want %d", i, el, w.el)
		}
		if w.ec != 0 && r.PrimaryLocation().Region.EndColumn != w.ec {
			t.Errorf("result %d: endColumn %d want %d", i, r.PrimaryLocation().Region.EndColumn, w.ec)
		}
		if !strings.Contains(r.Message.Text, w.msg) {
			t.Errorf("result %d: message %q does not contain %q", i, r.Message.Text, w.msg)
		}
		if run.Rule(r.RuleID) == nil {
			t.Errorf("result %d: rule %s not declared", i, r.RuleID)
		}
	}
	if !run.Succeeded() {
		t.Error("converted run must be successful")
	}
	// Every converted run must be valid JSON SARIF that round-trips.
	b, err := json.Marshal(NewLog(run))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

func TestBiome(t *testing.T) {
	run, err := Biome(fixture(t, "biome.json"), "2.6.7")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{
		{"lint/correctness/noUnusedVariables", "warning", "main.ts", 1, 7, 1, 8, "unused"},
		{"lint/correctness/noUnusedVariables", "warning", "main.ts", 2, 10, 2, 11, "unused"},
		{"lint/suspicious/noDoubleEquals", "error", "index.js", 2, 7, 2, 9, "=="},
		{"lint/suspicious/noDebugger", "error", "index.js", 3, 1, 3, 10, "debugger"},
		{"lint/correctness/noUnknownProperty", "error", "style.css", 1, 18, 1, 22, "Unknown property"},
	})
	if got := run.Rule("lint/suspicious/noDoubleEquals").HelpURI; got != "https://biomejs.dev/linter/rules/no-double-equals" {
		t.Fatalf("help uri %s", got)
	}
	if run.Tool.Driver.Version != "2.6.7" {
		t.Fatal("version not set")
	}
}

func TestBiomeLegacyMarkup(t *testing.T) {
	data := `{"diagnostics":[{"category":"lint/style/useConst","severity":"information","message":[{"elements":[],"content":"Use "},{"elements":["Emphasis"],"content":"const"}],"location":{"path":{"file":"a.js"},"start":{"line":4,"column":1},"end":{"line":4,"column":4}}}]}`
	run, err := Biome([]byte(data), "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{{"lint/style/useConst", "note", "a.js", 4, 1, 4, 4, "Use const"}})
}

func TestStylelint(t *testing.T) {
	run, err := Stylelint(fixture(t, "stylelint.json"), "18.0.0")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{{"property-no-unknown", "error", "/work/repo/style.css", 1, 18, 1, 22, `Unknown property "colr"`}})
	if strings.Contains(run.Results[0].Message.Text, "(property-no-unknown)") {
		t.Fatal("rule suffix should be stripped from the message")
	}
	if run.Rule("property-no-unknown").HelpURI != "https://stylelint.io/user-guide/rules/property-no-unknown" {
		t.Fatal("help uri")
	}
}

func TestMypyJSON(t *testing.T) {
	run, err := Mypy(fixture(t, "mypy.jsonl"), "2.4.1")
	if err != nil {
		t.Fatal(err)
	}
	// JSON columns are 0-based: column 13 → 14, end_column 16 → 17 (exclusive).
	check(t, run, []want{{"assignment", "error", "app.py", 6, 14, 6, 17, "Incompatible types"}})
}

func TestMypyText(t *testing.T) {
	run, err := Mypy(fixture(t, "mypy.txt"), "2.4.1")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{
		{"assignment", "error", "app.py", 6, 14, 0, 0, "See https://mypy.rtfd.io"},
		{"name-defined", "error", "lib/x.py", 3, 0, 0, 0, `Name "foo"`},
	})
}

func TestPyright(t *testing.T) {
	run, err := Pyright(fixture(t, "pyright.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{{"reportAssignmentType", "error", "/work/repo/app.py", 6, 14, 6, 17, "is not assignable"}})
	if run.Tool.Driver.Version != "1.1.414" {
		t.Fatalf("version from report: %s", run.Tool.Driver.Version)
	}
}

func TestTSC(t *testing.T) {
	run, err := TSC(fixture(t, "tsc.txt"), "7.0.2")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{
		{"TS2322", "error", "main.ts", 1, 7, 0, 0, "not assignable"},
		{"TS7006", "error", "main.ts", 2, 12, 0, 0, "implicitly"},
		{"TS2345", "error", "src/x.ts", 10, 3, 0, 0, "Property 'b' is missing"},
		{"TS5023", "error", "", 0, 0, 0, 0, "Unknown compiler option"},
	})
}

func TestShellCheck(t *testing.T) {
	run, err := ShellCheck(fixture(t, "shellcheck.json"), "0.11.0")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{
		{"SC2086", "note", "run.sh", 2, 6, 2, 8, "Double quote"},
		{"SC2164", "warning", "run.sh", 3, 1, 3, 8, "cd ... || exit"},
		{"SC2154", "warning", "run.sh", 3, 4, 3, 8, "not assigned"},
		{"SC2086", "note", "run.sh", 3, 4, 3, 8, "Double quote"},
	})
	if run.Rule("SC2086").HelpURI != "https://www.shellcheck.net/wiki/SC2086" {
		t.Fatal("help uri")
	}
}

func TestLizard(t *testing.T) {
	run, err := Lizard(fixture(t, "lizard.csv"), "1.26.0", 15)
	if err != nil {
		t.Fatal(err)
	}
	// complex.py:f has CCN 21 (> 15 → reported, warning); app.py:run has CCN 1 (ignored).
	check(t, run, []want{{LizardRuleID, "warning", "complex.py", 1, 0, 17, 0, "complexity of 21"}})
	if run.Results[0].Properties["ccn"] != 21 {
		t.Fatalf("ccn property: %v", run.Results[0].Properties)
	}
	for ccn, lvl := range map[int]string{16: "note", 20: "note", 21: "warning", 30: "warning", 31: "error"} {
		if LizardLevel(ccn) != lvl {
			t.Errorf("LizardLevel(%d)=%s want %s", ccn, LizardLevel(ccn), lvl)
		}
	}
	// With a header line and a higher threshold nothing is reported.
	run, err = Lizard(append([]byte("NLOC,CCN,token,PARAM,length,location,file,function,long_name,start,end\n"), fixture(t, "lizard.csv")...), "", 25)
	if err != nil || len(run.Results) != 0 {
		t.Fatalf("expected no results: %v %d", err, len(run.Results))
	}
}

func TestJSCPD(t *testing.T) {
	run, err := JSCPD(fixture(t, "jscpd.json"), "5.4.3")
	if err != nil {
		t.Fatal(err)
	}
	// Four pairs form two clone groups: app.py/app2.py (3 copies) and complex.py/dup1/dup2.
	if len(run.Results) != 2 {
		t.Fatalf("results: %d", len(run.Results))
	}
	r := run.Results[0]
	sl, el := r.Lines()
	if r.RuleID != JSCPDRuleID || r.URI() != "app.py" || sl != 1 || el != 8 || len(r.RelatedLocations) != 2 {
		t.Fatalf("unexpected result: %+v", r)
	}
	if strings.Contains(r.Message.Text, "subprocess") {
		t.Fatal("the duplicated fragment must not be copied into the message")
	}
	if !strings.Contains(r.Message.Text, "in 3 places") || !strings.Contains(r.Message.Text, "app2.py:1-8, app2.py:9-16") {
		t.Fatal(r.Message.Text)
	}
	if r2 := run.Results[1]; r2.URI() != "complex.py" || len(r2.RelatedLocations) != 2 || r2.Properties["copies"] != 3 {
		t.Fatalf("unexpected second group: %+v", r2)
	}
}

func TestJSCPDGroupsAreOrderIndependentAndSkipJSON(t *testing.T) {
	pair := func(f1 string, s1, e1 int, f2 string, s2, e2 int, format string) string {
		return fmt.Sprintf(`{"format":%q,"lines":%d,"tokens":50,"firstFile":{"name":%q,"start":%d,"end":%d},"secondFile":{"name":%q,"start":%d,"end":%d}}`,
			format, e1-s1+1, f1, s1, e1, f2, s2, e2)
	}
	pairs := []string{
		// A new helper duplicates setup that 3 test files have inline: jscpd pairs it with each.
		pair("test/a.test.ts", 3, 12, "test/helpers/ctx.ts", 1, 10, "typescript"),
		pair("test/b.test.ts", 3, 12, "test/helpers/ctx.ts", 1, 10, "typescript"),
		pair("test/c.test.ts", 4, 14, "test/a.test.ts", 2, 12, "typescript"), // overlaps a.test.ts:3-12
		pair("drizzle/meta/0001_snapshot.json", 1, 80, "drizzle/meta/0002_snapshot.json", 1, 80, "json"),
	}
	conv := func(order []int) *Run {
		var parts []string
		for _, i := range order {
			parts = append(parts, pairs[i])
		}
		run, err := JSCPD([]byte(`{"duplicates":[`+strings.Join(parts, ",")+`]}`), "5.4.3")
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	run := conv([]int{0, 1, 2, 3})
	if len(run.Results) != 1 {
		t.Fatalf("want one group (JSON skipped), got %d", len(run.Results))
	}
	r := run.Results[0]
	if s, e := r.Lines(); r.URI() != "test/a.test.ts" || s != 2 || e != 12 || len(r.RelatedLocations) != 3 {
		t.Fatalf("group: %s:%d-%d with %d related", r.URI(), s, e, len(r.RelatedLocations))
	}
	a, _ := json.Marshal(run)
	b, _ := json.Marshal(conv([]int{3, 2, 1, 0}))
	if string(a) != string(b) {
		t.Fatal("the result must not depend on the report order")
	}
}

func TestConverterErrors(t *testing.T) {
	for name, f := range map[string]func([]byte, string) (*Run, error){
		"biome": Biome, "stylelint": Stylelint, "pyright": Pyright, "shellcheck": ShellCheck, "jscpd": JSCPD,
	} {
		if _, err := f([]byte("not json"), ""); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := Mypy([]byte("{broken"), ""); err == nil {
		t.Error("mypy: expected error")
	}
}

func TestParseAndBuilders(t *testing.T) {
	if _, err := Parse([]byte(`{"version":"2.0.0","runs":[]}`)); err == nil {
		t.Fatal("old SARIF version must be rejected")
	}
	if _, err := Parse([]byte(`{}`)); err == nil {
		t.Fatal("empty object is not SARIF")
	}
	l, err := Parse([]byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}}}]}`))
	if err != nil || l.Runs[0].Results == nil {
		t.Fatalf("results must default to empty: %v", err)
	}
	fr := FailedRun("gosec", "2.30.0", "binary not found")
	if fr.Succeeded() || fr.Invocations[0].ToolExecutionNotifications[0].Message.Text != "binary not found" {
		t.Fatal("failed run")
	}
	b, _ := json.Marshal(fr)
	if !strings.Contains(string(b), `"executionSuccessful":false`) || !strings.Contains(string(b), `"results":[]`) {
		t.Fatal(string(b))
	}
	r := NewRun("x", "1", "")
	r.EnsureRule(RuleSpec{ID: "b"})
	r.EnsureRule(RuleSpec{ID: "a"})
	r.EnsureRule(RuleSpec{ID: "b"})
	r.Tool.Driver.Rules = append(r.Tool.Driver.Rules, &ReportingDescriptor{ID: "a"})
	r.SortRules()
	if len(r.Tool.Driver.Rules) != 2 || r.Tool.Driver.Rules[0].ID != "a" {
		t.Fatalf("rules: %+v", r.Tool.Driver.Rules)
	}
	m := MergeRuns([]*Run{NewRun("a", "", ""), r})
	if m.Tool.Driver.Name != "a" || len(m.Tool.Driver.Rules) != 2 {
		t.Fatal("merge")
	}
}

func TestESLint(t *testing.T) {
	run, err := ESLint(fixture(t, "eslint.json"), "10.14.0")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{
		{"no-unused-vars", "error", "/work/repo/web/src/app.ts", 3, 7, 3, 8, "'x' is assigned"},
		{"@angular-eslint/prefer-on-push", "warning", "/work/repo/web/src/app.ts", 10, 1, 12, 2, "OnPush"},
		{"no-console", "error", "/work/repo/web/src/app.ts", 5, 1, 5, 12, "console"},
	})
	if s := run.Results[2].Suppressions; len(s) != 1 || s[0].Kind != "inSource" || s[0].Justification != "debug output" {
		t.Fatalf("eslint-disable must become an in-source suppression: %+v", s)
	}
	if run.Results[0].Suppressions != nil {
		t.Fatal("active message must not be suppressed")
	}
	r := run.Rule("no-unused-vars")
	if r.HelpURI != "https://eslint.org/docs/latest/rules/no-unused-vars" || r.ShortDescription == nil || r.ShortDescription.Text != "Disallow unused variables" {
		t.Fatalf("rule metadata: %+v", r)
	}
	n := run.Invocations[0].ToolExecutionNotifications
	if len(n) != 1 || !strings.Contains(n[0].Message.Text, "Parsing error") || !strings.Contains(n[0].Message.Text, "app.ts:20:5") {
		t.Fatalf("parse errors must become notifications: %+v", n)
	}
}

func TestESLintPlainJSON(t *testing.T) {
	data := []byte(`[{"filePath":"C:\\repo\\a.js","messages":[{"ruleId":"semi","severity":1,"message":"Missing semicolon.","line":1,"column":10}]}]`)
	run, err := ESLint(data, "9.0.0")
	if err != nil {
		t.Fatal(err)
	}
	check(t, run, []want{{"semi", "warning", "C:/repo/a.js", 1, 10, 0, 0, "Missing semicolon"}})
	if _, err := ESLint([]byte("not json"), ""); err == nil {
		t.Fatal("invalid input must fail")
	}
}
