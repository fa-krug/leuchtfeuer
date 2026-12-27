package scanners

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// fakeBin writes an executable shell script into dir.
func fakeBin(t *testing.T, dir, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func testEnv(t *testing.T, root string) *Env {
	t.Helper()
	stack, err := detect.Detect(root, detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEnv(root, t.TempDir(), config.Default(), stack, &ci.Metadata{Provider: ci.Local})
	e.Timeout = 20 * time.Second
	return e
}

func tool(t *testing.T, id string) catalog.Tool {
	t.Helper()
	tl, ok := catalog.Default().Get(id)
	if !ok {
		t.Fatal(id)
	}
	return tl
}

func isolatePath(t *testing.T, dirs ...string) {
	t.Helper()
	t.Setenv("PATH", strings.Join(append(dirs, "/usr/bin", "/bin"), string(os.PathListSeparator)))
}

func TestMissingBinaryIsAFailedRun(t *testing.T) {
	isolatePath(t, t.TempDir())
	root := t.TempDir()
	out := Run(context.Background(), testEnv(t, root), Registry()["gosec"], tool(t, "gosec"))
	if out.Err == nil || out.Run == nil || out.Run.Succeeded() {
		t.Fatalf("expected failed run: %+v", out)
	}
	note := out.Run.Invocations[0].ToolExecutionNotifications[0].Message.Text
	if !strings.Contains(note, "not found in PATH") || out.Run.Tool.Driver.Name != "gosec" {
		t.Fatal(note)
	}
}

const minimalSARIF = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Ruff","rules":[{"id":"S602"}]}},"results":[{"ruleId":"S602","level":"error","message":{"text":"shell=True"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file://ROOT/app.py"},"region":{"startLine":2}}}]}]}]}`

func TestFakeRuffSARIF(t *testing.T) {
	bin := t.TempDir()
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "app.py"), []byte("import subprocess\nsubprocess.call(x, shell=True)\n"), 0o644)
	sarifDoc := strings.ReplaceAll(minimalSARIF, "ROOT", root)
	fakeBin(t, bin, "ruff", `
if [ "$1" = "--version" ]; then echo "ruff 0.17.5"; exit 0; fi
while [ $# -gt 0 ]; do
  if [ "$1" = "--output-file" ]; then shift; printf '%s' '`+sarifDoc+`' > "$1"; fi
  shift
done
exit 0`)
	isolatePath(t, bin)
	e := testEnv(t, root)
	out := Run(context.Background(), e, Registry()["ruff"], tool(t, "ruff"))
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if out.Version != "0.17.5" || out.VersionStatus != catalog.VersionPinned || len(out.Run.Results) != 1 || out.Run.Tool.Driver.Version != "0.17.5" {
		t.Fatalf("%+v %+v", out, out.Run.Tool.Driver)
	}
	normalize.Run(out.Run, normalize.Options{Root: root, Tool: "ruff"})
	if out.Run.Results[0].URI() != "app.py" {
		t.Fatal(out.Run.Results[0].URI())
	}
}

func TestFindingsExitCodeIsNotAnErrorButCrashIs(t *testing.T) {
	bin := t.TempDir()
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "run.sh"), []byte("echo $1\n"), 0o644)
	fakeBin(t, bin, "shellcheck", `
if [ "$1" = "--version" ]; then echo "version: 0.11.0"; exit 0; fi
echo '{"comments":[{"file":"run.sh","line":1,"endLine":1,"column":6,"endColumn":8,"level":"info","code":2086,"message":"Double quote"}]}'
exit 1`)
	isolatePath(t, bin)
	e := testEnv(t, root)
	out := Run(context.Background(), e, Registry()["shellcheck"], tool(t, "shellcheck"))
	if out.Err != nil || len(out.Run.Results) != 1 || !out.Run.Succeeded() {
		t.Fatalf("exit 1 = findings: %+v", out.Err)
	}

	fakeBin(t, bin, "shellcheck", `
if [ "$1" = "--version" ]; then echo "version: 0.11.0"; exit 0; fi
echo "boom: unsupported option" >&2
exit 4`)
	out = Run(context.Background(), e, Registry()["shellcheck"], tool(t, "shellcheck"))
	if out.Err == nil || out.Run.Succeeded() || !strings.Contains(out.Run.Invocations[0].ToolExecutionNotifications[0].Message.Text, "boom") {
		t.Fatalf("exit 4 must fail the tool: %+v", out.Run.Invocations[0])
	}
}

func TestTimeout(t *testing.T) {
	bin := t.TempDir()
	root := t.TempDir()
	fakeBin(t, bin, "jscpd", `
if [ "$1" = "--version" ]; then echo "5.4.3"; exit 0; fi
sleep 5`)
	isolatePath(t, bin)
	e := testEnv(t, root)
	e.Timeout = 300 * time.Millisecond
	start := time.Now()
	out := Run(context.Background(), e, Registry()["jscpd"], tool(t, "jscpd"))
	if out.Err == nil || !strings.Contains(out.Err.Error(), "timed out") || out.Run.Succeeded() {
		t.Fatalf("%v", out.Err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("timeout not enforced")
	}
}

func TestInvalidOutputIsAFailedRun(t *testing.T) {
	bin := t.TempDir()
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "a.ts"), []byte("let x = 1\n"), 0o644)
	fakeBin(t, bin, "biome", `
if [ "$1" = "--version" ]; then echo "Version: 2.6.7"; exit 0; fi
echo "this is not json"
exit 0`)
	isolatePath(t, bin)
	out := Run(context.Background(), testEnv(t, root), Registry()["biome"], tool(t, "biome"))
	if out.Err == nil || out.Run == nil || out.Run.Succeeded() || out.Run.Tool.Driver.Name != "Biome" {
		t.Fatalf("%+v", out)
	}
}

func TestSelectPrecedence(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "app.py"), []byte("x = 1\n"), 0o644)
	stack, _ := detect.Detect(root, detect.Options{})
	cat := catalog.Default()
	f := false
	tr := true
	cfg := &config.Config{Version: 1, Tools: map[string]config.ToolConfig{"mypy": {Enabled: &f}, "pyright": {Enabled: &tr}}}
	server := map[string]bool{"bandit": false, "biome": true}
	sel := Select(cat, cfg, server, stack, nil)
	ids := map[string]bool{}
	for _, t := range sel.Run {
		ids[t.ID] = true
	}
	for _, want := range []string{"ruff", "pyright", "gitleaks", "grype", "syft", "opengrep", "lizard", "jscpd"} {
		if !ids[want] {
			t.Errorf("%s should run (%v)", want, sel.Skipped[want])
		}
	}
	for _, not := range []string{"mypy", "bandit", "gosec", "eslint", "biome", "junit", "grype-image"} {
		if ids[not] {
			t.Errorf("%s should not run", not)
		}
	}
	if !strings.Contains(sel.Skipped["biome"], "no javascript/typescript") || sel.Skipped["mypy"] != "disabled" || sel.Skipped["bandit"] != "disabled" {
		t.Errorf("reasons: %v", sel.Skipped)
	}
	sel = Select(cat, cfg, server, stack, []string{"mypy", "ruff"})
	if len(sel.Run) != 2 || sel.Run[0].ID != "mypy" || sel.Run[1].ID != "ruff" {
		t.Fatalf("--tools selects explicitly: %v", sel.Run)
	}
	// The dynamic tests run in their own CI job, never here, even when enabled or named.
	dynamic := []string{"zap", "nuclei", "leuchtfeuer-authcheck"}
	enabled := map[string]bool{}
	for _, id := range dynamic {
		enabled[id] = true
	}
	for _, only := range [][]string{nil, dynamic} {
		sel = Select(cat, cfg, enabled, stack, only)
		for _, id := range dynamic {
			if sel.Skipped[id] != NonRunner[id] || NonRunner[id] == "" {
				t.Errorf("%s: skipped %q, want the server-side reason", id, sel.Skipped[id])
			}
		}
		for _, tool := range sel.Run {
			if slices.Contains(dynamic, tool.ID) {
				t.Errorf("%s must not run in the CLI", tool.ID)
			}
		}
	}
}

func TestSelectInactive(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "app.py"), []byte("x = 1\n"), 0o644)
	stack, _ := detect.Detect(root, detect.Options{})
	cat := catalog.Default()
	off, on := false, true
	cfg := &config.Config{Version: 1, Tools: map[string]config.ToolConfig{"mypy": {Enabled: &off}, "shellcheck": {Enabled: &on}, "gosec": {Enabled: &off}}}
	sel := Select(cat, cfg, map[string]bool{"bandit": false}, stack, nil)
	// Without files the flagged code is gone, enabled or not; with files only switching off counts.
	for id, want := range map[string]string{"mypy": InactiveDisabled, "bandit": InactiveDisabled, "shellcheck": InactiveNoFiles, "gosec": InactiveNoFiles, "ruff": "", "gitleaks": "", "junit": "", "zap": ""} {
		if got := sel.Inactive[id]; got != want {
			t.Errorf("%s: inactive %q, want %q", id, got, want)
		}
	}
	for _, r := range sel.Run {
		if why, ok := sel.Inactive[r.ID]; ok {
			t.Errorf("%s runs and is inactive (%s)", r.ID, why)
		}
	}
	if sel = Select(cat, cfg, nil, stack, []string{"ruff"}); len(sel.Inactive) != 0 {
		t.Errorf("--tools narrows one run, it switches nothing off: %v", sel.Inactive)
	}
	empty, _ := detect.Detect(t.TempDir(), detect.Options{})
	if sel = Select(cat, cfg, nil, empty, nil); len(sel.Inactive) != 0 {
		t.Errorf("an empty checkout says nothing: %v", sel.Inactive)
	}
}

func TestApplicable(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "a.ts"), []byte("let x = 1\n"), 0o644)
	e := testEnv(t, root)
	reg := Registry()
	if reg["tsc"].Applicable(e) == "" || reg["hadolint"].Applicable(e) == "" || reg["shellcheck"].Applicable(e) == "" {
		t.Fatal("tsc/hadolint/shellcheck must be skipped")
	}
	if reg["syft"].Applicable(e) != "" {
		t.Fatal("syft runs outside MRs")
	}
	target := "main"
	e.Meta.TargetBranch = &target
	if reg["syft"].Applicable(e) == "" {
		t.Fatal("syft is skipped on MR pipelines")
	}
	outs := RunAll(context.Background(), e, []catalog.Tool{tool(t, "tsc")}, 2)
	if why, ok := IsSkipped(outs[0].Err); !ok || why != "no tsconfig.json" {
		t.Fatal(outs[0].Err)
	}
}

func TestStatusAndVersions(t *testing.T) {
	bin := t.TempDir()
	fakeBin(t, bin, "ruff", `echo "ruff 0.17.5"`)
	fakeBin(t, bin, "bandit", "echo 'bandit 1.9.3'\necho '  python version = 3.12.1'")
	isolatePath(t, bin)
	st := map[string]ToolStatus{}
	for _, s := range Status(context.Background(), catalog.Default()) {
		st[s.ID] = s
	}
	if st["ruff"].Status != "ok" || st["bandit"].Status != "mismatch" || st["bandit"].Installed != "1.9.3" || st["gosec"].Status != "missing" {
		t.Fatalf("%+v", st)
	}
	for in, want := range map[string]string{"Version: 2.6.7": "2.6.7", "v10.14.0": "10.14.0", "Haskell Dockerfile Linter 2.14.0": "2.14.0", "mypy 2.4.1 (compiled: yes)": "2.4.1", "none": ""} {
		if got := ExtractVersion(in); got != want {
			t.Errorf("ExtractVersion(%q)=%q", in, got)
		}
	}
}

func TestRebase(t *testing.T) {
	r := sarif.NewRun("gosec", "", "")
	r.Results = []*sarif.Result{
		sarif.NewResult("G1", "error", "m", "main.go", 1, 0, 0, 0),
		sarif.NewResult("G1", "error", "m", "/abs/main.go", 1, 0, 0, 0),
		sarif.NewResult("G1", "error", "m", "file:///abs/x.go", 1, 0, 0, 0),
	}
	rebase(r, "svc")
	if r.Results[0].URI() != "svc/main.go" || r.Results[1].URI() != "/abs/main.go" || r.Results[2].URI() != "file:///abs/x.go" {
		t.Fatal("rebase")
	}
}

// TestGitleaksIntegration runs the real gitleaks binary when it is installed.
func TestGitleaksIntegration(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	root := t.TempDir()
	const secret = "AKIA" + "Z7Q3XW5NV2LKP4TR"
	_ = os.WriteFile(filepath.Join(root, "cfg.py"), []byte("import boto3\nAWS_KEY = \""+secret+"\"\n"), 0o644)
	e := testEnv(t, root)
	out := Run(context.Background(), e, Registry()["gitleaks"], tool(t, "gitleaks"))
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	if len(out.Run.Results) != 1 || out.Secret == nil {
		t.Fatalf("results=%d secret=%v", len(out.Run.Results), out.Secret != nil)
	}
	normalize.Run(out.Run, normalize.Options{Root: root, Tool: "gitleaks", Category: "secrets", Secret: out.Secret})
	b, _ := normalize.Canonical(out.Run)
	if strings.Contains(string(b), secret) {
		t.Fatal("secret leaked")
	}
	if out.Run.Results[0].Properties[normalize.SecretHashKey] != normalize.SHA256Hex(secret) {
		t.Fatalf("secret hash missing: %v", out.Run.Results[0].Properties)
	}
	if out.Version == "" {
		t.Fatal("gitleaks version")
	}
}

func TestTrimRulePrefix(t *testing.T) {
	r := sarif.NewRun("opengrep", "", "")
	r.EnsureRule(sarif.RuleSpec{ID: "opt.leuchtfeuer.rules.opengrep.leuchtfeuer.python.eval-exec", Name: "opt.leuchtfeuer.rules.opengrep.leuchtfeuer.python.eval-exec"})
	r.Results = []*sarif.Result{
		sarif.NewResult("opt.leuchtfeuer.rules.opengrep.leuchtfeuer.python.eval-exec", "error", "m", "a.py", 1, 0, 0, 0),
		sarif.NewResult("ci.rules.custom-rule", "error", "m", "a.py", 1, 0, 0, 0),
	}
	trimRulePrefix(r, "/opt/leuchtfeuer/rules/opengrep", "./ci/rules/")
	if r.Results[0].RuleID != "leuchtfeuer.python.eval-exec" || r.Tool.Driver.Rules[0].ID != "leuchtfeuer.python.eval-exec" || r.Results[1].RuleID != "custom-rule" {
		t.Fatalf("%s %s", r.Results[0].RuleID, r.Results[1].RuleID)
	}

	// The pipeline step's hidden directory, with and without the leading dot, and a directory whose
	// characters the engine drops from ids; other ids stay as they are.
	r = sarif.NewRun("opengrep", "", "")
	r.Results = []*sarif.Result{
		sarif.NewResult("leuchtfeuer.rules.opengrep.leuchtfeuer.python.eval-exec", "error", "m", "a.py", 1, 0, 0, 0),
		sarif.NewResult(".leuchtfeuer.rules.opengrep.leuchtfeuer.go.sql-sprintf", "error", "m", "a.go", 1, 0, 0, 0),
		sarif.NewResult("tmp.myrules.opengrep.leuchtfeuer.javascript.eval", "error", "m", "a.js", 1, 0, 0, 0),
		sarif.NewResult("leuchtfeuer.python.yaml-load", "error", "m", "a.py", 1, 0, 0, 0),
		sarif.NewResult("other.rules.opengrep.x", "error", "m", "a.py", 1, 0, 0, 0),
	}
	trimRulePrefix(r, PipelineRulesDir, "/tmp/my rules+/opengrep")
	var got []string
	for _, res := range r.Results {
		got = append(got, res.RuleID)
	}
	want := []string{"leuchtfeuer.python.eval-exec", "leuchtfeuer.go.sql-sprintf", "leuchtfeuer.javascript.eval", "leuchtfeuer.python.yaml-load", "other.rules.opengrep.x"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("rule ids %v, want %v", got, want)
	}
}

func TestGlobToRegex(t *testing.T) {
	for in, want := range map[string]string{
		"build/**":        `build/.*`,
		"**/generated/**": `.*generated/.*`,
		"src/*.min.js":    `src/[^/]*\.min\.js`,
		"./vendor":        `vendor`,
		"a?c/(x)":         `a[^/]c/\(x\)`,
	} {
		if got := GlobToRegex(in); got != want {
			t.Errorf("GlobToRegex(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPythonProjectDirs(t *testing.T) {
	e := &Env{
		Root:   t.TempDir(),
		Config: &config.Config{Version: 1, Paths: config.Paths{Exclude: []string{"**/testdata/**"}}},
		Stack: &detect.Result{Markers: []string{
			"backend/pyproject.toml", "backend/sub/setup.py", "tools/x/setup.cfg",
			"cli/testdata/repo/pyproject.toml", "frontend/package.json",
		}},
	}
	inv := &Invocation{}
	got := pythonProjectDirs(e, inv)
	if strings.Join(got, ",") != "backend,tools/x" {
		t.Fatalf("got %v", got)
	}
	e.Stack.Markers = append(e.Stack.Markers, "pyproject.toml")
	if got := pythonProjectDirs(e, inv); strings.Join(got, ",") != "." {
		t.Fatalf("root project: got %v", got)
	}
}

func TestStripCheckovResources(t *testing.T) {
	r := sarif.NewRun("checkov", "3.4.5", "")
	r.Tool.Driver.Rules = []*sarif.ReportingDescriptor{{ID: "CKV_DOCKER_7",
		Help: &sarif.MultiformatMessage{Text: "Ensure the base image uses a non latest version tag\nResource: /images/app/Dockerfile.FROM"}}}
	stripCheckovResources(r)
	if got := r.Tool.Driver.Rules[0].Help.Text; got != "Ensure the base image uses a non latest version tag" {
		t.Fatalf("got %q", got)
	}
}

func TestPipelineReportsAreImported(t *testing.T) {
	root := t.TempDir()
	reports := filepath.Join(root, ".leuchtfeuer", "reports")
	if err := os.MkdirAll(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	ruff := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ruff","version":"0.17.5","rules":[{"id":"F401"}]}},` +
		`"results":[{"ruleId":"F401","level":"error","message":{"text":"unused import"},"locations":[{"physicalLocation":` +
		`{"artifactLocation":{"uri":"app.py"},"region":{"startLine":1}}}]}]}]}`
	mypy := `{"file": "app.py", "line": 3, "column": 1, "message": "Incompatible types", "hint": null, "code": "assignment", "severity": "error"}` + "\n"
	og := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Opengrep","rules":[{"id":"leuchtfeuer.rules.opengrep.python.eval"}]}},` +
		`"results":[{"ruleId":"leuchtfeuer.rules.opengrep.python.eval","message":{"text":"eval"},"locations":[{"physicalLocation":` +
		`{"artifactLocation":{"uri":"app.py"},"region":{"startLine":2}}}]}]}]}`
	for name, body := range map[string]string{"ruff.sarif": ruff, "mypy.json": mypy, "opengrep.sarif": og, "syft.cdx.json": `{"bomFormat":"CycloneDX"}`} {
		if err := os.WriteFile(filepath.Join(reports, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cat := catalog.Default()
	e := NewEnv(root, t.TempDir(), &config.Config{Version: 1}, &detect.Result{Languages: map[string]int{"python": 1}}, &ci.Metadata{})
	e.ReportsDir = reports
	reg := Registry()
	tool := func(id string) catalog.Tool { tl, _ := cat.Get(id); return tl }

	out := Run(context.Background(), e, reg["ruff"], tool("ruff"))
	if out.Err != nil || out.Run == nil || len(out.Run.Results) != 1 || out.Version != "0.17.5" {
		t.Fatalf("ruff import: %+v", out)
	}
	out = Run(context.Background(), e, reg["mypy"], tool("mypy"))
	if out.Err != nil || len(out.Run.Results) != 1 || out.Run.Results[0].RuleID != "assignment" {
		t.Fatalf("mypy import: %+v %v", out.Run, out.Err)
	}
	out = Run(context.Background(), e, reg["opengrep"], tool("opengrep"))
	if out.Err != nil || out.Run.Results[0].RuleID != "python.eval" {
		t.Fatalf("opengrep rule prefix not trimmed: %+v", out.Run.Results)
	}
	out = Run(context.Background(), e, reg["syft"], tool("syft"))
	if out.Err != nil || string(out.SBOM) != `{"bomFormat":"CycloneDX"}` {
		t.Fatalf("syft import: %+v", out)
	}
	// Pipeline mode: no report and no binary → skipped, not failed.
	t.Setenv("PATH", t.TempDir())
	out = Run(context.Background(), e, reg["bandit"], tool("bandit"))
	if why, ok := IsSkipped(out.Err); !ok || !strings.Contains(why, "no report") {
		t.Fatalf("bandit should be skipped: %v", out.Err)
	}
}

func TestPipelineStepVersions(t *testing.T) {
	root := t.TempDir()
	reports := filepath.Join(root, ".leuchtfeuer", "reports")
	if err := os.MkdirAll(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(reports, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ruffSARIF := func(version string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ruff","version":"` + version + `"}},"results":[]}]}`
	}
	mypy := `{"file": "app.py", "line": 3, "column": 1, "message": "Incompatible types", "hint": null, "code": "assignment", "severity": "error"}` + "\n"
	e := NewEnv(root, t.TempDir(), &config.Config{Version: 1}, &detect.Result{Languages: map[string]int{"python": 1}}, &ci.Metadata{})
	e.ReportsDir = reports
	reg := Registry()
	run := func(id string) *Output {
		t.Helper()
		return Run(context.Background(), e, reg[id], tool(t, id))
	}

	// A native SARIF report names its version: compared with the catalog.
	write("ruff.sarif", ruffSARIF("0.17.5"))
	if out := run("ruff"); out.Version != "0.17.5" || out.VersionStatus != catalog.VersionPinned {
		t.Fatalf("pinned ruff: %q %q", out.Version, out.VersionStatus)
	}
	write("ruff.sarif", ruffSARIF("0.16.0"))
	if out := run("ruff"); out.Version != "0.16.0" || out.VersionStatus != catalog.VersionDrift {
		t.Fatalf("drifted ruff: %q %q", out.Version, out.VersionStatus)
	}
	// The step's version file wins and is never mistaken for the report.
	write("ruff.version", "ruff 0.17.5\n")
	if FindReport(reports, "ruff") != filepath.Join(reports, "ruff.sarif") {
		t.Fatal(FindReport(reports, "ruff"))
	}
	if out := run("ruff"); out.Version != "0.17.5" || out.VersionStatus != catalog.VersionPinned {
		t.Fatalf("ruff with version file: %q %q", out.Version, out.VersionStatus)
	}

	// Converted reports carry no version: unknown without a version file, the catalog version stays
	// the recorded one.
	write("mypy.json", mypy)
	out := run("mypy")
	if out.Version != tool(t, "mypy").Version || out.VersionStatus != catalog.VersionUnknown {
		t.Fatalf("mypy without version file: %q %q", out.Version, out.VersionStatus)
	}
	// With one, the converter gets the version that ran, as in a local run.
	write("mypy.version", "Name: mypy\nVersion: 1.0.0\nSummary: Optional static typing for Python\n")
	out = run("mypy")
	if out.Err != nil || out.Version != "1.0.0" || out.VersionStatus != catalog.VersionDrift || out.Run.Tool.Driver.Version != "1.0.0" {
		t.Fatalf("drifted mypy: %q %q %+v %v", out.Version, out.VersionStatus, out.Run.Tool.Driver, out.Err)
	}
}

func TestPipelineReportsOfAMonorepoAreMerged(t *testing.T) {
	reports := t.TempDir()
	part := func(file, rule string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ESLint","rules":[{"id":"` + rule + `"},{"id":"no-var"}]}},` +
			`"results":[{"ruleId":"` + rule + `","ruleIndex":0,"message":{"text":"m"},"locations":[{"physicalLocation":` +
			`{"artifactLocation":{"uri":"file:///repo/` + file + `","index":0},"region":{"startLine":1}}}]}]}]}`
	}
	for name, body := range map[string]string{
		"eslint.1.sarif": part("server/src/a.ts", "no-unused-vars"),
		"eslint.2.sarif": part("relay/src/b.ts", "eqeqeq"),
		"eslint.version": "v10.14.0\n",
	} {
		if err := os.WriteFile(filepath.Join(reports, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := FindReports(reports, "eslint"); len(got) != 2 || filepath.Base(got[0]) != "eslint.1.sarif" {
		t.Fatalf("reports: %v", got)
	}
	e := NewEnv(t.TempDir(), t.TempDir(), &config.Config{Version: 1}, &detect.Result{}, &ci.Metadata{})
	e.ReportsDir = reports
	out := Run(context.Background(), e, Registry()["eslint"], tool(t, "eslint"))
	if out.Err != nil || out.Version != "10.14.0" {
		t.Fatalf("eslint: %q %v", out.Version, out.Err)
	}
	var uris, rules []string
	for _, r := range out.Run.Results {
		uris = append(uris, r.URI())
		if r.RuleIndex != nil {
			t.Fatalf("rule indexes of the parts must go: %+v", r)
		}
	}
	for _, r := range out.Run.Tool.Driver.Rules {
		rules = append(rules, r.ID)
	}
	if strings.Join(uris, " ") != "file:///repo/server/src/a.ts file:///repo/relay/src/b.ts" ||
		strings.Join(rules, " ") != "eqeqeq no-unused-vars no-var" {
		t.Fatalf("one run with the results of both projects and each rule once: %v %v", uris, rules)
	}
	// A part that is no SARIF fails the tool as a whole.
	if err := os.WriteFile(filepath.Join(reports, "eslint.3.sarif"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := Run(context.Background(), e, Registry()["eslint"], tool(t, "eslint")); out.Err == nil ||
		!strings.Contains(out.Err.Error(), "eslint.3.sarif") {
		t.Fatalf("broken part: %v", out.Err)
	}
}

func TestPipelineGrypeRecordsItsDB(t *testing.T) {
	reports := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(reports, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("grype.sarif", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"grype"}},"results":[]}]}`)
	// The step's version command: `/grype version && /grype db status -o json`.
	write("grype.version", "Application:         grype\nVersion:             0.121.3\nBuildDate:           2026-11-01\n"+
		`{"schemaVersion": "v6.1.3", "from": "https://grype.anchore.io/databases/v6/latest.json", "built": "2026-11-19T04:10:11Z", "valid": true}`+"\n")
	e := NewEnv(t.TempDir(), t.TempDir(), &config.Config{Version: 1}, &detect.Result{}, &ci.Metadata{})
	e.ReportsDir = reports
	out := Run(context.Background(), e, Registry()["grype"], tool(t, "grype"))
	if out.Err != nil || out.Version != "0.121.3" || out.VersionStatus != catalog.VersionPinned {
		t.Fatalf("grype: %q %q %v", out.Version, out.VersionStatus, out.Err)
	}
	if out.DBVersion != "v6.1.3:2026-11-19T04:10:11Z" {
		t.Fatalf("db version %q", out.DBVersion)
	}
}

func TestParseVersionOutput(t *testing.T) {
	for in, want := range map[string]string{
		"ruff 0.17.5\n": "0.17.5",
		"v10.14.0\n":    "10.14.0",
		"Name: bandit\nVersion: 1.9.4\nLicense: Apache-2.0":                                                                              "1.9.4",
		"ShellCheck - shell script analysis tool\nversion: 0.11.0\nlicense: GNU General Public License, version 3\n":                     "0.11.0",
		"golangci-lint has version 2.15.0 built with go1.27.0 from abc on 2026-11-01":                                                    "2.15.0",
		"/go/bin/gosec: go1.27.0\n\tpath\tgithub.com/securego/gosec/v2/cmd/gosec\n\tmod\tgithub.com/securego/gosec/v2\tv2.30.0\th1:x=\n": "2.30.0",
		"Version 7.0.2\n":          "7.0.2",
		"npx: command not found\n": "",
		"Application: grype\nVersion: [not provided]\n{\"schemaVersion\": \"v6.1.10\"}\n": "",
	} {
		if got := ParseVersionOutput(in); got != want {
			t.Errorf("ParseVersionOutput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStagedTargets(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"app/a.py", "app/b.py", "gen/c.py", "run.sh", "web/x.css", "web/y.scss", "README.md", "ios/View.swift", "ios/Legacy.m"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("x\n"), 0o644)
	}
	staged := []string{"app/a.py", "gen/c.py", "run.sh", "web/x.css", "web/y.scss", "README.md", "ios/View.swift", "ios/Legacy.m"}
	e := testEnv(t, root)
	e.Stack = detect.DetectFiles(root, staged, detect.Options{})
	e.Config = &config.Config{Version: 1, Paths: config.Paths{Exclude: []string{"gen/**"}}}
	e.Staged, e.StagedFiles = true, map[string]bool{}
	for _, f := range staged {
		e.StagedFiles[f] = true
	}
	for id, want := range map[string]string{
		"ruff":       "app/a.py",
		"shellcheck": "run.sh",
		"stylelint":  "web/x.css web/y.scss",
		"swiftlint":  "ios/View.swift",
		"gitleaks":   "README.md app/a.py ios/Legacy.m ios/View.swift run.sh web/x.css web/y.scss",
		"hadolint":   "",
	} {
		if got := strings.Join(StagedTargets(e, tool(t, id)), " "); got != want {
			t.Errorf("%s: got %q, want %q", id, got, want)
		}
	}
	// Tool paths narrow the staged files further.
	e.Config.Tools = map[string]config.ToolConfig{"ruff": {Paths: []string{"web"}}}
	if got := StagedTargets(e, tool(t, "ruff")); len(got) != 0 {
		t.Errorf("ruff with paths [web]: %v", got)
	}
	// A tool without staged files is skipped before its binary is even looked up.
	isolatePath(t)
	out := Run(context.Background(), e, Registry()["hadolint"], tool(t, "hadolint"))
	if why, ok := IsSkipped(out.Err); !ok || !strings.Contains(why, "no staged files") {
		t.Fatalf("hadolint: %v", out.Err)
	}
}

func TestGitleaksStagedIntegration(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	const committed, staged, unstaged = "AKIA" + "Z7Q3XW5NV2LKP4TR", "AKIA" + "Q4N7PL2XW9ZK3RTB", "AKIA" + "M3K8VX2PQ7LN4WZD"
	git("init", "-q")
	_ = os.WriteFile(filepath.Join(root, "old.py"), []byte("KEY = \""+committed+"\"\n"), 0o644)
	git("add", "old.py")
	git("commit", "-qm", "init")
	_ = os.WriteFile(filepath.Join(root, "cfg.py"), []byte("import boto3\nAWS_KEY = \""+staged+"\"\n"), 0o644)
	git("add", "cfg.py")
	_ = os.WriteFile(filepath.Join(root, "wip.py"), []byte("KEY = \""+unstaged+"\"\n"), 0o644)

	e := testEnv(t, root)
	e.IsGitRepo, e.Staged, e.StagedFiles = true, true, map[string]bool{"cfg.py": true}
	out := Run(context.Background(), e, Registry()["gitleaks"], tool(t, "gitleaks"))
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	// Only the staged secret: neither the committed nor the unstaged one.
	if len(out.Run.Results) != 1 || out.Run.Results[0].URI() != "cfg.py" {
		t.Fatalf("results: %+v", out.Run.Results)
	}
	normalize.Run(out.Run, normalize.Options{Root: root, Tool: "gitleaks", Category: "secrets", Secret: out.Secret})
	b, _ := normalize.Canonical(out.Run)
	for _, s := range []string{committed, staged, unstaged} {
		if strings.Contains(string(b), s) {
			t.Fatal("secret leaked")
		}
	}
	if out.Run.Results[0].Properties[normalize.SecretHashKey] != normalize.SHA256Hex(staged) {
		t.Fatalf("secret hash missing: %v", out.Run.Results[0].Properties)
	}
	if start, _ := out.Run.Results[0].Lines(); start != 2 {
		t.Fatalf("line = %d", start)
	}
}

// In the upload job the CLI and the downloaded scanners sit in .leuchtfeuer/bin: dependency scans must
// not report their Go modules as the project's.
func TestDependencyScansSkipLeuchtfeuerFiles(t *testing.T) {
	bin := t.TempDir()
	root := t.TempDir()
	argsLog := filepath.Join(t.TempDir(), "args")
	fakeBin(t, bin, "syft", `
if [ "$1" = "version" ]; then echo "Version: 1.57.1"; exit 0; fi
echo "$@" >> "`+argsLog+`"
for a in "$@"; do case "$a" in cyclonedx-json=*) printf '{"bomFormat":"CycloneDX"}' > "${a#cyclonedx-json=}";; esac; done`)
	fakeBin(t, bin, "grype", `
if [ "$1" = "version" ]; then echo "Version: 0.121.3"; exit 0; fi
if [ "$1" = "db" ]; then echo '{}'; exit 0; fi
echo "$@" >> "`+argsLog+`"
while [ $# -gt 0 ]; do if [ "$1" = "--file" ]; then shift; printf '{"version":"2.1.0","runs":[]}' > "$1"; fi; shift; done`)
	isolatePath(t, bin)
	e := testEnv(t, root)
	for _, id := range []string{"syft", "grype"} {
		if out := Run(context.Background(), e, Registry()[id], tool(t, id)); out.Err != nil {
			t.Fatalf("%s: %v", id, out.Err)
		}
	}
	b, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if !strings.Contains(line, "--exclude ./.leuchtfeuer/**") {
			t.Errorf("call %d does not exclude .leuchtfeuer: %s", i, line)
		}
	}
}
