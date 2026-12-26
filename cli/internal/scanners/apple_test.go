package scanners

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
)

// fakeSecret is what mobsfscan's hardcoded-secret rule would put into the snippet.
const fakeSecret = "s3cr3t-Value-42"

// mobsfSARIF mirrors mobsfscan 1.1.0's SARIF formatter: a regex (Objective-C) match whose snippet is
// the matched text and whose "columns" are file offsets, and a missing-control result attached to
// the scanned path.
const mobsfSARIF = `{"$schema":"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",` +
	`"version":"2.1.0","runs":[{"tool":{"driver":{"name":"mobsfscan","informationUri":"https://github.com/MobSF/mobsfscan",` +
	`"semanticVersion":"1.1.0","version":"1.1.0","rules":[` +
	`{"id":"ios_hardcoded_secret","name":"Files may contain hardcoded sensitive information (CWE-312)","defaultConfiguration":{"level":"warning"}},` +
	`{"id":"ios_jailbreak_detect","name":"This app does not have jailbreak detection","defaultConfiguration":{"level":"warning"}}]}},` +
	`"invocations":[{"endTimeUtc":"2026-11-14T10:00:00Z","executionSuccessful":true}],"results":[` +
	`{"ruleId":"ios_hardcoded_secret","ruleIndex":0,"level":"warning","message":{"text":"Files may contain hardcoded sensitive information like usernames, passwords, keys etc."},` +
	`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"Legacy/Crypto.m"},"region":{"startLine":3,"endLine":3,` +
	`"startColumn":57,"endColumn":88,"snippet":{"text":"password = \"` + fakeSecret + `\""}}}}],"properties":{"cwe":"cwe-312","masvs":"storage-14"}},` +
	`{"ruleId":"ios_jailbreak_detect","ruleIndex":1,"level":"warning","message":{"text":"This app does not have jailbreak detection."},` +
	`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"."},"region":{"startLine":1,"endLine":1,"startColumn":1,"endColumn":1,` +
	`"snippet":{"text":"Missing Best Practice"}}}}]}]}]}`

// swiftlintSARIF mirrors SwiftLint 0.65.1's SARIF reporter (all rules listed, relative paths).
const swiftlintSARIF = `{"$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json","runs":[{"results":[` +
	`{"level":"warning","locations":[{"physicalLocation":{"artifactLocation":{"uri":"App/ContentView.swift"},"region":{"startColumn":5,"startLine":4}}}],` +
	`"message":{"text":"SwiftUI state properties should be private"},"ruleId":"private_swiftui_state"}],` +
	`"tool":{"driver":{"informationUri":"https://github.com/realm/SwiftLint/blob/0.65.1/README.md","name":"SwiftLint","rules":[` +
	`{"fullDescription":{"text":"SwiftUI state properties should be private"},"helpUri":"https://realm.github.io/SwiftLint/private_swiftui_state.html",` +
	`"id":"private_swiftui_state","shortDescription":{"text":"Private SwiftUI State"}},` +
	`{"fullDescription":{"text":"Lines should not span too many characters."},"helpUri":"https://realm.github.io/SwiftLint/line_length.html",` +
	`"id":"line_length","shortDescription":{"text":"Line Length"}}],"semanticVersion":"0.65.1"}}}],"version":"2.1.0"}`

func appleRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"App/ContentView.swift":   "import SwiftUI\n\nstruct ContentView: View {\n    @State var count = 0\n    var body: some View { Text(\"\\(count)\") }\n}\n",
		"Legacy/Crypto.m":         "#import <Foundation/Foundation.h>\n\n@implementation Crypto - (void)run { NSString *password = \"" + fakeSecret + "\"; }\n@end\n",
		"Pods/Alamofire/AF.swift": "public enum AF {}\n",
	}
	for rel, c := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// argsRecorder is a fake binary body that saves its arguments (one per line) to argsFile and writes
// report to the path following outFlag.
func argsRecorder(argsFile, versionArg, version, outFlag, report string, exit int) string {
	return `
if [ "$1" = "` + versionArg + `" ]; then echo "` + version + `"; exit 0; fi
for a in "$@"; do echo "$a"; done > "` + argsFile + `"
while [ $# -gt 0 ]; do
  if [ "$1" = "` + outFlag + `" ]; then shift; printf '%s' '` + strings.ReplaceAll(report, "'", `'\''`) + `' > "$1"; fi
  shift
done
exit ` + string(rune('0'+exit))
}

func recordedArgs(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}

func TestSwiftLintRunner(t *testing.T) {
	bin := t.TempDir()
	root := appleRepo(t)
	argsFile := filepath.Join(t.TempDir(), "args")
	// Exit 2 = violations with severity error: findings, not a failure.
	fakeBin(t, bin, "swiftlint", argsRecorder(argsFile, "version", "0.65.1", "--output", swiftlintSARIF, 2))
	isolatePath(t, bin)
	e := testEnv(t, root)
	out := Run(context.Background(), e, Registry()["swiftlint"], tool(t, "swiftlint"))
	if out.Err != nil || out.Version != "0.65.1" || len(out.Run.Results) != 1 || !out.Run.Succeeded() {
		t.Fatalf("%+v %v", out, out.Err)
	}
	args := recordedArgs(t, argsFile)
	if args[0] != "lint" || indexOf(args, "--force-exclude") < 0 || indexOf(args, "sarif") < 0 {
		t.Fatalf("args: %v", args)
	}
	if indexOf(args, "App/ContentView.swift") < 0 || indexOf(args, "Pods/Alamofire/AF.swift") >= 0 {
		t.Fatalf("Swift files of the repository only, without Pods: %v", args)
	}
	i := indexOf(args, "--config")
	if i < 0 {
		t.Fatalf("no .swiftlint.yml: the default config must be passed: %v", args)
	}
	cfg, err := os.ReadFile(args[i+1])
	if err != nil || string(cfg) != swiftLintDefaultConfig {
		t.Fatalf("default config %q: %v", cfg, err)
	}
	normalize.Run(out.Run, normalize.Options{Root: root, Tool: "swiftlint"})
	if len(out.Run.Tool.Driver.Rules) != 1 || out.Run.Results[0].URI() != "App/ContentView.swift" {
		t.Fatalf("unused rules pruned, relative uri: %+v", out.Run.Tool.Driver.Rules)
	}

	// The project's own configuration wins.
	if err := os.WriteFile(filepath.Join(root, ".swiftlint.yml"), []byte("disabled_rules: [line_length]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out = Run(context.Background(), e, Registry()["swiftlint"], tool(t, "swiftlint"))
	if out.Err != nil || indexOf(recordedArgs(t, argsFile), "--config") >= 0 {
		t.Fatalf("project config must be used: %v %v", out.Err, recordedArgs(t, argsFile))
	}

	// Anything else than 0 or 2 is a failure.
	fakeBin(t, bin, "swiftlint", argsRecorder(argsFile, "version", "0.65.1", "--output", "", 1))
	out = Run(context.Background(), e, Registry()["swiftlint"], tool(t, "swiftlint"))
	if out.Err == nil || out.Run.Succeeded() {
		t.Fatal("exit 1 must fail the tool")
	}
}

func TestMobSFScanRunner(t *testing.T) {
	bin := t.TempDir()
	root := appleRepo(t)
	argsFile := filepath.Join(t.TempDir(), "args")
	fakeBin(t, bin, "mobsfscan", argsRecorder(argsFile, "--version", "mobsfscan: v1.1.0 | Ajin Abraham | opensecurity.in", "-o", mobsfSARIF, 0))
	isolatePath(t, bin)
	e := testEnv(t, root)
	out := Run(context.Background(), e, Registry()["mobsfscan"], tool(t, "mobsfscan"))
	if out.Err != nil || out.Version != "1.1.0" || !out.Run.Succeeded() {
		t.Fatalf("%+v %v", out, out.Err)
	}
	args := recordedArgs(t, argsFile)
	if i := indexOf(args, "--type"); i < 0 || args[i+1] != "ios" || indexOf(args, "--no-fail") < 0 {
		t.Fatalf("iOS rules must be requested explicitly: %v", args)
	}
	i := indexOf(args, "-c")
	if i < 0 {
		t.Fatalf("no .mobsf: the default config must be passed: %v", args)
	}
	if cfg, err := os.ReadFile(args[i+1]); err != nil || string(cfg) != mobsfDefaultConfig {
		t.Fatalf("default config %q: %v", cfg, err)
	}
	assertCleanMobSF(t, root, out)

	// A .mobsf at the root is passed explicitly (mobsfscan looks for it in its first path only).
	if err := os.WriteFile(filepath.Join(root, ".mobsf"), []byte("ignore-rules: [ios_log]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = Run(context.Background(), e, Registry()["mobsfscan"], tool(t, "mobsfscan"))
	if args := recordedArgs(t, argsFile); indexOf(args, "-c") < 0 || args[indexOf(args, "-c")+1] != ".mobsf" {
		t.Fatalf("project config: %v", args)
	}
}

// assertCleanMobSF checks that only the located result is left, without snippet or columns, and that
// the secret appears nowhere in the normalized run.
func assertCleanMobSF(t *testing.T, root string, out *Output) {
	t.Helper()
	if len(out.Run.Results) != 1 || out.Run.Results[0].RuleID != "ios_hardcoded_secret" {
		t.Fatalf("missing-control advice must be dropped: %+v", out.Run.Results)
	}
	reg := out.Run.Results[0].PrimaryLocation().Region
	if reg.Snippet != nil || reg.StartColumn != 0 || reg.EndColumn != 0 || reg.StartLine != 3 {
		t.Fatalf("region: %+v", reg)
	}
	normalize.Run(out.Run, normalize.Options{Root: root, Tool: "mobsfscan"})
	b, err := normalize.Canonical(out.Run)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), fakeSecret) {
		t.Fatalf("secret leaked into the run: %s", b)
	}
	if len(out.Run.Tool.Driver.Rules) != 1 {
		t.Fatalf("rules of dropped results are pruned: %+v", out.Run.Tool.Driver.Rules)
	}
}

func TestAppleReportsAreImported(t *testing.T) {
	root := appleRepo(t)
	reports := filepath.Join(root, ".leuchtfeuer", "reports")
	if err := os.MkdirAll(reports, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"mobsfscan.sarif": mobsfSARIF, "swiftlint.sarif": swiftlintSARIF} {
		if err := os.WriteFile(filepath.Join(reports, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", t.TempDir())
	stack, err := detect.Detect(root, detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	e := NewEnv(root, t.TempDir(), &config.Config{Version: 1}, stack, &ci.Metadata{})
	e.ReportsDir = reports
	out := Run(context.Background(), e, Registry()["mobsfscan"], tool(t, "mobsfscan"))
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	assertCleanMobSF(t, root, out)
	out = Run(context.Background(), e, Registry()["swiftlint"], tool(t, "swiftlint"))
	if out.Err != nil || len(out.Run.Results) != 1 || out.Run.Results[0].RuleID != "private_swiftui_state" {
		t.Fatalf("swiftlint import: %+v %v", out.Run, out.Err)
	}
}

func TestAppleApplicable(t *testing.T) {
	reg := Registry()
	objc := t.TempDir()
	_ = os.WriteFile(filepath.Join(objc, "Crypto.m"), []byte("@end\n"), 0o644)
	e := testEnv(t, objc)
	if reg["mobsfscan"].Applicable(e) != "" || reg["swiftlint"].Applicable(e) != "no Swift files" {
		t.Fatal("Objective-C only: mobsfscan runs, SwiftLint is skipped")
	}
	e = testEnv(t, t.TempDir())
	if reg["mobsfscan"].Applicable(e) == "" {
		t.Fatal("no Swift or Objective-C: mobsfscan is skipped")
	}
}

// TestAppleDefaultsMatchPipeline keeps the configs the pipeline steps write (tool catalog) and the
// ones local runs use identical, so an imported report equals a local run.
func TestAppleDefaultsMatchPipeline(t *testing.T) {
	var raw struct {
		Tools []struct {
			ID string `json:"id"`
			CI struct {
				Script []string `json:"script"`
			} `json:"ci"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(catalog.Raw(), &raw); err != nil {
		t.Fatal(err)
	}
	scripts := map[string]string{}
	for _, tl := range raw.Tools {
		scripts[tl.ID] = strings.Join(tl.CI.Script, "\n")
	}
	for id, cfg := range map[string]string{"swiftlint": swiftLintDefaultConfig, "mobsfscan": mobsfDefaultConfig} {
		script := scripts[id]
		for _, line := range strings.Split(strings.TrimSpace(cfg), "\n") {
			if !strings.Contains(script, "'"+line+"'") {
				t.Errorf("%s: pipeline step does not write %q", id, line)
			}
		}
	}
	if got := lizardLanguage(detect.ObjectiveC); got != "objectivec" {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(tool(t, "mobsfscan").Languages, []string{detect.Swift, detect.ObjectiveC}) {
		t.Fatal(tool(t, "mobsfscan").Languages)
	}
}
