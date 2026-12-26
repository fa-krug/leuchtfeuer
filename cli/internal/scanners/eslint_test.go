package scanners

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
)

// fakeESLint is a project-local ESLint that records its arguments and writes a json-with-metadata
// report with one finding per linted file.
const fakeESLint = `
if [ "$1" = "--version" ]; then echo "v10.14.0"; exit 0; fi
echo "$@" > "$ARGS_FILE"
out=""; files=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) shift; out="$1" ;;
    -f|-c|--ignore-pattern) shift ;;
    -*) ;;
    *) files="$files $1" ;;
  esac
  shift
done
res=""
for f in $files; do
  [ -n "$res" ] && res="$res,"
  res="$res{\"filePath\":\"$PWD/$f\",\"messages\":[{\"ruleId\":\"no-var\",\"severity\":2,\"message\":\"Unexpected var.\",\"line\":1,\"column\":1,\"endLine\":1,\"endColumn\":10}],\"suppressedMessages\":[]}"
done
printf '{"results":[%s],"metadata":{"rulesMeta":{}}}' "$res" > "$out"
exit 1`

func write(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// monorepo: no ESLint config at the root, a web project with its own config and ESLint.
func monorepo(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "web/eslint.config.js", "export default [];\n", 0o644)
	write(t, root, "web/src/app.ts", "var a = 1;\n", 0o644)
	write(t, root, "scripts/tool.js", "var b = 2;\n", 0o644)
	write(t, root, "web/node_modules/.bin/eslint", "#!/bin/sh\n"+fakeESLint+"\n", 0o755)
	return root
}

func TestESLintUsesNestedProjectConfigWhenStaged(t *testing.T) {
	isolatePath(t, t.TempDir()) // no global ESLint
	root := monorepo(t)
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("ARGS_FILE", argsFile)
	e := testEnv(t, root)
	e.ConfigsDir = filepath.Join(t.TempDir(), "missing")
	e.Staged, e.StagedFiles = true, map[string]bool{"web/src/app.ts": true, "scripts/tool.js": true}
	if !Installed(e, "eslint") {
		t.Fatal("the project's own ESLint must count as installed")
	}
	out := Run(context.Background(), e, Registry()["eslint"], tool(t, "eslint"))
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	args, _ := os.ReadFile(argsFile)
	if strings.Contains(string(args), " -c ") || !strings.Contains(string(args), "json-with-metadata") {
		t.Fatalf("ESLint must find the project config itself and use the JSON fallback: %s", args)
	}
	if strings.Contains(string(args), "scripts/tool.js") {
		t.Fatalf("a file without any config must not be linted without the bundled config: %s", args)
	}
	if out.Version != "10.14.0" {
		t.Fatalf("version of the project's ESLint: %q", out.Version)
	}
	normalize.Run(out.Run, normalize.Options{Root: root, Tool: "eslint"})
	if len(out.Run.Results) != 1 || out.Run.Results[0].URI() != "web/src/app.ts" || out.Run.Results[0].RuleID != "no-var" {
		t.Fatalf("%+v", out.Run.Results)
	}
}

func TestESLintFullRunFindsProjectsBelowTheRoot(t *testing.T) {
	isolatePath(t, t.TempDir())
	root := monorepo(t)
	argsFile := filepath.Join(t.TempDir(), "args")
	t.Setenv("ARGS_FILE", argsFile)
	e := testEnv(t, root)
	e.ConfigsDir = filepath.Join(t.TempDir(), "missing")
	out := Run(context.Background(), e, Registry()["eslint"], tool(t, "eslint"))
	if out.Err != nil {
		t.Fatal(out.Err)
	}
	args, _ := os.ReadFile(argsFile)
	if fields := strings.Fields(string(args)); fields[len(fields)-1] != "web" {
		t.Fatalf("a full run must lint the project directory: %s", args)
	}
}

func TestESLintWithoutAnyConfigIsSkipped(t *testing.T) {
	bin := t.TempDir()
	fakeBin(t, bin, "eslint", fakeESLint)
	isolatePath(t, bin)
	root := t.TempDir()
	write(t, root, "a.js", "var a = 1;\n", 0o644)
	e := testEnv(t, root)
	e.ConfigsDir = filepath.Join(t.TempDir(), "missing")
	out := Run(context.Background(), e, Registry()["eslint"], tool(t, "eslint"))
	if why, ok := IsSkipped(out.Err); !ok || !strings.Contains(why, "no ESLint config") {
		t.Fatalf("expected a skip, got %v", out.Err)
	}
}

func TestESLintIsApplicableOnlyWithAConfig(t *testing.T) {
	root := t.TempDir()
	write(t, root, "server/src/a.ts", "let a = 1;\n", 0o644)
	e := testEnv(t, root)
	e.ConfigsDir = filepath.Join(t.TempDir(), "missing")
	e.ReportsDir = filepath.Join(root, ".leuchtfeuer", "reports")
	if why := eslintApplicable(e); !strings.Contains(why, "no ESLint config in the repository") {
		t.Fatalf("a repository without any ESLint config: %q", why)
	}
	outs := RunAll(context.Background(), e, []catalog.Tool{tool(t, "eslint")}, 1)
	if why, ok := IsSkipped(outs[0].Err); !ok || !strings.Contains(why, "no ESLint config") {
		t.Fatalf("pipeline without a config must say so, not that ESLint is missing: %v", outs[0].Err)
	}
	write(t, root, "server/eslint.config.mjs", "export default [];\n", 0o644)
	if why := eslintApplicable(e); why != "" {
		t.Fatalf("a project's config below the root: %q", why)
	}
	// A step's report is imported whatever the checkout holds.
	root2 := t.TempDir()
	e2 := testEnv(t, root2)
	e2.ConfigsDir = e.ConfigsDir
	e2.ReportsDir = filepath.Join(root2, "reports")
	write(t, root2, "reports/eslint.sarif", "{}", 0o644)
	if why := eslintApplicable(e2); why != "" {
		t.Fatalf("with a report: %q", why)
	}
}

func TestNearestESLintConfigDir(t *testing.T) {
	root := monorepo(t)
	if d := nearestESLintConfigDir(root, "web/src/app.ts"); d != filepath.Join(root, "web") {
		t.Fatal(d)
	}
	if d := nearestESLintConfigDir(root, "scripts/tool.js"); d != "" {
		t.Fatal(d)
	}
	if d := nearestESLintConfigDir(root, "."); d != "" {
		t.Fatal("the root itself is checked separately:", d)
	}
	write(t, root, "web/node_modules/pkg/eslint.config.js", "", 0o644)
	if got := nestedESLintConfigDirs(root, "."); len(got) != 1 || got[0] != filepath.Join(root, "web") {
		t.Fatalf("nested configs (node_modules skipped, outermost only): %v", got)
	}
}

func TestESLintWithoutInstalledDependenciesIsSkipped(t *testing.T) {
	bin := t.TempDir()
	fakeBin(t, bin, "eslint", fakeESLint) // a global ESLint, but the project's plugins are missing
	isolatePath(t, bin)
	root := t.TempDir()
	write(t, root, "web/package.json", "{}\n", 0o644)
	write(t, root, "web/eslint.config.js", "export default [];\n", 0o644)
	write(t, root, "web/src/app.ts", "var a = 1;\n", 0o644)
	e := testEnv(t, root)
	e.Staged, e.StagedFiles = true, map[string]bool{"web/src/app.ts": true}
	out := Run(context.Background(), e, Registry()["eslint"], tool(t, "eslint"))
	if why, ok := IsSkipped(out.Err); !ok || !strings.Contains(why, "run npm ci in web") {
		t.Fatalf("expected a skip naming the missing dependencies, got %v", out.Err)
	}
}
