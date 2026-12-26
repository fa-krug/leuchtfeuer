package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// defaultExcludes are directories no runner should descend into by default.
// Pods and Carthage hold vendored CocoaPods and Carthage dependencies of Swift/Objective-C apps.
var defaultExcludes = []string{
	".git", "node_modules", ".venv", "venv", ".tox", "__pycache__", ".leuchtfeuer", "vendor", "dist", "Pods", "Carthage",
}

func runners() []*Runner {
	return []*Runner{
		opengrepRunner(), banditRunner(), gosecRunner(), mobsfscanRunner(), ruffRunner(), eslintRunner(),
		biomeRunner(), golangciRunner(), swiftlintRunner(), stylelintRunner(), mypyRunner(), pyrightRunner(),
		tscRunner(), gitleaksRunner(), grypeRunner(), syftRunner(), osvRunner(), checkovRunner(),
		hadolintRunner(), shellcheckRunner(), lizardRunner(), jscpdRunner(),
	}
}

func run(ctx context.Context, inv *Invocation, e *Env, args []string, ok ...int) (*ExecResult, error) {
	e.Logf("  $ %s %s", filepath.Base(inv.BinPath), strings.Join(args, " "))
	return Exec(ctx, 0, Command{Bin: inv.BinPath, Args: args, Dir: e.Root, OK: ok})
}

func withConfig(flag, cfg string) []string {
	if cfg == "" {
		return nil
	}
	if strings.HasSuffix(flag, "=") {
		return []string{flag + cfg}
	}
	return []string{flag, cfg}
}

// ---------------------------------------------------------------- SAST

func opengrepRunner() *Runner {
	return &Runner{
		ID: "opengrep", Bin: "opengrep", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			if st, err := os.Stat(e.RulesDir); err != nil || !st.IsDir() {
				return nil, fmt.Errorf("vendored rules directory %s not found (set %s)", e.RulesDir, EnvRulesDir)
			}
			out := inv.OutFile("opengrep.sarif")
			pinned := []string{"scan", "--sarif", "--output", out, "--quiet", "--config", e.RulesDir}
			pinned = append(pinned, withConfig("--config", inv.Settings.Config)...)
			for _, x := range append(defaultExcludes, e.Config.Paths.Exclude...) {
				pinned = append(pinned, "--exclude", x)
			}
			if _, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...), 1); err != nil {
				return nil, err
			}
			r, err := readSARIF(out)
			if err != nil {
				return nil, err
			}
			dirs := []string{e.RulesDir}
			if c := inv.Settings.Config; c != "" {
				dirs = append(dirs, c, filepath.Join(e.Root, c))
			}
			trimRulePrefix(r, dirs...)
			return r, nil
		},
	}
}

// trimRulePrefix removes the path prefix Opengrep/Semgrep put in front of rule ids loaded from a
// local directory, so rule ids do not depend on where the rules are installed: the image's
// /opt/leuchtfeuer/rules/opengrep gives "opt.leuchtfeuer.rules.opengrep.<id>". The engine turns the
// directory's path into dotted form and keeps only [A-Za-z0-9._-] of it; a leading dot of a hidden
// directory (the pipeline's .leuchtfeuer/rules/opengrep) may stay or go, so both forms match.
func trimRulePrefix(r *sarif.Run, dirs ...string) {
	var prefixes []string
	for _, d := range dirs {
		d = strings.Trim(filepath.ToSlash(filepath.Clean(d)), "/.")
		if d == "" {
			continue
		}
		p := strings.ReplaceAll(d, "/", ".") + "."
		prefixes = append(prefixes, p)
		if s := ruleIDFragment(p); s != p {
			prefixes = append(prefixes, s)
		}
	}
	trim := func(id string) string {
		bare := strings.TrimLeft(id, ".")
		for _, p := range prefixes {
			if strings.HasPrefix(bare, p) {
				return strings.TrimPrefix(bare, p)
			}
		}
		return id
	}
	for _, rule := range r.Tool.Driver.Rules {
		rule.ID = trim(rule.ID)
		if rule.Name != "" {
			rule.Name = trim(rule.Name)
		}
	}
	for _, res := range r.Results {
		res.RuleID = trim(res.RuleID)
	}
}

// ruleIDFragment keeps the characters a rule id may hold ([A-Za-z0-9._-]), as the engine does with
// the directory part of an id.
func ruleIDFragment(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		}
		return -1
	}, s)
}

func banditRunner() *Runner {
	return &Runner{
		ID: "bandit", Bin: "bandit", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("bandit.sarif")
			var ex []string
			for _, d := range defaultExcludes {
				ex = append(ex, "./"+d)
			}
			pinned := []string{"-r", "-f", "sarif", "-o", out, "-q", "--exit-zero", "-x", strings.Join(ex, ",")}
			pinned = append(pinned, withConfig("-c", inv.Settings.Config)...)
			if _, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...), 1); err != nil {
				return nil, err
			}
			return readSARIF(out)
		},
	}
}

// goModuleDirs returns the directories (relative to root) containing go.mod files under the
// targets; "." when Go files exist without a go.mod.
func goModuleDirs(e *Env, inv *Invocation) []string {
	var dirs []string
	targets := inv.Targets(e)
	for _, m := range e.Stack.Markers {
		if path.Base(m) == "go.mod" && within(m, targets) {
			dirs = append(dirs, path.Dir(m))
		}
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}
	return dirs
}

// perModule runs fn in every Go module and merges the runs.
func perModule(ctx context.Context, e *Env, inv *Invocation, fn func(dir, out string) error) (*sarif.Run, error) {
	var runs []*sarif.Run
	var errs []string
	for i, dir := range goModuleDirs(e, inv) {
		out := inv.OutFile(fmt.Sprintf("%s-%d.sarif", inv.Tool.ID, i))
		if err := fn(dir, out); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", dir, err))
			continue
		}
		r, err := readSARIF(out)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", dir, err))
			continue
		}
		rebase(r, dir)
		runs = append(runs, r)
	}
	if len(runs) == 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	merged := sarif.MergeRuns(runs)
	if len(errs) > 0 {
		return merged, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return merged, nil
}

func gosecRunner() *Runner {
	return &Runner{
		ID: "gosec", Bin: "gosec", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			return perModule(ctx, e, inv, func(dir, out string) error {
				pinned := []string{"-fmt", "sarif", "-out", out, "-no-fail", "-quiet", "-exclude-dir=node_modules", "-exclude-dir=vendor"}
				pinned = append(pinned, withConfig("-conf", inv.Settings.Config)...)
				args := inv.args(pinned, "./...")
				e.Logf("  $ (cd %s) gosec %s", dir, strings.Join(args, " "))
				_, err := Exec(ctx, 0, Command{Bin: inv.BinPath, Args: args, Dir: filepath.Join(e.Root, dir), OK: []int{1}})
				return err
			})
		},
	}
}

// mobsfDefaultConfig keeps dependency and build directories out of mobsfscan when the repository has
// no .mobsf of its own. mobsfscan matches ignore-paths as substrings of the file path. The pipeline
// step in the tool catalog writes the same file.
const mobsfDefaultConfig = "ignore-paths: [Pods/, Carthage/, vendor/, node_modules/, .build/, .leuchtfeuer/]\n"

func mobsfscanRunner() *Runner {
	return &Runner{
		ID: "mobsfscan", Bin: "mobsfscan", VersionArgs: []string{"--version"},
		Applicable: func(e *Env) string {
			if !e.Stack.Has(detect.Swift) && !e.Stack.Has(detect.ObjectiveC) {
				return "no Swift or Objective-C files"
			}
			return ""
		},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("mobsfscan.sarif")
			// --type ios: in auto mode mobsfscan scans only the Android sources of a repository
			// that has both, so the iOS rules are requested explicitly.
			pinned := []string{"--type", "ios", "--sarif", "--no-fail", "-o", out}
			switch {
			case inv.Settings.Config != "":
				pinned = append(pinned, "-c", inv.Settings.Config)
			case detect.HasAny(e.Root, []string{".mobsf"}) != "":
				// mobsfscan only looks for .mobsf in its first path, which may be a sub-directory.
				pinned = append(pinned, "-c", ".mobsf")
			default:
				cfg := inv.OutFile("mobsf.yml")
				if err := os.WriteFile(cfg, []byte(mobsfDefaultConfig), 0o600); err != nil {
					return nil, err
				}
				pinned = append(pinned, "-c", cfg)
			}
			if _, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...)); err != nil {
				return nil, err
			}
			r, err := readSARIF(out)
			if err != nil {
				return nil, err
			}
			cleanMobSF(r)
			return r, nil
		},
	}
}

// mobsfMissingControl is the snippet mobsfscan puts on advice about a control the app lacks (for
// example jailbreak detection); such a result points at the scanned directory, not at code.
const mobsfMissingControl = "Missing Best Practice"

// cleanMobSF drops results without a code location and removes what must not be uploaded or cannot
// be trusted: snippets (the hardcoded-secret rule's snippet is the secret) and columns (mobsfscan's
// regex rules for Objective-C report file offsets there). Lines stay; fingerprints use them.
func cleanMobSF(r *sarif.Run) {
	kept := r.Results[:0]
	for _, res := range r.Results {
		pl := res.PrimaryLocation()
		if pl == nil || pl.ArtifactLocation == nil {
			continue
		}
		uri := strings.TrimPrefix(pl.ArtifactLocation.URI, "./")
		if uri == "" || uri == "." || (pl.Region != nil && pl.Region.Snippet != nil && pl.Region.Snippet.Text == mobsfMissingControl) {
			continue
		}
		for _, l := range append(append([]*sarif.Location{}, res.Locations...), res.RelatedLocations...) {
			if l == nil || l.PhysicalLocation == nil || l.PhysicalLocation.Region == nil {
				continue
			}
			reg := l.PhysicalLocation.Region
			reg.Snippet, reg.StartColumn, reg.EndColumn = nil, 0, 0
		}
		kept = append(kept, res)
	}
	r.Results = kept
}

// ---------------------------------------------------------------- Lint

func ruffRunner() *Runner {
	return &Runner{
		ID: "ruff", Bin: "ruff", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("ruff.sarif")
			pinned := []string{"check", "--output-format", "sarif", "--exit-zero", "--no-cache", "--output-file", out}
			pinned = append(pinned, withConfig("--config", inv.Settings.Config)...)
			if len(e.Config.Paths.Exclude) > 0 {
				pinned = append(pinned, "--extend-exclude", strings.Join(e.Config.Paths.Exclude, ","))
			}
			if e.Staged {
				// Explicitly passed files honor the project's excludes only with this flag.
				pinned = append(pinned, "--force-exclude")
			}
			if _, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...)); err != nil {
				return nil, err
			}
			return readSARIF(out)
		},
	}
}

func eslintRunner() *Runner {
	return &Runner{
		ID: "eslint", Bin: "eslint", VersionArgs: []string{"--version"},
		Applicable: eslintApplicable,
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			groups, skipped, err := eslintGroups(e, inv)
			if err != nil {
				return nil, err
			}
			if skipped > 0 {
				e.Logf("  eslint: %d path(s) without an ESLint config skipped (no bundled config in %s)", skipped, e.ConfigsDir)
			}
			var runs []*sarif.Run
			for i, g := range groups {
				r, err := runESLint(ctx, e, inv, g, i)
				if err != nil {
					return nil, err
				}
				runs = append(runs, r)
			}
			return sarif.MergeRuns(runs), nil
		},
	}
}

// eslintApplicable skips ESLint in a repository without any ESLint config (at the root or in a project
// below it), without `tools.eslint.config` and without the bundled config: ESLint has nothing to check
// with, and the pipeline step leaves no report. A step's report is always imported.
func eslintApplicable(e *Env) string {
	if FindReport(e.ReportsDir, "eslint") != "" || (e.Config != nil && e.Config.Tools["eslint"].Config != "") {
		return ""
	}
	if detect.HasAny(e.Root, detect.ESLintConfigs) != "" || len(nestedESLintConfigDirs(e.Root, ".")) > 0 ||
		fileExists(filepath.Join(e.ConfigsDir, "eslint.config.mjs")) {
		return ""
	}
	return "no ESLint config in the repository (eslint.config.* or .eslintrc*)"
}

// eslintGroup is one ESLint invocation: the targets that share a configuration.
type eslintGroup struct {
	config  string // -c value; empty when ESLint finds the project's own config itself
	dir     string // directory of the project config (absolute), to prefer its ESLint and formatter
	targets []string
}

// eslintGroups decides how ESLint runs. An explicit `tools.eslint.config` or a config at the root
// is used for every target. Otherwise each target uses the nearest project config in its own
// directory or above (ESLint 10 looks configs up from each file, which covers monorepos such as
// `frontend/eslint.config.js`); targets without one get the bundled config, or are skipped when it
// is missing. It returns how many targets were skipped.
func eslintGroups(e *Env, inv *Invocation) ([]eslintGroup, int, error) {
	targets := inv.Targets(e)
	switch {
	case inv.Settings.Config != "":
		dir := filepath.Dir(filepath.Join(e.Root, inv.Settings.Config))
		return []eslintGroup{{config: inv.Settings.Config, dir: dir, targets: targets}}, 0, nil
	case detect.HasAny(e.Root, detect.ESLintConfigs) != "":
		return []eslintGroup{{dir: e.Root, targets: targets}}, 0, nil
	}
	byDir := map[string][]string{}
	var rest []string
	for _, t := range targets {
		if d := nearestESLintConfigDir(e.Root, t); d != "" {
			byDir[d] = append(byDir[d], t)
			continue
		}
		// A directory (e.g. "." in a full run) may hold projects with their own config below it.
		nested := nestedESLintConfigDirs(e.Root, t)
		for _, d := range nested {
			rel, _ := filepath.Rel(e.Root, d)
			byDir[d] = append(byDir[d], filepath.ToSlash(rel))
		}
		if len(nested) == 0 {
			rest = append(rest, t)
		}
	}
	var groups []eslintGroup
	if len(byDir) > 0 {
		dirs := sarif.SortedKeys(byDir)
		var own []string
		for _, d := range dirs {
			own = append(own, byDir[d]...)
		}
		// One invocation for all of them: ESLint picks each file's config itself. The binary and
		// formatter of the first project are preferred.
		groups = append(groups, eslintGroup{dir: dirs[0], targets: own})
	}
	skipped := 0
	if len(rest) > 0 {
		bundled := filepath.Join(e.ConfigsDir, "eslint.config.mjs")
		if _, err := os.Stat(bundled); err == nil {
			groups = append(groups, eslintGroup{config: bundled, targets: rest})
		} else {
			skipped = len(rest)
		}
	}
	if len(groups) == 0 {
		return nil, skipped, errSkipped(fmt.Sprintf("no ESLint config in the repository for these files and no bundled config (%s)", filepath.Join(e.ConfigsDir, "eslint.config.mjs")))
	}
	return groups, skipped, nil
}

// nearestESLintConfigDir returns the absolute directory of the nearest ESLint config for a target
// (a file or directory relative to root), searching its directory and its parents up to, not
// including, the root; "" when there is none.
func nearestESLintConfigDir(root, target string) string {
	dir := filepath.Join(root, target)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		rel, err := filepath.Rel(root, dir)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return ""
		}
		if detect.HasAny(dir, detect.ESLintConfigs) != "" {
			return dir
		}
		dir = filepath.Dir(dir)
	}
}

// nestedESLintConfigDirs returns the absolute directories below a directory target (relative to
// root) that hold their own ESLint config, outermost only, skipping dependency, build and hidden
// directories; nil for a file target.
func nestedESLintConfigDirs(root, target string) []string {
	base := filepath.Join(root, target)
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		return nil
	}
	const maxDepth = 4
	var out []string
	_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if p != base {
			name := d.Name()
			if strings.HasPrefix(name, ".") || skipDirs[name] {
				return filepath.SkipDir
			}
			if rel, _ := filepath.Rel(base, p); strings.Count(filepath.ToSlash(rel), "/") >= maxDepth {
				return filepath.SkipDir
			}
			if detect.HasAny(p, detect.ESLintConfigs) != "" {
				out = append(out, p)
				return filepath.SkipDir
			}
		}
		return nil
	})
	return out
}

// skipDirs are never searched for nested project configs.
var skipDirs = map[string]bool{"node_modules": true, "dist": true, "build": true, "vendor": true, "coverage": true, "out": true}

// findUp returns the first existing <dir>/<rel> from dir up to the root; "" when none exists.
func findUp(root, dir, rel string) string {
	if dir == "" {
		dir = root
	}
	for {
		if p := filepath.Join(dir, rel); fileExists(p) {
			return p
		}
		if dir == root || !strings.HasPrefix(dir, root) {
			return ""
		}
		dir = filepath.Dir(dir)
	}
}

// dirUp reports whether <dir>/<name> is a directory for dir or one of its parents up to the root.
func dirUp(root, dir, name string) bool {
	for {
		if st, err := os.Stat(filepath.Join(dir, name)); err == nil && st.IsDir() {
			return true
		}
		if dir == root || !strings.HasPrefix(dir, root) {
			return false
		}
		dir = filepath.Dir(dir)
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func runESLint(ctx context.Context, e *Env, inv *Invocation, g eslintGroup, i int) (*sarif.Run, error) {
	if g.config == "" && g.dir != "" && fileExists(filepath.Join(g.dir, "package.json")) && !dirUp(e.Root, g.dir, "node_modules") {
		// The project's config imports its plugins from node_modules; without them ESLint crashes.
		rel, _ := filepath.Rel(e.Root, g.dir)
		return nil, errSkipped(fmt.Sprintf("the dependencies of %s are not installed (run npm ci in %s)", filepath.ToSlash(rel), filepath.ToSlash(rel)))
	}
	gi := *inv
	// The project's own ESLint matches its plugins and config.
	if local := findUp(e.Root, g.dir, filepath.Join("node_modules", ".bin", "eslint")); local != "" && local != inv.BinPath {
		gi.BinPath = local
		if v := BinaryVersion(ctx, local, []string{"--version"}); v != "" {
			gi.Version = v
			if i == 0 {
				// Report the version that actually ran.
				inv.Version, inv.Out.Version = v, v
			}
		}
	}
	sarifFormatter := filepath.Join("node_modules", "@microsoft", "eslint-formatter-sarif", "sarif.js")
	formatter := filepath.Join(e.NodeDir, sarifFormatter)
	if !fileExists(formatter) {
		formatter = findUp(e.Root, g.dir, sarifFormatter)
	}
	var out string
	var pinned []string
	if formatter != "" {
		out = gi.OutFile(fmt.Sprintf("eslint-%d.sarif", i))
		pinned = []string{"-f", formatter}
	} else {
		// Without the SARIF formatter, ESLint's built-in JSON output is converted here.
		out = gi.OutFile(fmt.Sprintf("eslint-%d.json", i))
		pinned = []string{"-f", "json-with-metadata"}
	}
	pinned = append(pinned, "-o", out, "--no-error-on-unmatched-pattern")
	if g.config != "" {
		pinned = append(pinned, "-c", g.config)
	}
	for _, x := range e.Config.Paths.Exclude {
		pinned = append(pinned, "--ignore-pattern", x)
	}
	if e.Staged {
		// Staged files the project's config ignores are skipped silently.
		pinned = append(pinned, "--no-warn-ignored")
	}
	if _, err := run(ctx, &gi, e, gi.args(pinned, g.targets...), 1); err != nil {
		return nil, err
	}
	if formatter != "" {
		return readSARIF(out)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		return nil, fmt.Errorf("no ESLint report written: %w", err)
	}
	return sarif.ESLint(b, gi.Version)
}

func biomeRunner() *Runner {
	return &Runner{
		ID: "biome", Bin: "biome", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			pinned := []string{"lint", "--reporter=json", "--max-diagnostics=none", "--colors=off"}
			pinned = append(pinned, withConfig("--config-path", inv.Settings.Config)...)
			if e.Staged {
				// Staged files the project's config ignores or Biome cannot handle are skipped.
				pinned = append(pinned, "--no-errors-on-unmatched", "--files-ignore-unknown=true")
			}
			res, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...), 1)
			if err != nil {
				return nil, err
			}
			return sarif.Biome(res.Stdout, inv.Version)
		},
	}
}

func golangciRunner() *Runner {
	return &Runner{
		ID: "golangci-lint", Bin: "golangci-lint", VersionArgs: []string{"version", "--short"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			return perModule(ctx, e, inv, func(dir, out string) error {
				pinned := []string{"run", "--output.sarif.path=" + out, "--output.text.path=stderr", "--issues-exit-code=0", "--show-stats=false", "--allow-parallel-runners"}
				pinned = append(pinned, withConfig("--config", inv.Settings.Config)...)
				args := inv.args(pinned, "./...")
				e.Logf("  $ (cd %s) golangci-lint %s", dir, strings.Join(args, " "))
				_, err := Exec(ctx, 0, Command{Bin: inv.BinPath, Args: args, Dir: filepath.Join(e.Root, dir)})
				return err
			})
		},
	}
}

// swiftLintDefaultConfig applies when the repository has no .swiftlint.yml: SwiftLint's default
// rules plus its opt-in SwiftUI rules. The pipeline step in the tool catalog writes the same file.
const swiftLintDefaultConfig = "excluded: [Pods, Carthage, vendor, node_modules, .build, .leuchtfeuer]\n" +
	"opt_in_rules: [accessibility_label_for_image, accessibility_trait_for_button, private_swiftui_state]\n"

func swiftlintRunner() *Runner {
	return &Runner{
		ID: "swiftlint", Bin: "swiftlint", VersionArgs: []string{"version"},
		Applicable: func(e *Env) string {
			if len(e.Stack.FilesFor(detect.Swift)) == 0 {
				return "no Swift files"
			}
			return ""
		},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			files := inv.Files(e, detect.Swift)
			if len(files) == 0 {
				return sarif.NewRun("SwiftLint", inv.Version, ""), nil
			}
			out := inv.OutFile("swiftlint.sarif")
			pinned := []string{"lint", "--quiet", "--no-cache", "--force-exclude", "--reporter", "sarif", "--output", out}
			switch {
			case inv.Settings.Config != "":
				pinned = append(pinned, "--config", inv.Settings.Config)
			case detect.HasAny(e.Root, []string{".swiftlint.yml"}) != "":
				// The project's own configuration is picked up automatically.
			default:
				cfg := inv.OutFile("swiftlint.yml")
				if err := os.WriteFile(cfg, []byte(swiftLintDefaultConfig), 0o600); err != nil {
					return nil, err
				}
				pinned = append(pinned, "--config", cfg)
			}
			// 2 = violations with severity error were found.
			if _, err := run(ctx, inv, e, inv.args(pinned, files...), 2); err != nil {
				return nil, err
			}
			return readSARIF(out)
		},
	}
}

func stylelintRunner() *Runner {
	return &Runner{
		ID: "stylelint", Bin: "stylelint", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("stylelint.json")
			pinned := []string{"--formatter", "json", "--output-file", out, "--allow-empty-input", "--no-color"}
			exts := "css"
			switch {
			case inv.Settings.Config != "":
				pinned = append(pinned, "--config", inv.Settings.Config)
				exts = "{css,scss}"
			case detect.HasAny(e.Root, detect.StylelintConfigs) != "":
				exts = "{css,scss}"
			default:
				bundled := filepath.Join(e.ConfigsDir, "stylelint.config.json")
				if _, err := os.Stat(bundled); err != nil {
					return nil, fmt.Errorf("the repository has no Stylelint config and the bundled config %s is missing", bundled)
				}
				pinned = append(pinned, "--config", bundled, "--config-basedir", e.NodeDir)
			}
			for _, x := range e.Config.Paths.Exclude {
				pinned = append(pinned, "--ignore-pattern", x)
			}
			var globs []string
			for _, t := range inv.Targets(e) {
				switch {
				case !e.Staged:
					globs = append(globs, path.Join(t, "**", "*."+exts))
				case strings.HasSuffix(t, ".css") || (exts != "css" && strings.HasSuffix(t, ".scss")):
					globs = append(globs, t)
				}
			}
			if len(globs) == 0 {
				return sarif.NewRun("Stylelint", inv.Version, ""), nil
			}
			if _, err := run(ctx, inv, e, inv.args(pinned, globs...), 2); err != nil {
				return nil, err
			}
			b, err := os.ReadFile(out)
			if err != nil {
				return nil, fmt.Errorf("no report written: %w", err)
			}
			if len(bytes.TrimSpace(b)) == 0 {
				return sarif.NewRun("Stylelint", inv.Version, ""), nil
			}
			return sarif.Stylelint(b, inv.Version)
		},
	}
}

// ---------------------------------------------------------------- Type checking

func hasMypyConfig(root string) bool {
	if detect.HasAny(root, []string{"mypy.ini", ".mypy.ini"}) != "" {
		return true
	}
	for name, section := range map[string]string{"pyproject.toml": "[tool.mypy", "setup.cfg": "[mypy"} {
		if b, err := os.ReadFile(filepath.Join(root, name)); err == nil && bytes.Contains(b, []byte(section)) {
			return true
		}
	}
	return false
}

// pythonProjectDirs returns the Python project roots (pyproject.toml, setup.py, setup.cfg, mypy.ini)
// under the targets that are not excluded. Monorepos often contain several projects with the same
// top-level package name, which mypy cannot check in one invocation ("Duplicate module named").
func pythonProjectDirs(e *Env, inv *Invocation) []string {
	targets := inv.Targets(e)
	seen := map[string]bool{}
	var dirs []string
	for _, m := range e.Stack.Markers {
		switch path.Base(m) {
		case "pyproject.toml", "setup.py", "setup.cfg", "mypy.ini":
		default:
			continue
		}
		dir := path.Dir(m)
		if !within(m, targets) || normalize.Excluded(m, e.Config.Paths.Exclude) || seen[dir] {
			continue
		}
		if dir == "." {
			return []string{"."}
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	// Drop nested projects: the outer project already covers them.
	var out []string
	for _, d := range dirs {
		if len(out) > 0 && strings.HasPrefix(d, out[len(out)-1]+"/") {
			continue
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return []string{"."}
	}
	return out
}

func mypyRunner() *Runner {
	return &Runner{
		ID: "mypy", Bin: "mypy", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			var runs []*sarif.Run
			var errs []string
			for i, dir := range pythonProjectDirs(e, inv) {
				abs := filepath.Join(e.Root, dir)
				pinned := []string{"--output", "json", "--show-column-numbers", "--show-error-end", "--no-error-summary",
					"--no-pretty", "--cache-dir", inv.OutFile(fmt.Sprintf("mypy-cache-%d", i)),
					"--exclude", `(^|/)(\.venv|venv|node_modules|\.tox|build|dist)/`}
				for _, ex := range e.Config.Paths.Exclude {
					pinned = append(pinned, "--exclude", GlobToRegex(ex))
				}
				if inv.Settings.Config != "" {
					pinned = append(pinned, "--config-file", filepath.Join(e.Root, inv.Settings.Config))
				} else if !hasMypyConfig(abs) {
					// Third-party packages are usually not installed where the scan runs.
					pinned = append(pinned, "--ignore-missing-imports")
				}
				args := inv.args(pinned, ".")
				e.Logf("  $ (cd %s) mypy %s", dir, strings.Join(args, " "))
				res, err := Exec(ctx, 0, Command{Bin: inv.BinPath, Args: args, Dir: abs, OK: []int{1}})
				if err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", dir, err))
					continue
				}
				r, err := sarif.Mypy(res.Stdout, inv.Version)
				if err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", dir, err))
					continue
				}
				rebase(r, dir)
				runs = append(runs, r)
			}
			if len(runs) == 0 {
				return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
			}
			merged := sarif.MergeRuns(runs)
			if len(errs) > 0 {
				return merged, fmt.Errorf("%s", strings.Join(errs, "; "))
			}
			return merged, nil
		},
	}
}

func pyrightRunner() *Runner {
	return &Runner{
		ID: "pyright", Bin: "pyright", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			pinned := []string{"--outputjson"}
			pinned = append(pinned, withConfig("-p", inv.Settings.Config)...)
			targets := inv.Targets(e)
			if len(targets) == 1 && targets[0] == "." {
				targets = nil // let pyright use its project config / defaults
			}
			res, err := run(ctx, inv, e, inv.args(pinned, targets...), 1)
			if err != nil {
				return nil, err
			}
			return sarif.Pyright(res.Stdout, inv.Version)
		},
	}
}

// tsconfigs returns the tsconfig.json projects to check.
func tsconfigs(e *Env, inv *Invocation) []string {
	if inv.Settings.Config != "" {
		return []string{inv.Settings.Config}
	}
	var out []string
	targets := inv.Targets(e)
	for _, m := range e.Stack.Markers {
		if path.Base(m) == "tsconfig.json" && within(m, targets) {
			out = append(out, m)
		}
	}
	return out
}

func tscRunner() *Runner {
	return &Runner{
		ID: "tsc", Bin: "tsc", VersionArgs: []string{"--version"},
		Applicable: func(e *Env) string {
			if len(tsconfigs(e, &Invocation{Settings: e.Config.Tools["tsc"]})) == 0 {
				return "no tsconfig.json"
			}
			return ""
		},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			var buf bytes.Buffer
			for _, p := range tsconfigs(e, inv) {
				res, err := run(ctx, inv, e, inv.args([]string{"--noEmit", "--pretty", "false", "-p", p}), 1, 2)
				if err != nil {
					return nil, err
				}
				buf.Write(res.Stdout)
				buf.WriteByte('\n')
			}
			return sarif.TSC(buf.Bytes(), inv.Version)
		},
	}
}

// ---------------------------------------------------------------- Secrets

type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	StartColumn int    `json:"StartColumn"`
	Commit      string `json:"Commit"`
	Secret      string `json:"Secret"`
}

func gitleaksKey(rule, file string, line, col int, commit string) string {
	return fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%s", rule, path.Clean(filepath.ToSlash(file)), line, col, commit)
}

func gitleaksRunner() *Runner {
	return &Runner{
		ID: "gitleaks", Bin: "gitleaks", VersionArgs: []string{"version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			mode := []string{"dir"}
			gitMode := false
			if e.IsGitRepo {
				switch {
				case e.Staged:
					// Exactly the staged diff (`git diff --staged`), what the commit would contain.
					mode, gitMode = []string{"git", "--pre-commit", "--staged"}, true
				case e.FullHistory:
					mode, gitMode = []string{"git"}, true
				case e.Meta != nil && e.Meta.IsMergeRequest() && e.Meta.MergeBaseSHA != nil:
					mode, gitMode = []string{"git", "--log-opts=" + *e.Meta.MergeBaseSHA + "..HEAD"}, true
				}
			}
			common := []string{"--no-banner", "--exit-code", "0", "--log-level", "warn"}
			common = append(common, withConfig("--config", inv.Settings.Config)...)
			out := inv.OutFile("gitleaks.sarif")
			// Two passes over the same input, run at the same time (half the wall time of a history scan).
			// 2) Secret hashes, started first: an unredacted JSON report streamed to this process only (never
			//    written to disk, never uploaded); every secret is hashed with SHA-256 immediately.
			type execOutcome struct {
				res *ExecResult
				err error
			}
			hashCtx, cancelHash := context.WithCancel(ctx)
			// An early return stops the hash pass; the buffer lets its goroutine finish without a reader.
			defer cancelHash()
			hashDone := make(chan execOutcome, 1)
			hashArgs := append(append(append([]string{}, mode...), common...), "--report-format", "json", "--report-path", "-")
			go func() {
				res, err := Exec(hashCtx, 0, Command{Bin: inv.BinPath, Args: inv.args(hashArgs, "."), Dir: e.Root, OK: []int{1}})
				hashDone <- execOutcome{res: res, err: err}
			}()
			// 1) The uploaded report: SARIF, redacted.
			args := append(append(append([]string{}, mode...), common...), "--report-format", "sarif", "--report-path", out, "--redact")
			if _, err := run(ctx, inv, e, inv.args(args, "."), 1); err != nil {
				return nil, err
			}
			r, err := readSARIF(out)
			if err != nil {
				return nil, err
			}
			hash := <-hashDone
			res, herr := hash.res, hash.err
			if herr == nil {
				var findings []gitleaksFinding
				if jerr := jsonUnmarshalLoose(res.Stdout, &findings); jerr == nil {
					secrets := make(map[string]string, len(findings))
					for _, f := range findings {
						secrets[gitleaksKey(f.RuleID, f.File, f.StartLine, f.StartColumn, f.Commit)] = f.Secret
					}
					inv.Out.Secret = func(res *sarif.Result) string {
						start, _ := res.Lines()
						return secrets[gitleaksKey(res.RuleID, res.URI(), start, res.Column(), res.PartialFingerprints["commitSha"])]
					}
				} else {
					r.Notify(sarif.LevelWarning, "secret hashes unavailable: "+jerr.Error())
				}
			} else {
				r.Notify(sarif.LevelWarning, "secret hashes unavailable: "+firstLine(herr.Error()))
			}
			if gitMode && !e.Staged {
				r.Notify(sarif.LevelNote, "scanned Git history: "+strings.Join(mode, " "))
			}
			return r, nil
		},
	}
}

// ---------------------------------------------------------------- SCA

// ownFiles excludes Leuchtfeuer's directory from dependency scans: it holds reports and, in pipelines, the
// downloaded CLI, whose Go modules are not the project's.
const ownFiles = "./.leuchtfeuer/**"

type grypeDBStatus struct {
	SchemaVersion string `json:"schemaVersion"`
	Built         string `json:"built"`
}

func grypeRunner() *Runner {
	return &Runner{
		ID: "grype", Bin: "grype", VersionArgs: []string{"version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("grype.sarif")
			pinned := []string{"dir:.", "-o", "sarif", "--file", out, "--quiet", "--exclude", ownFiles}
			pinned = append(pinned, withConfig("-c", inv.Settings.Config)...)
			for _, x := range e.Config.Paths.Exclude {
				pinned = append(pinned, "--exclude", "./"+strings.TrimPrefix(x, "./"))
			}
			if _, err := run(ctx, inv, e, inv.args(pinned)); err != nil {
				return nil, err
			}
			if res, err := Exec(ctx, 0, Command{Bin: inv.BinPath, Args: []string{"db", "status", "-o", "json"}, Dir: e.Root}); err == nil {
				var st grypeDBStatus
				if jsonUnmarshalLoose(res.Stdout, &st) == nil && st.SchemaVersion != "" {
					inv.Out.DBVersion = st.SchemaVersion + ":" + st.Built
				}
			}
			return readSARIF(out)
		},
	}
}

func syftRunner() *Runner {
	return &Runner{
		ID: "syft", Bin: "syft", VersionArgs: []string{"version"},
		Applicable: func(e *Env) string {
			if !e.Config.SBOMEnabled() {
				return "sbom.enabled is false"
			}
			if e.Meta != nil && e.Meta.IsMergeRequest() {
				return "the source SBOM is only produced on default-branch scans"
			}
			return ""
		},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("sbom.cdx.json")
			pinned := []string{"scan", "dir:.", "-o", "cyclonedx-json=" + out, "-q", "--exclude", ownFiles}
			pinned = append(pinned, withConfig("-c", inv.Settings.Config)...)
			for _, x := range e.Config.Paths.Exclude {
				pinned = append(pinned, "--exclude", "./"+strings.TrimPrefix(x, "./"))
			}
			if _, err := run(ctx, inv, e, inv.args(pinned)); err != nil {
				return nil, err
			}
			b, err := os.ReadFile(out)
			if err != nil {
				return nil, err
			}
			if !json.Valid(b) {
				return nil, fmt.Errorf("syft wrote invalid JSON")
			}
			inv.Out.SBOM = b
			return nil, nil
		},
	}
}

func osvRunner() *Runner {
	return &Runner{
		ID: "osv-scanner", Bin: "osv-scanner", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			out := inv.OutFile("osv.sarif")
			pinned := []string{"scan", "source", "-r", "--format", "sarif", "--output", out}
			pinned = append(pinned, withConfig("--config", inv.Settings.Config)...)
			// 1 = vulnerabilities found, 128 = no packages found.
			res, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...), 1, 128)
			if err != nil {
				return nil, err
			}
			if res.ExitCode == 128 {
				if _, statErr := os.Stat(out); statErr != nil {
					r := sarif.NewRun("osv-scanner", inv.Version, "")
					r.Notify(sarif.LevelNote, "no package manifests found")
					return r, nil
				}
			}
			return readSARIF(out)
		},
	}
}

// ---------------------------------------------------------------- IaC

func checkovRunner() *Runner {
	return &Runner{
		ID: "checkov", Bin: "checkov", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			outDir := inv.OutFile("checkov")
			pinned := []string{"-o", "sarif", "--output-file-path", outDir, "--quiet", "--compact", "--soft-fail", "--skip-download"}
			pinned = append(pinned, withConfig("--config-file", inv.Settings.Config)...)
			for _, x := range e.Config.Paths.Exclude {
				// checkov's --skip-path takes regular expressions, not globs.
				pinned = append(pinned, "--skip-path", GlobToRegex(x))
			}
			var targets []string
			for _, t := range inv.Targets(e) {
				targets = append(targets, "-d", t)
			}
			if _, err := run(ctx, inv, e, inv.args(pinned, targets...), 1); err != nil {
				return nil, err
			}
			r, err := readSARIF(filepath.Join(outDir, "results_sarif.sarif"))
			if err != nil {
				return nil, err
			}
			stripCheckovResources(r)
			return r, nil
		},
	}
}

// stripCheckovResources removes the "Resource: …" line that checkov appends to a rule's texts.
// Checkov declares every rule once, with the resource of whichever check finished first, so the
// line differs between runs on the same commit and would break SARIF reproducibility.
func stripCheckovResources(r *sarif.Run) {
	clean := func(m *sarif.MultiformatMessage) {
		if m == nil {
			return
		}
		var keep []string
		for _, line := range strings.Split(m.Text, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "Resource: ") {
				keep = append(keep, line)
			}
		}
		m.Text = strings.TrimSpace(strings.Join(keep, "\n"))
		m.Markdown = ""
	}
	for _, rule := range r.Tool.Driver.Rules {
		clean(rule.ShortDescription)
		clean(rule.FullDescription)
		clean(rule.Help)
	}
}

func hadolintRunner() *Runner {
	return &Runner{
		ID: "hadolint", Bin: "hadolint", VersionArgs: []string{"--version"},
		Applicable: func(e *Env) string {
			if len(e.Stack.FilesFor(detect.Dockerfile)) == 0 {
				return "no Dockerfiles"
			}
			return ""
		},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			files := inv.Files(e, detect.Dockerfile)
			if len(files) == 0 {
				return sarif.NewRun("Hadolint", inv.Version, ""), nil
			}
			pinned := []string{"-f", "sarif", "--no-fail"}
			pinned = append(pinned, withConfig("--config", inv.Settings.Config)...)
			res, err := run(ctx, inv, e, inv.args(pinned, files...), 1)
			if err != nil {
				return nil, err
			}
			return parseSARIF(res.Stdout)
		},
	}
}

func shellcheckRunner() *Runner {
	return &Runner{
		ID: "shellcheck", Bin: "shellcheck", VersionArgs: []string{"--version"},
		Applicable: func(e *Env) string {
			if len(e.Stack.FilesFor(detect.Shell)) == 0 {
				return "no shell scripts"
			}
			return ""
		},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			files := inv.Files(e, detect.Shell)
			if len(files) == 0 {
				return sarif.NewRun("ShellCheck", inv.Version, ""), nil
			}
			pinned := []string{"-f", "json1"}
			pinned = append(pinned, withConfig("--rcfile", inv.Settings.Config)...)
			// 1 = findings; 2 = some files could not be processed (reported in the output).
			res, err := run(ctx, inv, e, inv.args(pinned, files...), 1, 2)
			if err != nil {
				return nil, err
			}
			r, err := sarif.ShellCheck(res.Stdout, inv.Version)
			if err == nil && res.ExitCode == 2 {
				r.Notify(sarif.LevelWarning, firstLine(strings.TrimSpace(res.Stderr)))
			}
			return r, err
		},
	}
}

// ---------------------------------------------------------------- Complexity

func lizardRunner() *Runner {
	return &Runner{
		ID: "lizard", Bin: "lizard", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			pinned := []string{"--csv"}
			for _, l := range []string{detect.Python, detect.JavaScript, detect.TypeScript, detect.Go, detect.Swift, detect.ObjectiveC} {
				if e.Stack.Has(l) {
					pinned = append(pinned, "-l", lizardLanguage(l))
				}
			}
			for _, d := range defaultExcludes {
				pinned = append(pinned, "-x", "*/"+d+"/*")
			}
			for _, x := range e.Config.Paths.Exclude {
				pinned = append(pinned, "-x", x)
			}
			res, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...), 1)
			if err != nil {
				return nil, err
			}
			return sarif.Lizard(res.Stdout, inv.Version, sarif.DefaultCCNThreshold)
		},
	}
}

// lizardLanguage maps a catalog language to lizard's -l name.
func lizardLanguage(lang string) string {
	if lang == detect.ObjectiveC {
		return "objectivec"
	}
	return lang
}

func jscpdRunner() *Runner {
	return &Runner{
		ID: "jscpd", Bin: "jscpd", VersionArgs: []string{"--version"},
		Execute: func(ctx context.Context, e *Env, inv *Invocation) (*sarif.Run, error) {
			outDir := inv.OutFile("jscpd")
			ignore := []string{}
			for _, d := range defaultExcludes {
				ignore = append(ignore, "**/"+d+"/**")
			}
			ignore = append(ignore, e.Config.Paths.Exclude...)
			pinned := []string{"--reporters", "json", "--output", outDir, "--silent", "--ignore", strings.Join(ignore, ",")}
			pinned = append(pinned, withConfig("--config", inv.Settings.Config)...)
			if _, err := run(ctx, inv, e, inv.args(pinned, inv.Targets(e)...)); err != nil {
				return nil, err
			}
			b, err := os.ReadFile(filepath.Join(outDir, "jscpd-report.json"))
			if os.IsNotExist(err) {
				return sarif.NewRun("jscpd", inv.Version, ""), nil
			}
			if err != nil {
				return nil, err
			}
			return sarif.JSCPD(b, inv.Version)
		},
	}
}

// IsGitRepo reports whether root is a Git work tree.
func IsGitRepo(ctx context.Context, root string) bool { return ci.Git{Dir: root}.IsRepo(ctx) }

// GlobToRegex converts a doublestar glob into an unanchored regular expression ("**" matches
// across directories, "*" and "?" within one path segment).
func GlobToRegex(glob string) string {
	glob = strings.TrimPrefix(glob, "./")
	var b strings.Builder
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			b.WriteString(".*")
			i++
			if i+1 < len(glob) && glob[i+1] == '/' {
				i++
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case strings.ContainsRune(`.+()|[]{}^$\\`, rune(c)):
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
