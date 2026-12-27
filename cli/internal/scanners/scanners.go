// Package scanners runs the pinned scanners of the tool catalog and returns their SARIF.
//
// Every runner checks that its binary is available, reports the installed version, runs under a
// timeout and never fails the whole scan: a broken tool becomes a SARIF run with
// invocations[0].executionSuccessful=false and a toolExecutionNotification. Exit codes that only
// signal "findings found" are not errors.
package scanners

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// Environment variables and defaults for bundled assets (rules, configs) of locally installed scanners.
const (
	EnvRulesDir   = "LEUCHTFEUER_RULES_DIR"
	EnvConfigsDir = "LEUCHTFEUER_CONFIGS_DIR"
	EnvNodeDir    = "LEUCHTFEUER_NODE_DIR"

	DefaultRulesDir   = "/opt/leuchtfeuer/rules/opengrep"
	DefaultConfigsDir = "/opt/leuchtfeuer/configs"
	DefaultNodeDir    = "/opt/leuchtfeuer/node"

	DefaultTimeout = 15 * time.Minute
)

// Env is everything a runner needs.
type Env struct {
	Root        string // absolute repository root
	TempDir     string // scratch directory outside the repository
	Config      *config.Config
	Stack       *detect.Result
	Meta        *ci.Metadata
	FullHistory bool
	Timeout     time.Duration
	RulesDir    string
	ConfigsDir  string
	NodeDir     string
	IsGitRepo   bool
	// ReportsDir holds reports produced by pipeline steps (one per tool, see DefaultReportsDir);
	// a report there is imported instead of running the tool.
	ReportsDir string
	// Staged restricts the run to the staged changes (`leuchtfeuer precommit`): Gitleaks scans the
	// staged diff, every other tool gets only the files of StagedFiles in its languages and is
	// skipped when there are none.
	Staged bool
	// StagedFiles are the staged files, relative to Root (only used with Staged).
	StagedFiles map[string]bool
	// MissingIsSkip skips a tool that is not installed (and has no report) instead of failing
	// it: a local run that uploads nothing has nothing to report about it.
	MissingIsSkip bool
	Logf          func(format string, args ...any)
}

// NewEnv fills defaults from the environment.
func NewEnv(root, tmp string, cfg *config.Config, stack *detect.Result, meta *ci.Metadata) *Env {
	return &Env{
		Root: root, TempDir: tmp, Config: cfg, Stack: stack, Meta: meta,
		Timeout:    DefaultTimeout,
		RulesDir:   envOr(EnvRulesDir, DefaultRulesDir),
		ConfigsDir: envOr(EnvConfigsDir, DefaultConfigsDir),
		NodeDir:    envOr(EnvNodeDir, DefaultNodeDir),
		Logf:       func(string, ...any) {},
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Output is the outcome of one runner.
type Output struct {
	Tool     string
	Category string
	// Version is the version that ran (the catalog's when it could not be determined).
	Version string
	// VersionStatus compares it with the catalog (catalog.VersionPinned, VersionDrift, …).
	VersionStatus string
	// Run is the raw (not yet normalized) SARIF run; nil for tools without SARIF (syft).
	Run *sarif.Run
	// DBVersion is the vulnerability database version (grype).
	DBVersion string
	// Secret resolves raw secrets for hashing (gitleaks).
	Secret normalize.SecretLookup
	// SBOM is a CycloneDX JSON document (syft).
	SBOM     []byte
	Duration time.Duration
	// Err is set when the tool failed (Run then reports executionSuccessful=false).
	Err error
}

// Runner is one catalog tool.
type Runner struct {
	ID          string
	Bin         string
	VersionArgs []string
	// Applicable returns "" when the tool should run, else the reason to skip.
	Applicable func(e *Env) string
	// Execute runs the tool and returns the raw run.
	Execute func(ctx context.Context, e *Env, r *Invocation) (*sarif.Run, error)
}

// Invocation carries per-tool state into Execute.
type Invocation struct {
	Tool    catalog.Tool
	BinPath string
	Version string
	Out     *Output
	// Settings from .leuchtfeuer.yml tools.<id>.
	Settings config.ToolConfig
	workDir  string
}

// Targets returns the paths the tool should scan (tool paths, else paths.include), filtered to
// existing paths, relative to the root. In staged mode these are the staged files of the tool's
// languages under those paths (possibly none).
func (inv *Invocation) Targets(e *Env) []string {
	paths := inv.Settings.Paths
	if len(paths) == 0 {
		paths = e.Config.IncludePaths()
	}
	var out []string
	for _, p := range paths {
		p = filepath.ToSlash(filepath.Clean(p))
		if _, err := os.Stat(filepath.Join(e.Root, p)); err == nil {
			out = append(out, p)
		}
	}
	if e.Staged {
		return inv.stagedFiles(e, out)
	}
	if len(out) == 0 {
		out = []string{"."}
	}
	return out
}

// stagedFiles returns the staged files of the tool's languages under the targets, minus excluded
// ones, sorted. Generic tools get every staged file.
func (inv *Invocation) stagedFiles(e *Env, targets []string) []string {
	if len(targets) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, lang := range inv.Tool.Languages {
		var files []string
		if lang == detect.Generic {
			for f := range e.StagedFiles {
				files = append(files, f)
			}
		} else if e.Stack != nil {
			files = e.Stack.FilesFor(lang)
		}
		for _, f := range files {
			if e.StagedFiles[f] && !seen[f] && within(f, targets) && !normalize.Excluded(f, e.Config.Paths.Exclude) {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	sort.Strings(out)
	return out
}

// StagedTargets returns the staged files a tool checks in staged mode.
func StagedTargets(e *Env, tool catalog.Tool) []string {
	inv := &Invocation{Tool: tool}
	if e.Config != nil {
		inv.Settings = e.Config.Tools[tool.ID]
	}
	return inv.Targets(e)
}

// within reports whether a repository-relative file lies under one of the targets.
func within(rel string, targets []string) bool {
	for _, t := range targets {
		if t == "." || rel == t || strings.HasPrefix(rel, strings.TrimSuffix(t, "/")+"/") {
			return true
		}
	}
	return false
}

// Files returns the detected files of a language under the targets, minus excluded ones.
func (inv *Invocation) Files(e *Env, lang string) []string {
	var out []string
	targets := inv.Targets(e)
	for _, f := range e.Stack.FilesFor(lang) {
		if within(f, targets) && !normalize.Excluded(f, e.Config.Paths.Exclude) {
			out = append(out, f)
		}
	}
	return out
}

// OutFile returns a path for a tool report inside the temp dir.
func (inv *Invocation) OutFile(name string) string {
	return filepath.Join(inv.workDir, name)
}

// args combines pinned arguments, the yml `args` and the targets.
func (inv *Invocation) args(pinned []string, targets ...string) []string {
	out := append([]string{}, pinned...)
	out = append(out, inv.Settings.Args...)
	return append(out, targets...)
}

// Registry returns all runners keyed by tool id.
func Registry() map[string]*Runner {
	m := map[string]*Runner{}
	for _, r := range runners() {
		m[r.ID] = r
	}
	return m
}

// Lookup finds a runner binary in PATH.
func Lookup(bin string) (string, error) { return exec.LookPath(bin) }

// Run executes one runner and always returns an Output with a run (or an SBOM for syft).
func Run(ctx context.Context, e *Env, r *Runner, tool catalog.Tool) *Output {
	out := &Output{Tool: tool.ID, Category: tool.Category}
	start := time.Now()
	defer func() { out.Duration = time.Since(start) }()
	inv := &Invocation{Tool: tool, Out: out}
	if e.Config != nil {
		inv.Settings = e.Config.Tools[tool.ID]
	}
	if e.Staged && tool.ID != "gitleaks" && len(inv.Targets(e)) == 0 {
		out.Err = errSkipped("no staged files for " + strings.Join(tool.Languages, "/"))
		return out
	}
	if reports := FindReports(e.ReportsDir, tool.ID); len(reports) > 0 && CanImport(tool.ID) {
		importReport(ctx, e, tool, reports, out)
		return out
	}
	bin, err := resolveBin(e, r)
	if err != nil && e.ReportsDir != "" {
		// Pipeline mode: tools run as their own steps; no report means the step is not part of
		// this pipeline (or produced nothing), which is not an error of this run.
		out.Err = errSkipped(fmt.Sprintf("no report in %s and %s is not installed", filepath.Base(e.ReportsDir), r.Bin))
		return out
	}
	if err != nil && e.MissingIsSkip {
		out.Err = errSkipped(notInstalled(r, tool))
		return out
	}
	if err != nil {
		out.Err = fmt.Errorf("%s is not installed (%s not found in PATH) and no pipeline report was found; install %s %s or add its pipeline step", tool.Name, r.Bin, r.Bin, tool.Version)
		out.Run = sarif.FailedRun(tool.Name, "", out.Err.Error())
		return out
	}
	inv.BinPath = bin
	inv.Version = BinaryVersion(ctx, bin, r.VersionArgs)
	out.Version = inv.Version
	out.VersionStatus = tool.VersionStatus(inv.Version)
	if isProjectLocal(e, bin) {
		out.VersionStatus = catalog.VersionProject
	}
	inv.workDir, err = os.MkdirTemp(e.TempDir, tool.ID+"-")
	if err != nil {
		out.Err = err
		out.Run = sarif.FailedRun(tool.Name, inv.Version, err.Error())
		return out
	}
	tctx := ctx
	if e.Timeout > 0 {
		var cancel context.CancelFunc
		tctx, cancel = context.WithTimeout(ctx, e.Timeout)
		defer cancel()
	}
	run, err := r.Execute(tctx, e, inv)
	if err != nil {
		if errors.Is(tctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("%s timed out after %s", tool.Name, e.Timeout)
		}
		out.Err = err
		if run == nil {
			run = sarif.FailedRun(tool.Name, inv.Version, err.Error())
		} else {
			run.MarkFailed(err.Error())
		}
	}
	if run != nil {
		if run.Tool.Driver.Name == "" {
			run.Tool.Driver.Name = tool.Name
		}
		if run.Tool.Driver.Version == "" && run.Tool.Driver.SemanticVersion == "" {
			run.Tool.Driver.Version = inv.Version
		}
	}
	out.Run = run
	return out
}

// Installed reports whether the binary of a tool is available (project-local Node tools included).
func Installed(e *Env, id string) bool {
	r := Registry()[id]
	if r == nil {
		return false
	}
	_, err := resolveBin(e, r)
	return err == nil
}

// isProjectLocal reports whether bin is the repository's own installation (node_modules/.bin).
func isProjectLocal(e *Env, bin string) bool {
	rel, err := filepath.Rel(e.Root, bin)
	return err == nil && !strings.HasPrefix(rel, "..") && strings.Contains(filepath.ToSlash(rel), "node_modules/.bin/")
}

func resolveBin(e *Env, r *Runner) (string, error) {
	// Prefer project-local Node tools (they match the project's plugins) for eslint and tsc.
	if r.ID == "eslint" || r.ID == "tsc" {
		local := filepath.Join(e.Root, "node_modules", ".bin", r.Bin)
		if st, err := os.Stat(local); err == nil && !st.IsDir() && (r.ID == "tsc" || detect.HasAny(e.Root, detect.ESLintConfigs) != "") {
			return local, nil
		}
	}
	if r.ID == "eslint" {
		// Projects below the root with their own config and ESLint (e.g. frontend/), when
		// the root has none.
		for _, d := range nestedESLintConfigDirs(e.Root, ".") {
			if local := findUp(e.Root, d, filepath.Join("node_modules", ".bin", r.Bin)); local != "" {
				if p, err := exec.LookPath(r.Bin); err == nil {
					return p, nil // a global ESLint is fine too; each run prefers the project's own
				}
				return local, nil
			}
		}
	}
	return exec.LookPath(r.Bin)
}

// readSARIF reads a SARIF file and returns exactly one run.
func readSARIF(p string) (*sarif.Run, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("no SARIF report written: %w", err)
	}
	return parseSARIF(b)
}

func parseSARIF(b []byte) (*sarif.Run, error) {
	l, err := sarif.Parse(b)
	if err != nil {
		return nil, err
	}
	if len(l.Runs) == 0 {
		return sarif.NewRun("", "", ""), nil
	}
	return sarif.MergeRuns(l.Runs), nil
}

// rebase prefixes relative artifact URIs with dir (for tools run inside a sub-directory).
func rebase(run *sarif.Run, dir string) {
	if dir == "" || dir == "." {
		return
	}
	fix := func(locs []*sarif.Location) {
		for _, l := range locs {
			if l == nil || l.PhysicalLocation == nil || l.PhysicalLocation.ArtifactLocation == nil {
				continue
			}
			al := l.PhysicalLocation.ArtifactLocation
			if al.URI == "" || al.URIBaseID != "" || strings.Contains(al.URI, ":") || strings.HasPrefix(al.URI, "/") {
				continue
			}
			al.URI = path.Join(dir, al.URI)
		}
	}
	for _, res := range run.Results {
		fix(res.Locations)
		fix(res.RelatedLocations)
	}
}

// ---------------------------------------------------------------- selection

// Selection is the outcome of tool selection.
type Selection struct {
	Run     []catalog.Tool
	Skipped map[string]string // tool id → reason
	// Inactive are the tools this repository no longer uses, with why (InactiveDisabled,
	// InactiveNoFiles): the server closes their findings, which no later scan would. A tool that
	// is enabled but failed, is not installed or wrote no report is not among them, nor is any
	// when --tools narrows the run.
	Inactive map[string]string
}

// Why a tool is inactive (Selection.Inactive, ScanRequest.InactiveTools).
const (
	InactiveDisabled = "disabled" // switched off in .leuchtfeuer.yml or the server profile
	InactiveNoFiles  = "no_files" // the repository has no file in the tool's languages
)

// NonRunner tools are handled outside the runners (reports, imports), in jobs of their own, or are no scanners of
// `leuchtfeuer run`.
var NonRunner = map[string]string{
	"junit":        "collected from reports.junit",
	"coverage":     "collected from reports.coverage",
	"sarif-import": "configured via sarif_import",
	"grype-image":  "matches the release images' SBOMs in the scheduled pipeline",
	// Dynamic tests of the staging target run in their own CI job, never in `leuchtfeuer run`.
	"zap":                   "runs in the DAST job against the staging target",
	"nuclei":                "runs in the DAST job against the staging target",
	"leuchtfeuer-authcheck": "runs in the DAST job against the staging target",
}

// Select decides which tools run. Precedence: explicit --tools > .leuchtfeuer.yml tools.<id>.enabled
// > server profile (GET /ci/config) > catalog default. Tools whose languages are not detected are
// skipped.
func Select(cat *catalog.Catalog, cfg *config.Config, server map[string]bool, stack *detect.Result, only []string) Selection {
	sel := Selection{Skipped: map[string]string{}, Inactive: map[string]string{}}
	reg := Registry()
	explicit := map[string]bool{}
	for _, id := range only {
		explicit[id] = true
	}
	for _, t := range cat.Tools {
		if why, ok := NonRunner[t.ID]; ok {
			sel.Skipped[t.ID] = why
			continue
		}
		if reg[t.ID] == nil {
			sel.Skipped[t.ID] = "no runner in this CLI version"
			continue
		}
		enabled := t.DefaultEnabled
		if v, ok := server[t.ID]; ok {
			enabled = v
		}
		if v, set := cfg.ToolEnabled(t.ID); set {
			enabled = v
		}
		if len(only) > 0 {
			enabled = explicit[t.ID]
			if !enabled {
				sel.Skipped[t.ID] = "not selected with --tools"
				continue
			}
		}
		langOK := slices.ContainsFunc(t.Languages, stack.Has)
		if len(only) == 0 && stack.Stats.Files > 0 { // no files at all: a broken checkout says nothing
			// Without files the flagged code is gone, whether or not the tool is enabled.
			if !langOK {
				sel.Inactive[t.ID] = InactiveNoFiles
			} else if !enabled {
				sel.Inactive[t.ID] = InactiveDisabled
			}
		}
		if !enabled {
			sel.Skipped[t.ID] = "disabled"
			continue
		}
		if !langOK {
			sel.Skipped[t.ID] = "no " + strings.Join(t.Languages, "/") + " files detected"
			continue
		}
		sel.Run = append(sel.Run, t)
	}
	sort.Slice(sel.Run, func(i, j int) bool { return sel.Run[i].ID < sel.Run[j].ID })
	return sel
}

// RunAll executes the selected tools with bounded parallelism. Outputs are sorted by tool id.
func RunAll(ctx context.Context, e *Env, tools []catalog.Tool, parallel int) []*Output {
	if parallel < 1 {
		parallel = 1
	}
	reg := Registry()
	outs := make([]*Output, len(tools))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, t := range tools {
		r := reg[t.ID]
		if r.Applicable != nil {
			if why := r.Applicable(e); why != "" {
				outs[i] = &Output{Tool: t.ID, Category: t.Category, Err: errSkipped(why)}
				continue
			}
		}
		if e.MissingIsSkip && missing(e, r, t) {
			// Said once, in the summary: no start line, no "failed after 0s".
			outs[i] = &Output{Tool: t.ID, Category: t.Category, Err: errSkipped(notInstalled(r, t))}
			continue
		}
		wg.Add(1)
		go func(i int, t catalog.Tool, r *Runner) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			e.Logf("▶ %s", t.ID)
			o := Run(ctx, e, r, t)
			if why, skipped := IsSkipped(o.Err); skipped {
				e.Logf("– %s skipped: %s", t.ID, why)
			} else if o.Err != nil {
				e.Logf("✗ %s failed after %s: %v", t.ID, o.Duration.Round(time.Millisecond), firstLine(o.Err.Error()))
			} else {
				n := 0
				if o.Run != nil {
					n = len(o.Run.Results)
				}
				e.Logf("✓ %s %s: %d results in %s", t.ID, o.Version, n, o.Duration.Round(time.Millisecond))
			}
			outs[i] = o
		}(i, t, r)
	}
	wg.Wait()
	sort.SliceStable(outs, func(i, j int) bool { return outs[i].Tool < outs[j].Tool })
	return outs
}

// missing reports whether a tool would have to run but is not installed: no report to import and
// no binary.
func missing(e *Env, r *Runner, t catalog.Tool) bool {
	if r == nil || r.Bin == "" {
		return false
	}
	if FindReport(e.ReportsDir, t.ID) != "" && CanImport(t.ID) {
		return false
	}
	_, err := resolveBin(e, r)
	return err != nil
}

// notInstalled is the skip reason of a tool that is not installed.
func notInstalled(r *Runner, t catalog.Tool) string {
	return fmt.Sprintf("not installed (install %s %s)", r.Bin, t.Version)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + " …"
	}
	return s
}

// SkippedError marks a tool that was selected but does not apply (e.g. tsc without tsconfig).
type SkippedError struct{ Reason string }

func (s *SkippedError) Error() string { return "skipped: " + s.Reason }

func errSkipped(why string) error { return &SkippedError{Reason: why} }

// IsSkipped reports whether err is a SkippedError.
func IsSkipped(err error) (string, bool) {
	var s *SkippedError
	if errors.As(err, &s) {
		return s.Reason, true
	}
	return "", false
}

// ToolStatus is reported by `doctor` and `version`.
type ToolStatus struct {
	ID        string `json:"id"`
	Bin       string `json:"binary"`
	Path      string `json:"path,omitempty"`
	Pinned    string `json:"pinned"`
	Installed string `json:"installed"`
	Status    string `json:"status"` // ok | mismatch | missing | unknown
}

// Status checks every runner binary against the catalog.
func Status(ctx context.Context, cat *catalog.Catalog) []ToolStatus {
	reg := Registry()
	var out []ToolStatus
	for _, t := range cat.Tools {
		r := reg[t.ID]
		if r == nil {
			continue
		}
		st := ToolStatus{ID: t.ID, Bin: r.Bin, Pinned: t.Version}
		p, err := exec.LookPath(r.Bin)
		if err != nil {
			st.Status = "missing"
			out = append(out, st)
			continue
		}
		st.Path = p
		st.Installed = BinaryVersion(ctx, p, r.VersionArgs)
		switch {
		case st.Installed == "":
			st.Status = "unknown"
		case st.Installed == t.Version:
			st.Status = "ok"
		default:
			st.Status = "mismatch"
		}
		out = append(out, st)
	}
	return out
}

// jsonUnmarshalLoose decodes the first JSON value in b, ignoring trailing noise.
func jsonUnmarshalLoose(b []byte, v any) error {
	i := strings.IndexAny(string(b), "{[")
	if i < 0 {
		return fmt.Errorf("no JSON in output")
	}
	dec := json.NewDecoder(strings.NewReader(string(b[i:])))
	return dec.Decode(v)
}
