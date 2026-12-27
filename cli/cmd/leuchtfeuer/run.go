package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/report"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
	"github.com/fa-krug/leuchtfeuer/cli/internal/scanners"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// Output formats.
const (
	FormatSARIF       = "sarif"
	FormatJSON        = "json"
	FormatText        = "text"
	FormatCodeQuality = "gitlab-codequality"
	FormatAnnotations = "github-annotations"

	// EnvScannerImage optionally names a custom image that bundles the scanners (recorded as scan provenance).
	EnvScannerImage = "LEUCHTFEUER_SCANNER_IMAGE"

	maxReportSize = 50 << 20
)

var allFormats = []string{FormatSARIF, FormatJSON, FormatText, FormatCodeQuality, FormatAnnotations}

type runOpts struct {
	dir         string
	configPath  string
	outputDir   string
	reportsDir  string
	formats     []string
	noUpload    bool
	tools       []string
	dryRun      bool
	fullHistory bool
	parallel    int
	toolTimeout time.Duration
	maxFindings int
	// changedAgainst: with --no-upload, the commit the working tree's changes are compared with
	// (ChangedFindingsFile).
	changedAgainst string
	// trigger is what started the pipeline (push, merge_request, schedule; "" detects it).
	trigger string
}

func newRunCmd(g *globalOpts) *cobra.Command {
	o := &runOpts{}
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the enabled scanners, normalize, upload and wait for the quality gate",
		Long: `Run reads .leuchtfeuer.yml, asks the server which tools are enabled (the yml overrides the
server profile), runs every enabled scanner whose language is detected, normalizes the SARIF,
uploads it and waits for the quality gate verdict. When the gate fails, the fix prompt of the
gate_failed event goes to the job summary ($GITHUB_STEP_SUMMARY) or the job log.

--trigger says what started the pipeline (push, merge_request or schedule; default: detected from
LEUCHTFEUER_TRIGGER, CI_PIPELINE_SOURCE or GITHUB_EVENT_NAME). A scheduled scan of the default
branch reports its new findings as findings_new instead of failing on them.

Exit codes: 0 gate passed (or --no-upload) · 1 gate failed · 2 usage or other error · 3 token
rejected · 4 not found · 5 server unreachable or timed out (see leuchtfeuer --help).`,
		Example: `  leuchtfeuer run --no-upload
  leuchtfeuer run --no-upload --changed-against origin/main
  leuchtfeuer run --reports-dir .leuchtfeuer/reports --trigger merge_request`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runScan(cmd.Context(), g, o) },
	}
	f := cmd.Flags()
	f.StringVarP(&o.dir, "dir", "C", ".", "repository root to scan")
	f.StringVarP(&o.configPath, "config", "c", "", "path to .leuchtfeuer.yml (default: <dir>/.leuchtfeuer.yml)")
	f.StringVarP(&o.outputDir, "output-dir", "o", ".leuchtfeuer", "directory for reports (relative to --dir)")
	f.StringVar(&o.reportsDir, "reports-dir", scanners.DefaultReportsDir, "pipeline step reports (<tool>.<ext>) to import instead of running the tools (relative to --dir)")
	f.StringSliceVarP(&o.formats, "format", "f", nil, "output formats: "+strings.Join(allFormats, ",")+" (default: sarif,json,text plus gitlab-codequality in GitLab CI and github-annotations in GitHub Actions)")
	f.BoolVar(&o.noUpload, "no-upload", false, "offline mode: run and normalize, write the reports, exit 0")
	f.StringSliceVarP(&o.tools, "tools", "t", nil, "run only these tool ids (overrides enabled flags)")
	f.BoolVar(&o.dryRun, "dry-run", false, "print what would run and exit")
	f.BoolVar(&o.fullHistory, "full-history", false, "scan the full Git history for secrets")
	f.IntVar(&o.parallel, "parallel", min(4, runtime.NumCPU()), "number of scanners run in parallel")
	f.DurationVar(&o.toolTimeout, "tool-timeout", scanners.DefaultTimeout, "timeout per scanner")
	f.IntVar(&o.maxFindings, "max-findings", 20, "findings listed in the text summary")
	f.StringVar(&o.trigger, "trigger", "", "what started the pipeline: push, merge_request or schedule (default: detected)")
	f.StringVar(&o.changedAgainst, "changed-against", "", "with --no-upload: the changed lines are the working tree's against this commit (files Git does not track count whole); "+ChangedFindingsFile+" lists the findings on them, what the gate would weigh")
	return cmd
}

// runState collects everything a run produces.
type runState struct {
	root    string
	cfg     *config.Config
	meta    *ci.Metadata
	stack   *detect.Result
	outputs []*scanners.Output
	runs    []upload.RunUpload
	hash    string
	tools   []report.ToolSummary
	warns   []string
	sbom    []byte
	// fullHistory is true when gitleaks scans the whole Git history.
	fullHistory bool
	// generated recognizes generated files (nil with paths.include_generated).
	generated *normalize.Generated
	// trigger is what started the pipeline ("" locally).
	trigger string
	// inactive are the tools the repository no longer uses (scanners.Selection.Inactive).
	inactive map[string]string
}

func runScan(ctx context.Context, g *globalOpts, o *runOpts) error {
	cat := catalog.Default()
	root, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	cfg, cfgPath, err := loadConfig(root, o.configPath)
	if err != nil {
		return exitWith(ExitError, err)
	}
	formats, err := resolveFormats(o.formats)
	if err != nil {
		return exitWith(ExitError, err)
	}
	if o.trigger != "" && !ci.ValidTrigger(o.trigger) {
		return exitWith(ExitError, fmt.Errorf("--trigger %q: push, merge_request or schedule", o.trigger))
	}
	for _, id := range o.tools {
		if _, ok := cat.Get(id); !ok && !isImportTool(cfg, id) {
			return exitWith(ExitError, fmt.Errorf("unknown tool %q (known: %s)", id, strings.Join(cat.IDs(), ", ")))
		}
	}
	if cfgPath != "" {
		g.debugf("config: %s", cfgPath)
	} else {
		g.debugf("config: none (server profile decides)")
	}

	upl := !o.noUpload && !o.dryRun
	if o.changedAgainst != "" && !o.noUpload {
		return exitWith(ExitError, errors.New("--changed-against needs --no-upload: it previews the gate locally"))
	}
	var url, token string
	if s, err := g.ciServer(cfg, cfgPath); err == nil {
		url, token = s.URL, s.Token
	} else if upl {
		return err // an invalid URL only matters when uploading
	}
	if upl && (url == "" || token == "") {
		return exitWith(ExitError, fmt.Errorf("%s and %s must be set to upload (use --no-upload for offline mode)", upload.EnvURL, upload.EnvToken))
	}
	client, err := g.ciClient(url, token)
	if err != nil {
		return err
	}

	st := &runState{root: root, cfg: cfg}
	st.meta = ci.Detect(ctx, root, nil)
	st.trigger = o.trigger
	if st.trigger == "" {
		st.trigger = ci.Trigger(nil)
	}
	if st.trigger == "" && st.meta.Provider != ci.Local {
		st.trigger = ci.TriggerPush
		if st.meta.IsMergeRequest() {
			st.trigger = ci.TriggerMergeRequest
		}
	}
	excl := append(append([]string{}, normalize.BuiltinExcludes...), cfg.Paths.Exclude...)
	st.stack, err = detect.Detect(root, detect.Options{CountLines: true, Exclude: func(rel string) bool { return normalize.Excluded(rel, excl) }})
	if err != nil {
		return exitWith(ExitError, err)
	}

	server := map[string]bool{}
	if upl {
		sc, err := client.Config(ctx)
		if err != nil {
			return exitWith(ExitError, fmt.Errorf("fetch server configuration: %w", err))
		}
		for id, t := range sc.Tools {
			server[id] = t.Enabled
		}
		if sc.CatalogVersion != "" && sc.CatalogVersion != cat.CatalogVersion {
			g.logf("! server catalog %s differs from the CLI catalog %s; download the matching CLI from the server", sc.CatalogVersion, cat.CatalogVersion)
		}
	}
	importsOnly := []string{}
	var catalogOnly []string
	for _, id := range o.tools {
		if _, ok := cat.Get(id); ok {
			catalogOnly = append(catalogOnly, id)
		} else {
			importsOnly = append(importsOnly, id)
		}
	}
	only := catalogOnly
	if len(o.tools) > 0 && len(only) == 0 {
		only = []string{"\x00none"}
	}
	sel := scanners.Select(cat, cfg, server, st.stack, only)
	st.inactive = sel.Inactive

	if o.dryRun {
		printPlan(g, st, sel, o, formats, cfgPath)
		return nil
	}

	tmp, err := os.MkdirTemp("", "leuchtfeuer-")
	if err != nil {
		return exitWith(ExitError, err)
	}
	defer os.RemoveAll(tmp)
	env := scanners.NewEnv(root, tmp, cfg, st.stack, st.meta)
	env.FullHistory = cfg.Secrets.FullHistory || o.fullHistory
	env.Timeout = o.toolTimeout
	env.IsGitRepo = scanners.IsGitRepo(ctx, root)
	// A local run that uploads nothing skips the tools that are not installed (said once, in the
	// summary); in CI a missing tool is a failed run the server records.
	env.MissingIsSkip = !upl && st.meta.Provider == ci.Local
	if rd := o.reportsDir; rd != "" {
		if !filepath.IsAbs(rd) {
			rd = filepath.Join(root, rd)
		}
		if st, err := os.Stat(rd); err == nil && st.IsDir() {
			env.ReportsDir = rd
			g.logf("Importing pipeline reports from %s", o.reportsDir)
		}
	}
	st.fullHistory = env.FullHistory && env.IsGitRepo
	env.Logf = func(format string, args ...any) {
		if g.verbose || !strings.HasPrefix(format, "  $") {
			g.logf(symPrefix(format), args...)
		}
	}
	g.logf("Leuchtfeuer %s: %d tools for %s", version.Version, len(sel.Run), languagesLine(st.stack))
	st.outputs = scanners.RunAll(ctx, env, sel.Run, o.parallel)
	if ctx.Err() != nil {
		return exitWith(ExitError, ctx.Err())
	}

	files := normalize.NewFiles(root)
	var unrecorded []string // tools whose version is unknown
	var drifted []string    // tools that ran another version than the catalog pins
	for _, out := range st.outputs {
		ts := report.ToolSummary{
			Tool:          out.Tool,
			Category:      out.Category,
			Version:       out.Version,
			VersionStatus: out.VersionStatus,
			Status:        "ok",
			DurationMS:    out.Duration.Milliseconds(),
		}
		if t, ok := cat.Get(out.Tool); ok && out.VersionStatus != "" {
			ts.PinnedVersion = t.Version
		}
		switch out.VersionStatus {
		case catalog.VersionDrift:
			drifted = append(drifted, out.Tool)
		case catalog.VersionUnknown:
			unrecorded = append(unrecorded, out.Tool)
		}
		if why, skipped := scanners.IsSkipped(out.Err); skipped {
			ts.Status, ts.Message = "skipped", why
			st.tools = append(st.tools, ts)
			continue
		}
		if out.Err != nil {
			ts.Status, ts.Message = "failed", out.Err.Error()
		}
		if out.SBOM != nil {
			st.sbom = out.SBOM
		}
		if out.Run != nil {
			st.normalizeRun(out.Tool, out.Category, out.Run, out.Secret, files, tmp)
			ts.Results, ts.Suppressed = countResults(out.Run)
		} else if out.SBOM != nil {
			ts.Message = fmt.Sprintf("CycloneDX SBOM (%d components)", sbomComponents(out.SBOM))
		}
		st.tools = append(st.tools, ts)
	}
	if len(drifted) > 0 {
		// One note for all of them; the Tools table shows each one's versions.
		st.warns = append(st.warns, versionDrift(drifted, env.ReportsDir != ""))
	}
	if len(unrecorded) > 0 && env.ReportsDir != "" {
		// One hint instead of one per tool: pipelines generated before the steps recorded versions.
		st.warns = append(st.warns, fmt.Sprintf("the pipeline steps of %s recorded no version (<tool>.version), "+
			"so they cannot be checked against the catalog; regenerate the pipeline (leuchtfeuer init)",
			strings.Join(unrecorded, ", ")))
	}
	for _, imp := range cfg.SARIFImport {
		if len(o.tools) > 0 && !contains(importsOnly, imp.Tool) && !contains(o.tools, "sarif-import") {
			continue
		}
		cat := imp.Category
		if cat == "" {
			cat = "import"
		}
		run, err := importSARIF(root, imp.Path)
		ts := report.ToolSummary{Tool: imp.Tool, Category: cat, Status: "ok"}
		if err != nil {
			ts.Status, ts.Message = "failed", err.Error()
			run = sarif.FailedRun(imp.Tool, "", err.Error())
		}
		ts.Version = run.Tool.Driver.Version
		st.normalizeRun(imp.Tool, cat, run, nil, files, tmp)
		ts.Results, ts.Suppressed = countResults(run)
		st.tools = append(st.tools, ts)
	}
	for id, why := range sel.Skipped {
		if _, nonRunner := scanners.NonRunner[id]; nonRunner || why == "not selected with --tools" {
			continue
		}
		st.tools = append(st.tools, report.ToolSummary{Tool: id, Status: "skipped", Message: why})
	}
	sort.SliceStable(st.runs, func(i, j int) bool { return st.runs[i].Tool < st.runs[j].Tool })
	sort.SliceStable(st.tools, func(i, j int) bool { return st.tools[i].Tool < st.tools[j].Tool })
	logs := make([]*sarif.Run, 0, len(st.runs))
	for _, r := range st.runs {
		logs = append(logs, r.SARIF.Runs[0])
	}
	st.hash, _, err = normalize.SetHash(logs)
	if err != nil {
		return exitWith(ExitError, err)
	}
	sort.Strings(st.warns)

	// Changed lines for MR pipelines, or of the working tree against --changed-against.
	changed := map[string][][2]int{}
	if o.changedAgainst != "" {
		cl, err := workingTreeChanges(ctx, root, o.changedAgainst)
		if err != nil {
			return exitWith(ExitError, err)
		}
		changed = cl
	} else if st.meta.IsMergeRequest() && st.meta.MergeBaseSHA != nil {
		if cl, err := (ci.Git{Dir: root}).ChangedLines(ctx, *st.meta.MergeBaseSHA); err == nil {
			changed = cl
		} else {
			st.warns = append(st.warns, "changed lines unavailable: "+firstLine(err.Error()))
		}
	} else if st.meta.IsMergeRequest() {
		st.warns = append(st.warns, "merge base unknown (shallow clone?); the server compares against the latest scan of the target branch")
	}

	rep := &report.Report{
		CLIVersion: version.Version, CatalogVersion: cat.CatalogVersion, Provider: st.meta.Provider,
		CommitSHA: st.meta.CommitSHA, Branch: st.meta.Branch, TargetBranch: st.meta.TargetBranch,
		MergeBaseSHA: st.meta.MergeBaseSHA, MRID: st.meta.MRID, SARIFHash: st.hash, Tools: st.tools,
		Warnings: st.warns, ChangedLines: changed, Trigger: st.trigger,
	}
	if rep.Warnings == nil {
		rep.Warnings = []string{}
	}

	outDir := o.outputDir
	if !filepath.IsAbs(outDir) {
		outDir = filepath.Join(root, outDir)
	}

	if !upl {
		finishReport(rep, st, nil)
		rep.ExitCode = ExitOK
		if o.changedAgainst != "" {
			if err := writeChangedFindings(outDir, o.changedAgainst, changed, st); err != nil {
				return exitWith(ExitError, err)
			}
		}
		if err := writeOutputs(g, outDir, formats, st, rep, o.maxFindings); err != nil {
			return exitWith(ExitError, err)
		}
		return nil
	}

	req, err := st.buildRequest(ctx, g, changed)
	if err != nil {
		return exitWith(ExitError, err)
	}
	g.logf("Uploading %d runs (%s)…", len(req.Runs), shortHash(st.hash))
	// A server busy with other uploads (429 with Retry-After) is waited for as long as the
	// scan's result would be.
	if wait := time.Duration(cfg.WaitTimeout()) * time.Second; wait > 0 {
		client.BusyUntil = time.Now().Add(wait)
	}
	acc, err := client.UploadScan(ctx, req)
	if err != nil {
		finishReport(rep, st, nil)
		uerr := exitWith(ExitError, fmt.Errorf("upload failed: %w", err))
		rep.ExitCode = exitCodeFor(uerr)
		_ = writeOutputs(g, outDir, formats, st, rep, o.maxFindings)
		return uerr
	}
	rep.Uploaded, rep.ScanURL, rep.ScanID = true, acc.URL, acc.ScanID
	rep.Events = upload.EventIDs(acc.Events)
	g.logf("Scan %s accepted: %s", acc.ScanID, acc.URL)

	timeout := time.Duration(cfg.WaitTimeout()) * time.Second
	if timeout == 0 {
		g.logf("wait.timeout_seconds is 0: not waiting for the quality gate")
		finishReport(rep, st, nil)
		rep.ExitCode = ExitOK
		return writeOutputsExit(g, outDir, formats, st, rep, o.maxFindings)
	}
	res, err := client.Wait(ctx, acc.ScanID, timeout, func(*upload.ScanResult) { g.debugf("waiting for scan %s…", acc.ScanID) })
	if err != nil {
		finishReport(rep, st, nil)
		werr := exitWith(ExitError, err)
		if errors.Is(err, upload.ErrTimeout) {
			werr = exitWith(ExitError, fmt.Errorf("the server did not finish within %s (wait.timeout_seconds); see %s", timeout, acc.URL))
		}
		rep.ExitCode = exitCodeFor(werr)
		_ = writeOutputs(g, outDir, formats, st, rep, o.maxFindings)
		return werr
	}
	finishReport(rep, st, res)
	switch {
	case res.Status == "error":
		rep.ExitCode = ExitError
	case res.Gate.Status == "failed":
		rep.ExitCode = ExitGateFailed
	default:
		rep.ExitCode = ExitOK
	}
	if err := writeOutputs(g, outDir, formats, st, rep, o.maxFindings); err != nil {
		return exitWith(ExitError, err)
	}
	switch rep.ExitCode {
	case ExitError:
		msg := "server error"
		if res.Error != nil {
			msg += ": " + *res.Error
		}
		return exitWith(ExitError, errors.New(msg))
	case ExitGateFailed:
		writeGatePrompt(g, gatePrompt(acc, res), os.Getenv("GITHUB_STEP_SUMMARY"))
		return exitWith(ExitGateFailed, nil)
	}
	return nil
}

// gatePrompt is the fix prompt of a failed gate: the server's prompt when it sent one (top-level in
// the scan result or the upload's answer, or in the gate_failed event), else the events' handoffs
// with the command that prints the full prompt.
func gatePrompt(acc *upload.ScanAccepted, res *upload.ScanResult) string {
	var all []upload.EventRef
	if res != nil {
		if strings.TrimSpace(res.Prompt) != "" {
			return res.Prompt
		}
		all = append(all, res.Events...)
	}
	if acc != nil {
		if strings.TrimSpace(acc.Prompt) != "" {
			return acc.Prompt
		}
		all = append(all, acc.Events...)
	}
	for _, e := range all {
		if (e.Type == "gate_failed" || e.Type == "") && strings.TrimSpace(e.Prompt) != "" {
			return e.Prompt
		}
	}
	var b strings.Builder
	seen := map[string]bool{}
	for _, e := range all {
		if e.ID == "" || seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		if e.Summary != "" {
			fmt.Fprintf(&b, "%s\n\n", e.Summary)
		}
		if e.Handoff != "" {
			fmt.Fprintf(&b, "%s\n\n", e.Handoff)
		}
		fmt.Fprintf(&b, "The full fix prompt: `leuchtfeuer prompt %s` (with a personal token).\n\n", e.ID)
	}
	if b.Len() == 0 && res != nil {
		b.WriteString("The quality gate failed:\n\n")
		for _, r := range res.Gate.Results {
			if !r.Passed && !r.Advisory {
				fmt.Fprintf(&b, "- %s: %s\n", r.Name, r.Message)
			}
		}
		for _, f := range res.NewFindings {
			fmt.Fprintf(&b, "- new %s finding %s:%s in %s:%d: %s\n", f.Severity, f.Tool, f.RuleID, f.File, f.StartLine, firstLine(f.Message))
		}
	}
	return strings.TrimSpace(b.String())
}

// writeGatePrompt appends the prompt to the GitHub job summary, or prints it to the job log.
func writeGatePrompt(g *globalOpts, prompt, summaryPath string) {
	if prompt == "" {
		return
	}
	if summaryPath != "" {
		f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err == nil {
			_, werr := fmt.Fprintf(f, "### Leuchtfeuer: the quality gate failed\n\nHand this to your coding agent:\n\n%s\n", prompt)
			if cerr := f.Close(); werr == nil && cerr == nil {
				g.logf("The fix prompt is in the job summary.")
				return
			}
		}
	}
	fmt.Fprintf(g.stderr, "\n----- Leuchtfeuer: the quality gate failed. Fix prompt for a coding agent -----\n%s\n----- end of prompt -----\n", prompt)
}

func writeOutputsExit(g *globalOpts, outDir string, formats map[string]bool, st *runState, rep *report.Report, maxFindings int) error {
	if err := writeOutputs(g, outDir, formats, st, rep, maxFindings); err != nil {
		return exitWith(ExitError, err)
	}
	return nil
}

func (st *runState) normalizeRun(tool, category string, run *sarif.Run, secret normalize.SecretLookup, files *normalize.Files, tmp string) {
	if st.generated == nil && !st.cfg.Paths.IncludeGenerated {
		st.generated = normalize.NewGenerated(files)
	}
	warns := normalize.Run(run, normalize.Options{
		Root: st.root, Tool: tool, Category: category, Exclude: st.cfg.Paths.Exclude, Ignores: st.cfg.Ignore,
		Generated: st.generated, Secret: secret, ScrubPaths: []string{tmp}, Files: files,
	})
	for _, w := range warns {
		st.warns = append(st.warns, tool+": "+w)
	}
	st.runs = append(st.runs, upload.RunUpload{Tool: tool, Category: category, SARIF: sarif.NewLog(run)})
}

// symPrefix swaps the status symbol a progress line of the scanners starts with (▶ ✓ ✗) for its
// ASCII stand-in where the terminal may not show it.
func symPrefix(format string) string {
	for _, s := range []string{"▶", "✓", "✗"} {
		if rest, ok := strings.CutPrefix(format, s); ok {
			return sym(s) + rest
		}
	}
	return format
}

// versionDrift explains the tools that ran other versions than the catalog pins (the Tools table
// names the versions).
func versionDrift(tools []string, pipeline bool) string {
	fix := "install the pinned versions (leuchtfeuer doctor lists all versions)"
	if pipeline {
		fix = "regenerate the pipeline (leuchtfeuer init) or fix the steps' pinned versions"
	}
	what := "ran other versions than the catalog pins"
	if len(tools) == 1 {
		what = "ran another version than the catalog pins"
	}
	return fmt.Sprintf("%s %s (see Tools); results may differ from other scans: %s", strings.Join(tools, ", "), what, fix)
}

func countResults(run *sarif.Run) (results, suppressed int) {
	for _, r := range run.Results {
		if len(r.Suppressions) > 0 {
			suppressed++
		}
	}
	return len(run.Results), suppressed
}

func finishReport(rep *report.Report, st *runState, res *upload.ScanResult) {
	rep.Findings = report.Collect(st.runs, res)
	if rep.Findings == nil {
		rep.Findings = []report.Finding{}
	}
	rep.Counts, rep.Suppressed = report.Counts(rep.Findings)
	rep.Server = res
	if res != nil {
		// The events the processed scan raised (gate_failed), after those of the upload's answer.
		for _, id := range upload.EventIDs(res.Events) {
			if !slices.Contains(rep.Events, id) {
				rep.Events = append(rep.Events, id)
			}
		}
	}
}

func (st *runState) buildRequest(ctx context.Context, g *globalOpts, changed map[string][][2]int) (*upload.ScanRequest, error) {
	cat := catalog.Default()
	req := &upload.ScanRequest{
		CommitSHA:          st.meta.CommitSHA,
		Branch:             st.meta.Branch,
		TargetBranch:       st.meta.TargetBranch,
		MergeBaseSHA:       st.meta.MergeBaseSHA,
		MRID:               st.meta.MRID,
		PipelineID:         st.meta.PipelineID,
		Trigger:            optional(st.trigger),
		PipelineURL:        st.meta.PipelineURL,
		CLIVersion:         version.Version,
		CatalogVersion:     cat.CatalogVersion,
		ToolVersions:       map[string]string{},
		DBVersions:         map[string]string{},
		FullHistorySecrets: false,
		Runs:               st.runs,
		InactiveTools:      st.inactive,
		JUnit:              []upload.FileContent{},
		Coverage:           []upload.CoverageContent{},
		ChangedLines:       changed,
		Stats:              upload.Stats{Files: st.stack.Stats.Files, LOC: st.stack.Stats.LOC},
	}
	if req.CommitSHA == "" {
		return nil, fmt.Errorf("cannot determine the commit SHA (not a Git checkout and no CI variables)")
	}
	if img := os.Getenv(EnvScannerImage); img != "" {
		req.ScannerImage = &img
	}
	for _, o := range st.outputs {
		if o.Version != "" {
			req.ToolVersions[o.Tool] = o.Version
		}
		if o.DBVersion != "" {
			req.DBVersions[o.Tool] = o.DBVersion
		}
		if o.Tool == "gitleaks" && o.Err == nil && st.fullHistory {
			req.FullHistorySecrets = true
		}
	}
	if st.meta.IsDefaultBranch() && len(st.sbom) > 0 && json.Valid(st.sbom) {
		req.SBOM = st.sbom
	}
	junit, coverage := st.cfg.Reports.JUnit, st.cfg.Reports.Coverage
	// Only a pipeline's results count: locally they would be left over from an earlier run.
	if st.meta.Provider != ci.Local {
		moreJUnit, moreCoverage := testJobReports(st.root, cat.Tests.ReportsDir)
		junit = appendNew(junit, moreJUnit, func(p string) string { return p })
		coverage = appendNew(coverage, moreCoverage, func(r config.CoverageReport) string { return r.Path })
	}
	var err error
	req.JUnit, err = collectJUnit(st.root, junit)
	if err != nil {
		g.logf("! %v", err)
	}
	req.Coverage, err = collectCoverage(st.root, coverage)
	if err != nil {
		g.logf("! %v", err)
	}
	if st.meta.Provider != ci.Local {
		req.TestJobs = collectTestJobs(st.root, cat.Tests.ReportsDir)
		for _, j := range req.TestJobs {
			if j.Status != "success" {
				g.logf("! test job %s: %s", j.ID, j.Status)
			}
		}
	}
	return req, nil
}

// ---------------------------------------------------------------- reports and imports

func globFiles(root, pattern string) ([]string, error) {
	pattern = strings.TrimPrefix(filepath.ToSlash(pattern), "./")
	if filepath.IsAbs(pattern) {
		rel, err := filepath.Rel(root, pattern)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil, fmt.Errorf("%s is outside the repository", pattern)
		}
		pattern = filepath.ToSlash(rel)
	}
	matches, err := doublestar.Glob(os.DirFS(root), pattern)
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	return matches, nil
}

func readReport(root, rel string) (string, error) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if st.Size() > maxReportSize {
		return "", fmt.Errorf("%s is larger than %d MB", rel, maxReportSize>>20)
	}
	b, err := os.ReadFile(p)
	return string(b), err
}

func collectJUnit(root string, patterns []string) ([]upload.FileContent, error) {
	out := []upload.FileContent{}
	var errs []string
	seen := map[string]bool{}
	for _, pat := range patterns {
		matches, err := globFiles(root, pat)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if len(matches) == 0 {
			errs = append(errs, "no JUnit report matches "+pat)
		}
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			c, err := readReport(root, m)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			out = append(out, upload.FileContent{Path: m, Content: c})
		}
	}
	return out, joinErrs(errs)
}

// testJobReports returns the globs of the reports the Leuchtfeuer test jobs left
// (<dir>/<job>/<format>/, the globs `leuchtfeuer init` writes to .leuchtfeuer.yml) that match files,
// so they reach the server also when .leuchtfeuer.yml does not list them.
func testJobReports(root, dir string) ([]string, []config.CoverageReport) {
	if dir == "" {
		dir = ".leuchtfeuer/tests"
	}
	base := strings.TrimSuffix(filepath.ToSlash(dir), "/") + "/*/"
	found := func(p string) bool {
		m, err := globFiles(root, p)
		return err == nil && len(m) > 0
	}
	var junit []string
	if p := base + "junit/*.xml"; found(p) {
		junit = append(junit, p)
	}
	var coverage []config.CoverageReport
	for _, f := range [][2]string{{"cobertura", "xml"}, {"lcov", "info"}, {"go", "out"}} {
		if p := base + f[0] + "/*." + f[1]; found(p) {
			coverage = append(coverage, config.CoverageReport{Format: f[0], Path: p})
		}
	}
	return junit, coverage
}

// appendNew returns list plus the items of more whose key it does not hold yet.
func appendNew[T any](list, more []T, key func(T) string) []T {
	have := map[string]bool{}
	for _, x := range list {
		have[key(x)] = true
	}
	out := append([]T{}, list...)
	for _, x := range more {
		if !have[key(x)] {
			have[key(x)] = true
			out = append(out, x)
		}
	}
	return out
}

func collectCoverage(root string, reports []config.CoverageReport) ([]upload.CoverageContent, error) {
	out := []upload.CoverageContent{}
	var errs []string
	seen := map[string]bool{}
	for _, r := range reports {
		matches, err := globFiles(root, r.Path)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if len(matches) == 0 {
			errs = append(errs, "no coverage report matches "+r.Path)
		}
		for _, m := range matches {
			if seen[m] {
				continue
			}
			seen[m] = true
			c, err := readReport(root, m)
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			out = append(out, upload.CoverageContent{Format: r.Format, Path: m, Content: c})
		}
	}
	return out, joinErrs(errs)
}

// collectTestJobs reads the results Leuchtfeuer test jobs recorded in <dir>/<job>/status
// ("failed" or "failed allowed"); a job that did not run left none.
func collectTestJobs(root, dir string) []upload.TestJob {
	if dir == "" {
		dir = ".leuchtfeuer/tests"
	}
	paths, err := doublestar.Glob(os.DirFS(root), strings.TrimSuffix(filepath.ToSlash(dir), "/")+"/*/status")
	if err != nil {
		return nil
	}
	sort.Strings(paths)
	out := []upload.TestJob{}
	for _, p := range paths {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil || len(b) > 200 {
			continue
		}
		fields := strings.Fields(string(b))
		if len(fields) == 0 {
			continue
		}
		out = append(out, upload.TestJob{
			ID:           path.Base(path.Dir(p)),
			Status:       strings.ToLower(fields[0]),
			AllowFailure: len(fields) > 1 && fields[1] == "allowed",
		})
	}
	return out
}

func joinErrs(errs []string) error {
	if len(errs) == 0 {
		return nil
	}
	return errors.New(strings.Join(errs, "; "))
}

func importSARIF(root, p string) (*sarif.Run, error) {
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	l, err := sarif.Parse(b)
	if err != nil {
		return nil, err
	}
	if len(l.Runs) == 0 {
		return sarif.NewRun(filepath.Base(p), "", ""), nil
	}
	return sarif.MergeRuns(l.Runs), nil
}

func isImportTool(cfg *config.Config, id string) bool {
	for _, imp := range cfg.SARIFImport {
		if imp.Tool == id {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- outputs

func resolveFormats(requested []string) (map[string]bool, error) {
	f := map[string]bool{}
	if len(requested) == 0 {
		f[FormatSARIF], f[FormatJSON], f[FormatText] = true, true, true
		if os.Getenv("GITLAB_CI") == "true" {
			f[FormatCodeQuality] = true
		}
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			f[FormatAnnotations] = true
		}
		return f, nil
	}
	for _, r := range requested {
		r = strings.TrimSpace(r)
		if !contains(allFormats, r) {
			return nil, fmt.Errorf("unknown format %q (known: %s)", r, strings.Join(allFormats, ", "))
		}
		f[r] = true
	}
	return f, nil
}

func writeOutputs(g *globalOpts, outDir string, formats map[string]bool, st *runState, rep *report.Report, maxFindings int) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(outDir, ".gitignore"), []byte("# Leuchtfeuer reports, generated by `leuchtfeuer run`\n*\n"), 0o644)
	write := func(name string, data []byte) error {
		p := filepath.Join(outDir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		g.debugf("wrote %s", p)
		return nil
	}
	if formats[FormatSARIF] {
		runs := make([]*sarif.Run, 0, len(st.runs))
		for _, r := range st.runs {
			runs = append(runs, r.SARIF.Runs[0])
			b, err := normalize.Canonical(r.SARIF)
			if err != nil {
				return err
			}
			if err := write(filepath.Join("sarif", safeName(r.Tool)+".sarif"), b); err != nil {
				return err
			}
		}
		b, err := normalize.Canonical(sarif.NewLog(runs...))
		if err != nil {
			return err
		}
		if err := write("leuchtfeuer.sarif", b); err != nil {
			return err
		}
	}
	if len(st.sbom) > 0 {
		if err := write("sbom.cdx.json", st.sbom); err != nil {
			return err
		}
	}
	if formats[FormatJSON] {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		if err := write("report.json", append(b, '\n')); err != nil {
			return err
		}
	}
	if formats[FormatCodeQuality] {
		b, err := json.MarshalIndent(report.GitLabCodeQuality(rep.Findings), "", "  ")
		if err != nil {
			return err
		}
		if err := write("gl-code-quality-report.json", append(b, '\n')); err != nil {
			return err
		}
	}
	var text bytes.Buffer
	report.Text(&text, rep, maxFindings)
	if formats[FormatText] {
		if err := write("summary.txt", text.Bytes()); err != nil {
			return err
		}
	}
	if formats[FormatAnnotations] {
		findings := rep.Findings
		if rep.Server != nil {
			// With a server verdict only new findings are annotated.
			var only []report.Finding
			for _, f := range findings {
				if f.New {
					only = append(only, f)
				}
			}
			findings = only
		}
		report.GitHubAnnotations(g.stdout, findings)
	}
	fmt.Fprint(g.stdout, text.String())
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" && formats[FormatAnnotations] {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			fmt.Fprintf(f, "### Leuchtfeuer\n\n```\n%s```\n", text.String())
			f.Close()
		}
	}
	g.logf("Reports written to %s", outDir)
	return nil
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == ' ' {
			return '_'
		}
		return r
	}, s)
}

func printPlan(g *globalOpts, st *runState, sel scanners.Selection, o *runOpts, formats map[string]bool, cfgPath string) {
	w := g.stdout
	fmt.Fprintf(w, "Leuchtfeuer %s · catalog %s (dry run)\n", version.Version, catalog.Version())
	if cfgPath == "" {
		cfgPath = "none (server profile / catalog defaults)"
	}
	fmt.Fprintf(w, "Config:    %s\n", cfgPath)
	m := st.meta
	fmt.Fprintf(w, "CI:        %s · commit %s · branch %s", m.Provider, orDash(m.CommitSHA), orDash(m.Branch))
	if m.TargetBranch != nil {
		fmt.Fprintf(w, " → %s", *m.TargetBranch)
	}
	if m.MergeBaseSHA != nil {
		fmt.Fprintf(w, " (merge base %s)", *m.MergeBaseSHA)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Stack:     %s\n", languagesLine(st.stack))
	fmt.Fprintln(w, "Run:")
	for _, t := range sel.Run {
		fmt.Fprintf(w, "  %s %-14s %s (%s)\n", sym("✓"), t.ID, t.Version, t.Category)
	}
	for _, imp := range st.cfg.SARIFImport {
		fmt.Fprintf(w, "  %s %-14s import %s\n", sym("✓"), imp.Tool, imp.Path)
	}
	fmt.Fprintln(w, "Skipped:")
	for _, id := range sarif.SortedKeys(sel.Skipped) {
		fmt.Fprintf(w, "  – %-14s %s\n", id, sel.Skipped[id])
	}
	var fs []string
	for _, f := range allFormats {
		if formats[f] {
			fs = append(fs, f)
		}
	}
	fmt.Fprintf(w, "Outputs:   %s → %s\n", strings.Join(fs, ","), o.outputDir)
	if o.noUpload {
		fmt.Fprintln(w, "Upload:    disabled (--no-upload)")
	} else {
		fmt.Fprintf(w, "Upload:    %s\n", orDash(serverURL(st.cfg)))
	}
}

func languagesLine(r *detect.Result) string {
	if len(r.Languages) == 0 {
		return "no known languages (generic tools only)"
	}
	var parts []string
	for _, l := range sarif.SortedKeys(r.Languages) {
		parts = append(parts, fmt.Sprintf("%s (%d)", l, r.Languages[l]))
	}
	return strings.Join(parts, ", ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shortHash(h string) string {
	if len(h) > 12 {
		return "sha256:" + h[:12]
	}
	return h
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func sbomComponents(b []byte) int {
	var doc struct {
		Components []json.RawMessage `json:"components"`
	}
	_ = json.Unmarshal(b, &doc)
	return len(doc.Components)
}
