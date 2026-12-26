package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/baseimage"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dast"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/outdated"
	"github.com/fa-krug/leuchtfeuer/cli/internal/scanners"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// Checks of `leuchtfeuer daily`.
const (
	checkVulnerabilities = "vulnerabilities"
	checkDependencies    = "dependencies"
	checkDAST            = "dast"
	checkPipeline        = "pipeline"
	checkBranches        = "branches"

	// grypeReport is where the pipeline's Grype step leaves the repository's matches on the daily run.
	grypeReport  = "daily/grype.json"
	maxGrypeJSON = 100 << 20
	// maxConfigFile is the largest .leuchtfeuer.yml the pipeline check sends (the server's limit).
	maxConfigFile = 1_000_000
)

var dailyChecks = []string{checkVulnerabilities, checkDependencies, checkDAST, checkPipeline, checkBranches}

// packageIndexes overrides the package indexes' base URLs (tests); nil uses the public ones.
var packageIndexes map[string]string

// imageRegistries overrides the registry client of the base-image check (tests); nil makes one
// with the CI's registry credentials.
var imageRegistries *baseimage.Registries

// baseImageTimeout is the time limit of the base-image lookups.
const baseImageTimeout = 3 * time.Minute

// EnvImageMirror is the registry prefix base images are looked up through; it wins over the
// server's image mirror setting.
const EnvImageMirror = "LEUCHTFEUER_IMAGE_MIRROR"

type dailyOpts struct {
	dir, configPath, outputDir, reportsDir string
	scanID, sbomPath                       string
	skip                                   []string
	cooldown, timeout                      time.Duration
	asJSON                                 bool
}

// checkResult is the outcome of one daily check.
type checkResult struct {
	Check   string   `json:"check"`
	Status  string   `json:"status"` // reported | skipped | failed
	Message string   `json:"message"`
	Events  []string `json:"events,omitempty"`
	Count   int      `json:"count"`
}

func newDailyCmd(g *globalOpts) *cobra.Command {
	o := &dailyOpts{}
	cmd := &cobra.Command{
		Use:   "daily",
		Short: "Run the scheduled checks: vulnerabilities, outdated dependencies, dynamic test, pipeline standard",
		Long: `daily runs the checks of the scheduled pipeline after leuchtfeuer run and reports them with the
repository's CI token; the server raises cve_new, dependencies_outdated, dast_findings and
pipeline_standard for what is new and notifies, and reports the branches that live.

  vulnerabilities  Grype's matches for the repository: the pipeline step's report
                   (<reports-dir>/` + grypeReport + `), else Grype on the SBOM the run wrote
                   (<output-dir>/sbom.cdx.json), else Grype on the checkout; reported for the
                   scan of this run (<output-dir>/report.json, or --scan)
  dependencies     the direct dependencies locked in package-lock.json, uv.lock and go.mod,
                   looked up in the npm registry, PyPI and the Go module proxy: the newest stable
                   release at least --cooldown old (npm: never past "latest"; Go: same major);
                   and the base images of the Dockerfiles' FROM lines (Dockerfile, *.Dockerfile,
                   Dockerfile.*) with a patch-style tag, looked up in their registry: the newest
                   tag of the same major.minor and variant (3.12.7-slim -> 3.12.9-slim), reported
                   as ecosystem docker; through ` + EnvImageMirror + ` or the server's image
                   mirror when one is set; packages and images with an active hold
                   (leuchtfeuer deps hold) are reported as held
  dast             the dynamic test of the staging target when .leuchtfeuer.yml has dast.target
                   (as leuchtfeuer dast run)
  pipeline         the committed CI file (the running workflow, or CI_CONFIG_PATH / .gitlab-ci.yml)
                   and .leuchtfeuer.yml compared with the pipeline the server generates
  branches         the branches of the remote (git ls-remote --heads origin with the checkout's
                   credentials): findings and gate problems of branches that ended are closed

A check that cannot run is skipped with the reason; the others still run.

Exit codes: 0 every check reported or skipped · 2 a check failed, or a usage or other error ·
3 token rejected · 4 not found · 5 server unreachable or timed out (see leuchtfeuer --help).`,
		Example: `  leuchtfeuer daily
  leuchtfeuer daily --skip dast --sbom .leuchtfeuer/sbom.cdx.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return daily(cmd.Context(), g, o) },
	}
	f := cmd.Flags()
	f.StringVarP(&o.dir, "dir", "C", ".", "repository root")
	f.StringVarP(&o.configPath, "config", "c", "", "path to .leuchtfeuer.yml")
	f.StringVarP(&o.outputDir, "output-dir", "o", ".leuchtfeuer", "where leuchtfeuer run left report.json and sbom.cdx.json (relative to --dir)")
	f.StringVar(&o.reportsDir, "reports-dir", scanners.DefaultReportsDir, "pipeline step reports (relative to --dir)")
	f.StringVar(&o.scanID, "scan", "", "the scan whose SBOM the vulnerabilities belong to (default: from report.json)")
	f.StringVar(&o.sbomPath, "sbom", "", "CycloneDX SBOM for Grype (default <output-dir>/sbom.cdx.json)")
	f.StringSliceVar(&o.skip, "skip", nil, "checks to skip: "+strings.Join(dailyChecks, ","))
	f.DurationVar(&o.cooldown, "cooldown", outdated.DefaultCooldown, "a release must be at least this old to count")
	toolTimeoutFlag(cmd, &o.timeout, 20*time.Minute, "time limit of Grype")
	addJSONFlag(cmd, &o.asJSON)
	return cmd
}

func daily(ctx context.Context, g *globalOpts, o *dailyOpts) error {
	for _, s := range splitList(o.skip) {
		if !contains(dailyChecks, s) {
			return exitWith(ExitError, fmt.Errorf("--skip %q: one of %s", s, strings.Join(dailyChecks, ", ")))
		}
	}
	root, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	cfg, cfgPath, err := loadConfig(root, o.configPath)
	if err != nil {
		return exitWith(ExitError, err)
	}
	s, err := g.ciServer(cfg, cfgPath)
	if err != nil {
		return err
	}
	if s.URL == "" || s.Token == "" {
		return exitWith(ExitError, fmt.Errorf("%s and %s (the repository's CI token) must be set", upload.EnvURL, upload.EnvToken))
	}
	client, err := g.ciClient(s.URL, s.Token)
	if err != nil {
		return err
	}
	meta := ci.Detect(ctx, root, nil)
	outDir := joinRoot(root, o.outputDir)
	skip := splitList(o.skip)

	var results []checkResult
	run := func(name string, f func() checkResult) {
		if contains(skip, name) {
			results = append(results, checkResult{Check: name, Status: "skipped", Message: "--skip"})
			return
		}
		r := f()
		r.Check = name
		results = append(results, r)
		switch r.Status {
		case "failed":
			g.logf("%s %s: %s", sym("✗"), name, r.Message)
		case "skipped":
			g.logf("– %s: %s", name, r.Message)
		default:
			g.logf("%s %s: %s", sym("✓"), name, r.Message)
		}
	}
	run(checkVulnerabilities, func() checkResult { return dailyVulnerabilities(ctx, g, o, client, root, outDir) })
	run(checkDependencies, func() checkResult { return dailyDependencies(ctx, g, o, client, root, meta) })
	run(checkDAST, func() checkResult { return dailyDAST(ctx, g, client, root, cfg, meta) })
	run(checkPipeline, func() checkResult { return dailyPipeline(ctx, g, client, root, cfgPath, meta) })
	run(checkBranches, func() checkResult { return dailyBranches(ctx, client, root, meta) })

	failed := 0
	for _, r := range results {
		if r.Status == "failed" {
			failed++
		}
	}
	if o.asJSON {
		if err := printJSON(g.stdout, map[string]any{"checks": results}); err != nil {
			return err
		}
	}
	if failed > 0 {
		return exitWith(ExitError, fmt.Errorf("%d daily check(s) failed", failed))
	}
	return nil
}

func failedCheck(format string, args ...any) checkResult {
	return checkResult{Status: "failed", Message: fmt.Sprintf(format, args...)}
}

func skippedCheck(format string, args ...any) checkResult {
	return checkResult{Status: "skipped", Message: fmt.Sprintf(format, args...)}
}

// runReport is the part of report.json the daily checks read.
type runReport struct {
	ScanID   string `json:"scan_id"`
	Uploaded bool   `json:"uploaded"`
	Server   *struct {
		ScanID string `json:"scan_id"`
	} `json:"server"`
}

func readRunReport(outDir string) (*runReport, error) {
	b, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		return nil, err
	}
	var r runReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("report.json: %w", err)
	}
	if r.ScanID == "" && r.Server != nil {
		r.ScanID = r.Server.ScanID
	}
	return &r, nil
}

func dailyVulnerabilities(ctx context.Context, g *globalOpts, o *dailyOpts, client *upload.Client, root, outDir string) checkResult {
	scanID := o.scanID
	if scanID == "" {
		rep, err := readRunReport(outDir)
		if err != nil || rep.ScanID == "" {
			return skippedCheck("no uploaded scan to report for (run leuchtfeuer run first, or pass --scan)")
		}
		scanID = rep.ScanID
	}
	grype, source, err := grypeMatches(ctx, g, o, root, outDir)
	if err != nil {
		return failedCheck("%v", err)
	}
	if grype == nil {
		return skippedCheck("no Grype report (%s) and no grype binary", filepath.ToSlash(filepath.Join(o.reportsDir, grypeReport)))
	}
	res, err := client.ReportVulnerabilities(ctx, &upload.VulnerabilitiesRequest{ScanID: &scanID, Grype: grype})
	if err != nil {
		var ae *upload.APIError
		if errors.As(err, &ae) && ae.Code == "no_sbom" {
			return skippedCheck("the scan carries no SBOM (the server profile's sbom setting, or not the default branch)")
		}
		return failedCheck("report: %v", err)
	}
	return checkResult{Status: "reported", Count: res.Matches, Events: upload.EventIDs(res.Events),
		Message: fmt.Sprintf("%d match(es), %d new (%s)", res.Matches, res.New, source)}
}

// grypeMatches returns Grype JSON: the pipeline step's report, else Grype run here on the run's
// SBOM or the checkout; nil when neither is available.
func grypeMatches(ctx context.Context, g *globalOpts, o *dailyOpts, root, outDir string) (json.RawMessage, string, error) {
	report := filepath.Join(joinRoot(root, o.reportsDir), filepath.FromSlash(grypeReport))
	if st, err := os.Stat(report); err == nil && !st.IsDir() {
		if st.Size() > maxGrypeJSON {
			return nil, "", fmt.Errorf("%s is larger than %d MB", report, maxGrypeJSON>>20)
		}
		b, err := os.ReadFile(report)
		if err != nil {
			return nil, "", err
		}
		if !json.Valid(b) {
			return nil, "", fmt.Errorf("%s is not JSON", report)
		}
		return b, "pipeline report", nil
	}
	bin, err := lookupAnchore("grype")
	if err != nil {
		return nil, "", nil
	}
	sbom := o.sbomPath
	if sbom == "" {
		sbom = filepath.Join(outDir, "sbom.cdx.json")
	} else {
		sbom = joinRoot(root, sbom)
	}
	source, target := "Grype on the run's SBOM", "sbom:"+sbom
	if _, err := os.Stat(sbom); err != nil {
		source, target = "Grype on the checkout", "dir:"+root
	}
	args := []string{target, "-o", "json", "-q"}
	if strings.HasPrefix(target, "dir:") {
		args = append(args, "--exclude", "./.leuchtfeuer/**")
	}
	g.debugf("  $ %s %s", bin, strings.Join(args, " "))
	res, err := scanners.Exec(ctx, o.timeout, scanners.Command{Bin: bin, Args: args, Dir: root, Env: scrubbedEnv()})
	if err != nil {
		return nil, "", fmt.Errorf("grype: %w", err)
	}
	if !json.Valid(res.Stdout) {
		return nil, "", errors.New("grype printed no JSON")
	}
	return res.Stdout, source, nil
}

// scrubbedEnv blanks the Leuchtfeuer tokens for tools the CLI starts.
func scrubbedEnv() []string {
	return []string{upload.EnvToken + "=", EnvIngestToken + "="}
}

// anchoreDir is where the anchore/syft and anchore/grype images keep their binary (not on PATH).
var anchoreDir = "/"

// lookupAnchore finds an Anchore tool on PATH, else in anchoreDir.
func lookupAnchore(name string) (string, error) {
	if bin, err := scanners.Lookup(name); err == nil {
		return bin, nil
	}
	p := filepath.Join(anchoreDir, name)
	if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
		return p, nil
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

func dailyDependencies(ctx context.Context, g *globalOpts, o *dailyOpts, client *upload.Client, root string, meta *ci.Metadata) checkResult {
	deps, warns, err := outdated.Locked(root)
	if err != nil {
		return failedCheck("read lock files: %v", err)
	}
	for _, w := range warns {
		g.logf("  ! %s", w)
	}
	holds, serverMirror := dailyConfig(ctx, g, client)
	lookup := &outdated.Client{UserAgent: "leuchtfeuer-cli/" + version.Version, Cooldown: o.cooldown, BaseURLs: packageIndexes,
		Holds: holds}
	pkgs, held, warns := lookup.Check(ctx, deps)
	for _, w := range warns {
		g.logf("  ! %s", w)
	}
	images := baseImages(ctx, g, root, holds, serverMirror)
	if ctx.Err() != nil {
		return failedCheck("%v", ctx.Err())
	}
	pkgs = append(pkgs, images.Outdated...)
	held = append(held, images.Held...)
	req := &upload.DependenciesRequest{
		Packages: make([]upload.OutdatedPackage, 0, len(pkgs)),
		Held:     make([]upload.OutdatedPackage, 0, len(held)),
	}
	if meta.Branch != "" {
		req.Branch = &meta.Branch
	}
	if meta.CommitSHA != "" {
		req.CommitSHA = &meta.CommitSHA
	}
	for _, p := range pkgs {
		req.Packages = append(req.Packages, upload.OutdatedPackage(p))
		g.debugf("  %s %s %s → %s (%s)", p.Ecosystem, p.Name, p.Current, p.Latest, p.Manifest)
	}
	for _, p := range held {
		req.Held = append(req.Held, upload.OutdatedPackage(p))
		g.debugf("  %s %s %s, held (newest %s; %s)", p.Ecosystem, p.Name, p.Current, p.Latest, p.Manifest)
	}
	res, err := client.ReportDependencies(ctx, req)
	if err != nil {
		return failedCheck("report: %v", err)
	}
	msg := fmt.Sprintf("%d of %d direct dependencies outdated", max(res.Outdated-len(images.Outdated), 0), len(deps))
	if images.Checked > 0 {
		msg += fmt.Sprintf(", %d of %d base images", len(images.Outdated), images.Checked)
	}
	if res.Held > 0 {
		msg += fmt.Sprintf(", %d held", res.Held)
	}
	return checkResult{Status: "reported", Count: res.Outdated, Events: upload.EventIDs(res.Events), Message: msg}
}

// dailyConfig reads the repository's active dependency holds (leuchtfeuer deps hold) and the
// instance's image mirror from the server's CI configuration. Without them the check goes on: the
// server applies its holds to what is reported as well.
func dailyConfig(ctx context.Context, g *globalOpts, client *upload.Client) ([]outdated.Hold, string) {
	cfg, err := client.Config(ctx)
	if err != nil {
		g.logf("  ! dependency holds unknown (%v): checking without them, the server applies them", err)
		return nil, ""
	}
	holds := make([]outdated.Hold, 0, len(cfg.DependencyHolds))
	for _, h := range cfg.DependencyHolds {
		holds = append(holds, outdated.Hold{Ecosystem: h.Ecosystem, Name: h.Name, Below: deref(h.Below)})
		g.debugf("  hold: %s %s%s (%s)", h.Ecosystem, h.Name, belowNote(deref(h.Below)), oneLine(h.Reason, 120))
	}
	return holds, cfg.ImageMirror
}

// baseImages looks the Dockerfiles' base images up in their registries (or the image mirror).
func baseImages(ctx context.Context, g *globalOpts, root string, holds []outdated.Hold, serverMirror string) baseimage.Result {
	refs, warns, err := baseimage.Find(root)
	if err != nil {
		g.logf("  ! %v", err)
		return baseimage.Result{}
	}
	for _, w := range warns {
		g.logf("  ! %s", w)
	}
	if len(refs) == 0 {
		return baseimage.Result{}
	}
	mirror := strings.TrimSpace(os.Getenv(EnvImageMirror))
	if mirror == "" {
		mirror = serverMirror
	}
	if mirror != "" {
		g.debugf("  base images through the mirror %s", mirror)
	}
	reg := imageRegistries
	if reg == nil {
		reg = &baseimage.Registries{UserAgent: "leuchtfeuer-cli/" + version.Version, Credentials: registryCredentials(os.Getenv)}
	}
	lookupCtx, cancel := context.WithTimeout(ctx, baseImageTimeout)
	defer cancel()
	res := reg.Check(lookupCtx, refs, mirror, holds)
	for _, w := range res.Warnings {
		g.logf("  ! %s", w)
	}
	for _, p := range res.Outdated {
		g.debugf("  docker %s %s → %s (%s)", p.Name, p.Current, p.Latest, p.Manifest)
	}
	return res
}

// registryCredentials are the CI's credentials for the project's own registry: GitLab's
// CI_REGISTRY with CI_REGISTRY_USER and CI_REGISTRY_PASSWORD (or the job token), GitHub's
// GITHUB_TOKEN for ghcr.io. They are sent only to that registry and its token realm.
func registryCredentials(getenv func(string) string) map[string]baseimage.Credentials {
	out := map[string]baseimage.Credentials{}
	if host := strings.ToLower(strings.TrimSpace(getenv("CI_REGISTRY"))); host != "" {
		user, pass := getenv("CI_REGISTRY_USER"), getenv("CI_REGISTRY_PASSWORD")
		if pass == "" && getenv("CI_JOB_TOKEN") != "" {
			user, pass = "gitlab-ci-token", getenv("CI_JOB_TOKEN")
		}
		if user != "" && pass != "" {
			out[host] = baseimage.Credentials{Username: user, Password: pass}
		}
	}
	if tok := getenv("GITHUB_TOKEN"); tok != "" {
		user := getenv("GITHUB_ACTOR")
		if user == "" {
			user = "github-actions"
		}
		out["ghcr.io"] = baseimage.Credentials{Username: user, Password: tok}
	}
	return out
}

func dailyDAST(ctx context.Context, g *globalOpts, client *upload.Client, root string, cfg *config.Config, meta *ci.Metadata) checkResult {
	if cfg.DAST == nil || strings.TrimSpace(cfg.DAST.Target) == "" {
		return skippedCheck("no dast.target in .leuchtfeuer.yml")
	}
	engine, err := dast.New(dastEngineConfig(g))
	if err != nil {
		return failedCheck("%v", err)
	}
	if !engine.Present() {
		return skippedCheck("ZAP and Nuclei are not installed here: the pipeline's DAST job runs leuchtfeuer dast run")
	}
	res, err := runDAST(ctx, g, engine, root, cfg.DAST, meta, client)
	if err != nil {
		return failedCheck("%v", err)
	}
	return checkResult{Status: "reported", Count: res.NewCount, Events: upload.EventIDs(res.Events),
		Message: fmt.Sprintf("%d new finding(s) (scan %s)", res.NewCount, res.ScanID)}
}

// dailyPipeline sends the committed CI file and .leuchtfeuer.yml to the pipeline standard check.
func dailyPipeline(ctx context.Context, g *globalOpts, client *upload.Client, root, cfgPath string, meta *ci.Metadata) checkResult {
	if meta.Provider != ci.GitHub && meta.Provider != ci.GitLab {
		return skippedCheck("runs in GitHub Actions or GitLab CI")
	}
	req := &upload.PipelineCheckRequest{System: meta.Provider}
	p := ciFilePath("", meta.Provider, os.Getenv)
	req.CIPath = &p
	switch b, err := readCIFile(root, p); {
	case err == nil:
		s := string(b)
		req.CIContent = &s
	case !errors.Is(err, os.ErrNotExist):
		return failedCheck("CI file %s: %v", p, err)
	}
	if cfgPath != "" {
		b, err := readLocal(filepath.Dir(cfgPath), filepath.Base(cfgPath), maxConfigFile)
		if err != nil {
			return failedCheck("%s: %v", cfgPath, err)
		}
		s := string(b)
		req.ConfigContent = &s
	}
	if stack, err := detect.Detect(root, detect.Options{}); err == nil {
		req.Languages = slices.Sorted(maps.Keys(stack.Languages))
	} else {
		g.debugf("  detect: %v", err)
	}
	res, err := client.CheckPipeline(ctx, req)
	if err != nil {
		return failedCheck("report: %v", err)
	}
	msg := fmt.Sprintf("%s is %s", orDash(deref(res.CIPath)), res.State)
	switch {
	case res.Error != "":
		msg += " (" + oneLine(res.Error, 160) + ")"
	case len(res.Differences) > 0:
		msg += fmt.Sprintf(" (%d difference(s) from the generated pipeline)", len(res.Differences))
	}
	return checkResult{Status: "reported", Count: len(res.Differences), Events: upload.EventIDs(res.Events), Message: msg}
}

// maxBranches is the most branches one report carries (the server's limit).
const maxBranches = 10_000

// dailyBranches reports the remote's branches; a list that can't be complete is never sent, since the
// server ends the findings of every branch it lacks.
func dailyBranches(ctx context.Context, client *upload.Client, root string, meta *ci.Metadata) checkResult {
	if meta.Provider != ci.GitHub && meta.Provider != ci.GitLab {
		return skippedCheck("runs in GitHub Actions or GitLab CI")
	}
	heads, err := ci.Git{Dir: root}.RemoteHeads(ctx)
	if err != nil {
		return skippedCheck("the remote's branches are unknown: %s", oneLine(err.Error(), 200))
	}
	if len(heads) == 0 || len(heads) > maxBranches {
		return skippedCheck("the remote lists %d branches", len(heads))
	}
	if b := meta.DefaultBranch; b != "" && !slices.Contains(heads, b) {
		return skippedCheck("the remote's list lacks the default branch %s", b)
	}
	res, err := client.ReportBranches(ctx, &upload.BranchesRequest{Branches: heads})
	if err != nil {
		return failedCheck("report: %v", err)
	}
	return checkResult{Status: "reported", Count: res.Closed,
		Message: fmt.Sprintf("%d branch(es) live; %d finding(s) of ended branches closed", len(heads), res.Closed)}
}
