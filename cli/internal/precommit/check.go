package precommit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/report"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
	"github.com/fa-krug/leuchtfeuer/cli/internal/scanners"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// Defaults for a check. A hook runs on every commit, so tools get far less time than in CI.
const (
	DefaultTimeout = 2 * time.Minute
	secretsTool    = "gitleaks"
)

// ErrSecretsScan means the secret scan ran and failed (a broken Gitleaks); the commit must not
// pass unchecked. A Gitleaks that is not installed is skipped instead (Result.SecretsSkipped):
// a missing tool never blocks a commit, and the pipeline's upload job still runs Gitleaks.
var ErrSecretsScan = errors.New("secret scan failed")

// Options configure Check.
type Options struct {
	Catalog *catalog.Catalog
	Config  *config.Config
	// Tools limits the check to these bundle tools (explicit selection overrides enabled flags).
	Tools []string
	// AllLines also reports findings outside the changed lines of the staged files.
	AllLines bool
	Parallel int
	Timeout  time.Duration
	Logf     func(format string, args ...any)
}

// Result is the outcome of a check.
type Result struct {
	// Staged are the checked files (added, copied, modified, renamed).
	Staged []string
	// PartiallyStaged files also have unstaged changes; they were checked as in the work tree.
	PartiallyStaged []string
	// Skipped is set when the check did not run at all (nothing staged, merge in progress).
	Skipped string
	Tools   []report.ToolSummary
	// Findings block the commit: unsuppressed and on changed lines (every Gitleaks finding).
	Findings []report.Finding
	// Suppressed findings in the staged files (inline or .leuchtfeuer.yml, with a reason).
	Suppressed int
	// Outside counts findings in the staged files but outside the changed lines (not blocking).
	Outside  int
	Warnings []string
	// SecretsSkipped says why the secret scan did not run (Gitleaks is not installed); empty when
	// it ran or was not selected.
	SecretsSkipped string
}

// ValidateTools checks an explicit tool selection against the bundle.
func ValidateTools(cat *catalog.Catalog, ids []string) error {
	for _, id := range ids {
		if !cat.InPrecommit(id) {
			return fmt.Errorf("%q is not in the pre-commit bundle (%s); run it in the pipeline or with `leuchtfeuer run --tools %s --no-upload`",
				id, strings.Join(cat.Precommit.Tools, ", "), id)
		}
	}
	return nil
}

// Check runs the pre-commit bundle on the staged changes. It writes nothing into the repository
// and uploads nothing. The error is non-nil when the check itself failed (not for findings);
// errors.Is(err, ErrSecretsScan) when Gitleaks failed. A missing Gitleaks is skipped with
// Result.SecretsSkipped set.
func (r *Repo) Check(ctx context.Context, o Options) (*Result, error) {
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if err := ValidateTools(o.Catalog, o.Tools); err != nil {
		return nil, err
	}
	res := &Result{}
	if _, err := git(ctx, r.Root, "rev-parse", "--verify", "--quiet", "MERGE_HEAD"); err == nil {
		res.Skipped = "merge in progress: the merged changes were checked on their own branch, the pipeline checks the result"
		return res, nil
	}
	staged, err := r.StagedFiles(ctx)
	if err != nil {
		return nil, err
	}
	res.Staged = staged
	if len(staged) == 0 {
		res.Skipped = "nothing staged"
		return res, nil
	}
	if res.PartiallyStaged, err = r.PartiallyStaged(ctx, staged); err != nil {
		return nil, err
	}

	cfg := o.Config
	excl := append(append([]string{}, normalize.BuiltinExcludes...), cfg.Paths.Exclude...)
	stack := detect.DetectFiles(r.Root, staged, detect.Options{Exclude: func(rel string) bool { return normalize.Excluded(rel, excl) }})
	tmp, err := os.MkdirTemp("", "leuchtfeuer-precommit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	env := scanners.NewEnv(r.Root, tmp, cfg, stack, &ci.Metadata{Provider: ci.Local})
	env.Timeout, env.IsGitRepo, env.Logf = o.Timeout, true, o.Logf
	env.Staged, env.StagedFiles = true, make(map[string]bool, len(staged))
	for _, f := range staged {
		env.StagedFiles[f] = true
	}

	// Offline: catalog defaults, overridden by .leuchtfeuer.yml, overridden by --tools.
	sel := scanners.Select(o.Catalog, cfg, nil, stack, o.Tools)
	var run []catalog.Tool
	for _, t := range sel.Run {
		switch {
		case !o.Catalog.InPrecommit(t.ID):
		case t.ID == secretsTool && !scanners.Installed(env, t.ID):
			res.SecretsSkipped = fmt.Sprintf("gitleaks %s is not installed (%s/releases/tag/v%s)", t.Version, t.Homepage, t.Version)
			res.Tools = append(res.Tools, report.ToolSummary{Tool: t.ID, Category: t.Category, Status: "skipped", Message: "not installed"})
		case t.ID != secretsTool && len(scanners.StagedTargets(env, t)) == 0:
			// No staged files for this tool: nothing to report, not worth a line.
		case !scanners.Installed(env, t.ID):
			res.Tools = append(res.Tools, report.ToolSummary{Tool: t.ID, Category: t.Category, Status: "skipped", Message: "not installed"})
		default:
			run = append(run, t)
		}
	}

	files := normalize.NewFiles(r.Root)
	var generated *normalize.Generated
	if !cfg.Paths.IncludeGenerated {
		generated = normalize.NewGenerated(files)
	}
	var runs []upload.RunUpload
	for _, out := range scanners.RunAll(ctx, env, run, o.Parallel) {
		ts := report.ToolSummary{Tool: out.Tool, Category: out.Category, Version: out.Version, Status: "ok", DurationMS: out.Duration.Milliseconds()}
		if why, skipped := scanners.IsSkipped(out.Err); skipped {
			ts.Status, ts.Message = "skipped", why
			res.Tools = append(res.Tools, ts)
			continue
		}
		if out.Err != nil {
			if out.Tool == secretsTool {
				return nil, fmt.Errorf("%w: %v", ErrSecretsScan, out.Err)
			}
			ts.Status, ts.Message = "failed", out.Err.Error()
			res.Warnings = append(res.Warnings, out.Tool+" failed: "+firstLine(out.Err.Error()))
		}
		if out.Run != nil {
			for _, w := range normalize.Run(out.Run, normalize.Options{
				Root: r.Root, Tool: out.Tool, Category: out.Category, Exclude: cfg.Paths.Exclude, Ignores: cfg.Ignore,
				Generated: generated, Secret: out.Secret, ScrubPaths: []string{tmp}, Files: files,
			}) {
				res.Warnings = append(res.Warnings, out.Tool+": "+w)
			}
			ts.Results = len(out.Run.Results)
			runs = append(runs, upload.RunUpload{Tool: out.Tool, Category: out.Category, SARIF: sarif.NewLog(out.Run)})
		}
		res.Tools = append(res.Tools, ts)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	changed, err := r.ChangedLines(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range report.Collect(runs, nil) {
		switch {
		case !env.StagedFiles[f.File]:
			// Tools may report on other files (e.g. a config they read); not part of this commit.
		case f.Suppressed:
			res.Suppressed++
		case f.Tool == secretsTool || o.AllLines || OnChangedLines(f.StartLine, f.EndLine, changed[f.File]):
			res.Findings = append(res.Findings, f)
		default:
			res.Outside++
		}
	}
	return res, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + " …"
	}
	return s
}
