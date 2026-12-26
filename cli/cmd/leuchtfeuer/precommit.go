package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/precommit"
	"github.com/fa-krug/leuchtfeuer/cli/internal/report"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

type precommitOpts struct {
	dir         string
	configPath  string
	tools       []string
	allLines    bool
	parallel    int
	toolTimeout time.Duration
	maxFindings int
}

func newPrecommitCmd(g *globalOpts) *cobra.Command {
	o := &precommitOpts{}
	cat := catalog.Default()
	cmd := &cobra.Command{
		Use:   "precommit",
		Short: "Check the staged changes with the pre-commit bundle (offline, nothing is uploaded)",
		Long: `precommit runs the catalog's pre-commit bundle on the staged changes: Gitleaks on exactly the
staged diff, plus the fast single-file tools (` + strings.Join(fileTools(cat), ", ") + `) on the
staged files when they are installed and enabled. Only findings on changed lines count, so a commit
is never blocked by problems that were already there; suppress a finding with
"leuchtfeuer:ignore <tool>:<rule> <reason>" like in CI. Whole-project, networked and
repository-wide scans stay in the pipeline.

Install it as Git hook with "leuchtfeuer hook install", or use the "leuchtfeuer" hook of the
pre-commit framework (.pre-commit-hooks.yaml in the Leuchtfeuer repository).

Without Gitleaks on PATH the secret scan is skipped with a warning (a missing tool never blocks a
commit; the pipeline still runs it); the other tools run.

Exit codes: 0 nothing found · 1 findings on staged lines · 2 error (Gitleaks failed, invalid
config, not a Git repository).`,
		Example: `  leuchtfeuer precommit
  leuchtfeuer precommit --tools gitleaks,ruff --all-lines`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runPrecommit(cmd.Context(), g, o) },
	}
	f := cmd.Flags()
	f.StringVarP(&o.dir, "dir", "C", ".", "directory inside the Git work tree")
	f.StringVarP(&o.configPath, "config", "c", "", "path to .leuchtfeuer.yml (default: <repository root>/.leuchtfeuer.yml)")
	f.StringSliceVarP(&o.tools, "tools", "t", nil, "run only these bundle tools (overrides enabled flags): "+strings.Join(cat.Precommit.Tools, ","))
	f.BoolVar(&o.allLines, "all-lines", false, "also report findings outside the changed lines of the staged files")
	f.IntVar(&o.parallel, "parallel", min(4, runtime.NumCPU()), "number of tools run in parallel")
	f.DurationVar(&o.toolTimeout, "tool-timeout", precommit.DefaultTimeout, "timeout per tool")
	f.IntVar(&o.maxFindings, "max-findings", 50, "findings listed (0 = all)")
	return cmd
}

// fileTools lists the bundle tools besides Gitleaks.
func fileTools(cat *catalog.Catalog) []string {
	var out []string
	for _, id := range cat.Precommit.Tools {
		if id != "gitleaks" {
			out = append(out, id)
		}
	}
	return out
}

func runPrecommit(ctx context.Context, g *globalOpts, o *precommitOpts) error {
	cat := catalog.Default()
	dir, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	if err := precommit.ValidateTools(cat, o.tools); err != nil {
		return exitWith(ExitError, err)
	}
	repo, err := precommit.Open(ctx, dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	configPath := o.configPath
	if configPath != "" && !filepath.IsAbs(configPath) {
		// Relative to where the user runs the command, not to the repository root.
		configPath = filepath.Join(dir, configPath)
	}
	cfg, _, err := loadConfig(repo.Root, configPath)
	if err != nil {
		return exitWith(ExitError, err)
	}
	logf := g.logf
	if !g.verbose {
		logf = func(format string, args ...any) {
			// Per-tool progress only with -v: a hook should stay quiet when all is well.
			if !strings.HasPrefix(format, "  $") && !strings.HasPrefix(format, "▶") && !strings.HasPrefix(format, "✓") && !strings.HasPrefix(format, "–") {
				g.logf(symPrefix(format), args...)
			}
		}
	}
	res, err := repo.Check(ctx, precommit.Options{
		Catalog: cat, Config: cfg, Tools: o.tools, AllLines: o.allLines,
		Parallel: o.parallel, Timeout: o.toolTimeout, Logf: logf,
	})
	if err != nil {
		if errors.Is(err, precommit.ErrSecretsScan) {
			g.logf("%s Leuchtfeuer pre-commit: the secret scan did not run, so the commit is blocked.", sym("✗"))
		}
		return exitWith(ExitError, err)
	}
	printPrecommit(g, res, o.maxFindings)
	if len(res.Findings) > 0 {
		return exitWith(ExitGateFailed, nil)
	}
	return nil
}

// printPrecommit writes findings to stdout and the rest to stderr (Git shows both).
func printPrecommit(g *globalOpts, res *precommit.Result, maxFindings int) {
	if res.Skipped != "" {
		g.debugf("Leuchtfeuer pre-commit: skipped (%s)", res.Skipped)
		return
	}
	if res.SecretsSkipped != "" {
		g.logf("! Leuchtfeuer pre-commit: %s, so this commit was NOT checked for secrets (the pipeline still is). Install it to check secrets before committing.", res.SecretsSkipped)
	}
	// Progress and failures of the tools that ran were already logged while they ran.
	for _, t := range res.Tools {
		if t.Status == "skipped" {
			g.debugf("- %s skipped: %s", t.Tool, t.Message)
		}
	}
	for _, f := range res.PartiallyStaged {
		g.logf("! %s has unstaged changes; it was checked as in the work tree (stash them for an exact check)", f)
	}
	for _, w := range res.Warnings {
		g.debugf("! %s", w)
	}
	var ran, failed []string
	for _, t := range res.Tools {
		switch t.Status {
		case "ok":
			ran = append(ran, t.Tool)
		case "failed":
			failed = append(failed, t.Tool)
		}
	}
	if len(res.Findings) == 0 {
		note := ""
		if len(failed) > 0 {
			note = fmt.Sprintf(" (%s failed, see above)", strings.Join(failed, ", "))
		}
		with := strings.Join(ran, ", ")
		if with == "" {
			with = "no installed tool"
		}
		g.logf("%s Leuchtfeuer pre-commit: %d staged %s checked with %s, no findings on changed lines%s",
			sym("✓"), len(res.Staged), plural(len(res.Staged), "file", "files"), with, note)
		g.debugf("  (%d findings elsewhere in these files, %d suppressed)", res.Outside, res.Suppressed)
		return
	}
	writeFindings(g.stdout, res.Findings, maxFindings)
	g.logf("%s Leuchtfeuer pre-commit (CLI %s): %d %s on staged lines.", sym("✗"), version.Version, len(res.Findings), plural(len(res.Findings), "finding", "findings"))
	g.logf("  Fix them, or suppress one with a reason on (or above) the line:  leuchtfeuer:ignore <tool>:<rule> <reason>")
	g.logf("  Skip the check once with `git commit --no-verify`; the pipeline still judges the merge request.")
}

func writeFindings(w io.Writer, findings []report.Finding, max int) {
	shown := findings
	if max > 0 && len(shown) > max {
		shown = shown[:max]
	}
	for _, f := range shown {
		loc := f.File
		if f.StartLine > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.StartLine)
		}
		fmt.Fprintf(w, "%-8s %s  %s:%s  %s\n", f.Severity, loc, f.Tool, f.RuleID, firstLine(f.Message))
	}
	if len(shown) < len(findings) {
		fmt.Fprintf(w, "… and %d more (--max-findings 0 lists all)\n", len(findings)-len(shown))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ---------------------------------------------------------------- hook install / uninstall

type hookOpts struct {
	dir    string
	force  bool
	server string
}

func newHookCmd(g *globalOpts) *cobra.Command {
	o := &hookOpts{}
	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Install or remove the Git pre-commit hook that runs `leuchtfeuer precommit`",
		Long: `hook manages the pre-commit hook that runs "leuchtfeuer precommit" before every commit (see
"leuchtfeuer precommit --help").

For a whole team, commit the hook: "leuchtfeuer hook init" writes ` + precommit.CommittedHookPath + `.
Each developer activates it once per clone with
"leuchtfeuer hook install" or "sh ` + precommit.CommittedHookPath + ` install"; afterwards every pull updates the
check and every worktree runs the version of its own branch.

Using the pre-commit framework, husky or lefthook instead? Call "leuchtfeuer precommit" from there
(the pre-commit framework has a ready hook: id "leuchtfeuer" in .pre-commit-hooks.yaml).`,
		Example: `  leuchtfeuer hook init --server https://leuchtfeuer.example.com
  leuchtfeuer hook install`,
	}
	groupCommand(cmd)
	cmd.PersistentFlags().StringVarP(&o.dir, "dir", "C", ".", "directory inside the Git work tree")
	install := &cobra.Command{
		Use:   "install",
		Short: "Install the pre-commit hook (idempotent)",
		Long: `install writes <hooks dir>/pre-commit, shared by all worktrees of the clone. With a committed
` + precommit.CommittedHookPath + ` in the work tree, the hook runs that file (so pulls update the check);
otherwise it calls this CLI by its current absolute path and falls back to "leuchtfeuer" or "lfr" on PATH. An existing foreign hook is kept: without --force the
command stops; with --force the hook is renamed to pre-commit` + precommit.BackupSuffix + ` and runs
after the Leuchtfeuer check. With core.hooksPath set (husky, lefthook, ...) the command stops
unless --force is given.`,
		Example: `  leuchtfeuer hook install
  leuchtfeuer hook install --force`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return hookInstall(cmd.Context(), g, o) },
	}
	install.Flags().BoolVar(&o.force, "force", false, "keep a foreign hook as backup and install anyway; accept core.hooksPath")
	uninstall := &cobra.Command{
		Use:     "uninstall",
		Short:   "Remove the pre-commit hook and restore a backed-up hook",
		Example: `  leuchtfeuer hook uninstall`,
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, _ []string) error { return hookUninstall(cmd.Context(), g, o) },
	}
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Write the committed hook " + precommit.CommittedHookPath + " for the whole team",
		Long: `init writes ` + precommit.CommittedHookPath + ` into the work tree; commit it. The script runs
"leuchtfeuer precommit" and takes the CLI and Gitleaks from PATH or, when missing, downloads them
(cached in the clone): the CLI from the Leuchtfeuer server (checked against its SHA256SUMS, refreshed
daily), Gitleaks from its official release (the sha256 pinned in the hook; LEUCHTFEUER_GITLEAKS_URL
for a mirror), so it also works on new machines and in cloud sessions. Running init again updates the file; a foreign file is replaced only with --force.

The server URL comes from --server (or --url), else LEUCHTFEUER_URL, else "server:" in .leuchtfeuer.yml.`,
		Example: `  leuchtfeuer hook init --server https://leuchtfeuer.example.com`,
		Args:    cobra.NoArgs,
		RunE:    func(cmd *cobra.Command, _ []string) error { return hookInit(cmd.Context(), g, o) },
	}
	initCmd.Flags().StringVar(&o.server, "server", "", "Leuchtfeuer server URL the hook downloads the CLI from (--url works too)")
	flagAlias(initCmd, map[string]string{"url": "server"})
	initCmd.Flags().BoolVar(&o.force, "force", false, "replace a "+precommit.CommittedHookPath+" not generated by Leuchtfeuer")
	cmd.AddCommand(initCmd, install, uninstall)
	return cmd
}

func hookInit(ctx context.Context, g *globalOpts, o *hookOpts) error {
	dir, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	repo, err := precommit.Open(ctx, dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	server := o.server
	if server == "" {
		cfg, _, err := loadConfig(repo.Root, "")
		if err != nil {
			return exitWith(ExitError, err)
		}
		server = serverURL(cfg)
	}
	res, err := repo.InitCommitted(ctx, server, o.force)
	if err != nil {
		return exitWith(ExitError, err)
	}
	verb := "Wrote"
	if res.Updated {
		verb = "Updated"
	}
	g.logf("%s %s; commit it. Each developer activates it once per clone: leuchtfeuer hook install", verb, res.Path)
	if server == "" {
		g.logf("! No server URL (--server, LEUCHTFEUER_URL or server: in .leuchtfeuer.yml): the hook needs the CLI and Gitleaks on PATH or LEUCHTFEUER_URL set.")
	}
	return nil
}

func hookInstall(ctx context.Context, g *globalOpts, o *hookOpts) error {
	dir, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	repo, err := precommit.Open(ctx, dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	bin, err := os.Executable()
	if err != nil {
		return exitWith(ExitError, fmt.Errorf("locate this CLI: %w", err))
	}
	if resolved, err := filepath.EvalSymlinks(bin); err == nil {
		bin = resolved
	}
	res, err := repo.Install(ctx, precommit.InstallOptions{Bin: bin, Version: version.Version, Force: o.force})
	if err != nil {
		return exitWith(ExitError, err)
	}
	verb := "Installed"
	if res.Updated {
		verb = "Updated"
	}
	if res.Committed {
		g.logf("%s %s (runs the committed %s before every commit, in every worktree)", verb, res.Path, precommit.CommittedHookPath)
	} else {
		g.logf("%s %s (runs %s precommit before every commit)", verb, res.Path, bin)
	}
	if res.Backup != "" {
		g.logf("The previous hook is now %s and runs after the Leuchtfeuer check.", res.Backup)
	}
	return nil
}

func hookUninstall(ctx context.Context, g *globalOpts, o *hookOpts) error {
	dir, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	repo, err := precommit.Open(ctx, dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	res, err := repo.Uninstall(ctx)
	if err != nil {
		return exitWith(ExitError, err)
	}
	switch {
	case !res.Removed:
		g.logf("No Leuchtfeuer hook at %s", res.Path)
	case res.Restored != "":
		g.logf("Removed the Leuchtfeuer hook and restored the previous hook at %s", res.Restored)
	default:
		g.logf("Removed %s", res.Path)
	}
	return nil
}
