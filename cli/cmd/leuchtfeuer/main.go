// Command leuchtfeuer (alias lfr) is the client of the Leuchtfeuer code quality and security
// service. In CI it runs or imports the pinned scanners, normalizes their SARIF, uploads it with
// commit metadata and runs the scheduled checks; for people and agents it reads findings, grades
// and open problems with their fix prompts, triages, and manages projects, tokens and
// notifications. State and policy live on the server.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

type globalOpts struct {
	verbose bool
	quiet   bool
	// actor names the person behind the client (X-Leuchtfeuer-Actor).
	actor string
	// timeout bounds each request to the server (--timeout; 0: LEUCHTFEUER_TIMEOUT or the
	// command's default).
	timeout time.Duration
	stdout  io.Writer
	stderr  io.Writer
	// urlSource names where the server URL in use came from (for the hint of an unreachable
	// server); warned holds the warnings printed once.
	urlSource string
	warned    map[string]bool
	// update is the check of the server's version for the new-version notice (updatecheck.go).
	update *updateCheck
}

// warnOnce prints a warning (with logf) only the first time.
func (g *globalOpts) warnOnce(msg string) {
	if g.warned == nil {
		g.warned = map[string]bool{}
	}
	if !g.warned[msg] {
		g.warned[msg] = true
		g.logf("! %s", msg)
	}
}

func (g *globalOpts) logf(format string, args ...any) {
	if !g.quiet {
		fmt.Fprintf(g.stderr, format+"\n", args...)
	}
}

func (g *globalOpts) debugf(format string, args ...any) {
	if g.verbose && !g.quiet {
		fmt.Fprintf(g.stderr, format+"\n", args...)
	}
}

func newRootCmd(g *globalOpts) *cobra.Command {
	root := &cobra.Command{
		Use:   "leuchtfeuer",
		Short: "Leuchtfeuer: code quality and security checks in CI, findings and fix prompts for people and agents",
		Long: `Leuchtfeuer runs the pinned scanners of the tool catalog in CI, normalizes their SARIF
reproducibly and uploads it with commit metadata; the server judges the quality gate, grades the
KPIs and notifies with a ready fix prompt. The scheduled pipeline adds the daily checks
(vulnerabilities, outdated dependencies, dynamic tests).

People and their coding agents read the results (status, findings, inbox, prompt), triage findings and manage
projects, tokens and notifications.

Quickstart:
  leuchtfeuer login --url https://leuchtfeuer.example.com   log in through the browser
  leuchtfeuer init                    in a clone: register it, write its pipeline and CI token
  leuchtfeuer status, inbox, prompt   grades, open problems, the fix prompt of a problem

Environment:
  LEUCHTFEUER_URL      server URL
  LEUCHTFEUER_TOKEN    CI jobs: the repository's CI token (lfci_…); people and agents: a personal
                       token (lfp_…; leuchtfeuer login saves one in the config file)
  LEUCHTFEUER_ACTOR    the person behind the token, recorded with every change (or --actor)
  LEUCHTFEUER_CONFIG   config file (default ~/.config/leuchtfeuer/config.toml: url, token,
                       username, actor; written by leuchtfeuer login with mode 0600)
  LEUCHTFEUER_NO_UPDATE_CHECK
                       1: no notice of a newer CLI version (commands run in a terminal check
                       the server's version at most once a day; leuchtfeuer update installs it)
  LEUCHTFEUER_TIMEOUT  people and agent commands: time limit of each request to the server, e.g.
                       45s or 2m (or --timeout; default 30s). CI commands ignore it: their
                       uploads wait up to 5m unless --timeout is given. On daily, sbom and deps
                       update, --timeout is a deprecated spelling of --tool-timeout (the time
                       limit of Grype, syft or the package manager), not the request limit.

Where URL and token come from:
  results and administration: LEUCHTFEUER_URL, else url in the config file (never server: in
  .leuchtfeuer.yml, which comes with whatever is checked out); LEUCHTFEUER_TOKEN, else token in
  the config file. The saved token is only sent to the URL it was saved with.
  CI commands (run, daily, report-failure, sbom, dast): LEUCHTFEUER_URL, else server: in
  .leuchtfeuer.yml; LEUCHTFEUER_TOKEN only. leuchtfeuer doctor shows what is used.

Exit codes:
  0 success · 1 quality gate or check failed · 2 usage or other error · 3 not authenticated or
  not allowed · 4 not found · 5 server unreachable or timed out. With --json a failed command
  prints {"error":{"code":"…","message":"…","hint":"…"}} as one line on stderr.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version.Version,
		// The new-version notice: checked beside the command, printed after it succeeded.
		PersistentPreRun:  func(cmd *cobra.Command, _ []string) { g.startUpdateCheck(cmd) },
		PersistentPostRun: func(*cobra.Command, []string) { g.finishUpdateCheck() },
	}
	root.SetOut(g.stdout)
	root.SetErr(g.stderr)
	root.PersistentFlags().BoolVarP(&g.verbose, "verbose", "v", false, "verbose output (tool command lines)")
	root.PersistentFlags().BoolVarP(&g.quiet, "quiet", "q", false, "only print the summary and errors")
	root.PersistentFlags().StringVar(&g.actor, "actor", "", "the person behind the token, recorded with every change (default $LEUCHTFEUER_ACTOR)")
	root.PersistentFlags().DurationVar(&g.timeout, "timeout", 0, "time limit of each request to the server, e.g. 45s (default $LEUCHTFEUER_TIMEOUT, else 30s; CI commands: 5m, $LEUCHTFEUER_TIMEOUT ignored)")
	root.SetFlagErrorFunc(flagError)
	root.AddGroup(
		&cobra.Group{ID: "ci", Title: "CI commands:"},
		&cobra.Group{ID: "people", Title: "Results and triage:"},
		&cobra.Group{ID: "admin", Title: "Setup and administration:"},
		&cobra.Group{ID: "local", Title: "Local checks:"},
	)
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	add("ci", newRunCmd(g), newDailyCmd(g), newReportFailureCmd(g), newSBOMCmd(g), newDASTCmd(g))
	add("people", newStatusCmd(g), newFindingsCmd(g), newTriageCmd(g), newInboxCmd(g), newPromptCmd(g), newEventCmd(g))
	add("admin", newLoginCmd(g), newLogoutCmd(g), newWhoamiCmd(g), newInitCmd(g), newProjectCmd(g), newTokenCmd(g), newSubscribeCmd(g), newLogsCmd(g), newDoctorCmd(g), newUpdateCmd(g))
	add("local", newPrecommitCmd(g), newHookCmd(g), newDepsCmd(g))
	root.AddCommand(newVersionCmd(g))
	wrapArgs(root)
	return root
}

func main() {
	g := &globalOpts{stdout: os.Stdout, stderr: os.Stderr}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := newRootCmd(g)
	// Invoked through the `lfr` symlink the usage lines should say so.
	if base := filepath.Base(os.Args[0]); base == "lfr" {
		cmd.Use = "lfr"
	}
	ran, err := cmd.ExecuteContextC(ctx)
	if err == nil {
		return
	}
	stop()
	os.Exit(reportError(os.Stderr, err, ran, g.urlSource))
}

// ---------------------------------------------------------------- shared helpers

// loadConfig finds and validates .leuchtfeuer.yml in root (or the explicit path).
func loadConfig(root, explicit string) (*config.Config, string, error) {
	p := explicit
	if p == "" {
		p = config.Find(root)
	} else if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	if p == "" {
		return config.Default(), "", nil
	}
	c, err := config.Load(p)
	if err != nil {
		return nil, p, err
	}
	return c, p, nil
}

// serverURL is the server URL of the CI commands: LEUCHTFEUER_URL, else the yml's `server`,
// normalized (clientcfg.NormalizeURL). An invalid URL is returned as given (the request then
// fails naming it); ciServer reports it with its source.
func serverURL(cfg *config.Config) string {
	s, err := resolveCI(cfg, "")
	if err != nil || s.URLErr != nil {
		raw := os.Getenv(upload.EnvURL)
		if raw == "" && cfg != nil {
			raw = cfg.Server
		}
		return strings.TrimRight(strings.TrimSpace(raw), "/")
	}
	return s.URL
}

func resolveCI(cfg *config.Config, cfgPath string) (*clientcfg.Settings, error) {
	o := clientcfg.Options{CI: true, ServerFile: cfgPath}
	if cfg != nil {
		o.Server = cfg.Server
	}
	return clientcfg.Resolve(o)
}

// ciServer resolves URL and token of the CI commands (run, daily, report-failure, sbom, dast):
// LEUCHTFEUER_URL, else `server:` of the yml at cfgPath; LEUCHTFEUER_TOKEN only. An invalid URL is
// a usage error naming its source; a missing URL or token is no error (the caller decides).
func (g *globalOpts) ciServer(cfg *config.Config, cfgPath string) (*clientcfg.Settings, error) {
	s, err := resolveCI(cfg, cfgPath)
	if err != nil {
		return nil, exitWith(ExitError, err)
	}
	if s.URLErr != nil {
		return nil, usageError(s.URLErr, "")
	}
	g.urlSource = s.URLSourceName()
	return s, nil
}

// ciClient is the upload client of the CI commands: upload.New's long timeout and retries, unless
// an explicit --timeout sets the time limit. LEUCHTFEUER_TIMEOUT is not used here: it is meant for
// people and agent commands, and a value set for them in a shared environment must not cut CI
// uploads short.
func (g *globalOpts) ciClient(url, token string) (*upload.Client, error) {
	if g.timeout < 0 {
		return nil, usageErrorf("--timeout must be positive")
	}
	c := upload.New(url, token)
	if g.timeout > 0 {
		c.HTTP.Timeout = g.timeout
	}
	return c, nil
}

// defaultTimeout bounds each request of the people and agent commands.
const defaultTimeout = 30 * time.Second

// requestTimeout is the time limit of a request: --timeout, else LEUCHTFEUER_TIMEOUT (a duration
// like 45s, or seconds); set reports whether either gave one.
func (g *globalOpts) requestTimeout() (d time.Duration, set bool, err error) {
	if g.timeout < 0 {
		return 0, false, usageErrorf("--timeout must be positive")
	}
	if g.timeout > 0 {
		return g.timeout, true, nil
	}
	raw := strings.TrimSpace(os.Getenv(EnvTimeout))
	if raw == "" {
		return 0, false, nil
	}
	if n, convErr := strconv.Atoi(raw); convErr == nil {
		d = time.Duration(n) * time.Second
	} else if d, err = time.ParseDuration(raw); err != nil {
		return 0, false, usageErrorf("%s=%q: want a duration like 30s or 2m", EnvTimeout, raw)
	}
	if d <= 0 {
		return 0, false, usageErrorf("%s=%q: want a positive duration like 30s or 2m", EnvTimeout, raw)
	}
	return d, true, nil
}

// interactiveTimeout is the time limit of a people or agent command's request (default 30s).
func (g *globalOpts) interactiveTimeout() (time.Duration, error) {
	d, set, err := g.requestTimeout()
	if err != nil || !set {
		return defaultTimeout, err
	}
	return d, nil
}

// EnvTimeout sets the time limit of each request (like --timeout).
const EnvTimeout = "LEUCHTFEUER_TIMEOUT"

func absDir(dir string) (string, error) {
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s is not a directory", abs)
	}
	return abs, nil
}
