package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/detect"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/scanners"
	"github.com/fa-krug/leuchtfeuer/cli/internal/selfupdate"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

type doctorOpts struct {
	dir        string
	configPath string
	offline    bool
	asJSON     bool
}

// Statuses of a doctor check.
const (
	checkOK   = "ok"
	checkInfo = "info"
	checkWarn = "warn"
	checkFail = "fail"
)

// doctorCheck is one check doctor made (--json prints them).
type doctorCheck struct {
	Status string `json:"status"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

// doctorReport is what doctor prints with --json.
type doctorReport struct {
	CLIVersion     string        `json:"cli_version"`
	CatalogVersion string        `json:"catalog_version"`
	CI             bool          `json:"ci"`
	Failed         int           `json:"failed"`
	Warnings       int           `json:"warnings"`
	Checks         []doctorCheck `json:"checks"`
}

type checker struct {
	g      *globalOpts
	asJSON bool
	// group and item name the checks (configuration, scanners/ruff, …).
	group, item string
	checks      []doctorCheck
	failed      int
	warned      int
}

func (c *checker) add(status, symbol, hint, msg string, args ...any) {
	detail := fmt.Sprintf(msg, args...)
	name := strings.ReplaceAll(strings.ToLower(c.group), " ", "_")
	if c.item != "" {
		name += "/" + c.item
	}
	c.checks = append(c.checks, doctorCheck{Status: status, Name: name, Detail: detail, Hint: hint})
	if c.asJSON {
		return
	}
	fmt.Fprintf(c.g.stdout, "  %s %s\n", symbol, strings.ReplaceAll(detail, "\n", "\n      "))
	if hint != "" {
		fmt.Fprintf(c.g.stdout, "      %s %s\n", sym("→"), hint)
	}
}

func (c *checker) ok(msg string, args ...any)   { c.add(checkOK, sym("✓"), "", msg, args...) }
func (c *checker) info(msg string, args ...any) { c.add(checkInfo, sym("ℹ"), "", msg, args...) }
func (c *checker) warn(msg, hint string, args ...any) {
	c.warned++
	c.add(checkWarn, "!", hint, msg, args...)
}
func (c *checker) fail(msg, hint string, args ...any) {
	c.failed++
	c.add(checkFail, sym("✗"), hint, msg, args...)
}

// infoHint is an info line with a hint.
func (c *checker) infoHint(msg, hint string, args ...any) {
	c.add(checkInfo, sym("ℹ"), hint, msg, args...)
}

func (c *checker) section(name string) {
	c.group, c.item = name, ""
	if !c.asJSON {
		fmt.Fprintf(c.g.stdout, "\n%s\n", name)
	}
}

func newDoctorCmd(g *globalOpts) *cobra.Command {
	o := &doctorOpts{}
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check the configuration, the server, the token and its user, and the scanners",
		Long: `doctor checks .leuchtfeuer.yml, the Git checkout and the CI context, the client settings
(where URL and token come from: LEUCHTFEUER_URL / LEUCHTFEUER_TOKEN, the config file,
.leuchtfeuer.yml; it says so when the CI commands use another URL than the people commands), the
server's reachability, what kind of token it is (personal, admin, CI, ingest) and what it may do,
the logged-in user (admin, number of projects), the log relay's settings when set, and the
installed scanners against the catalog's pinned versions.

Outside CI a scanner that is not installed here is only noted: the pipeline runs every scanner in
its own image. In CI (GitHub Actions, GitLab CI, or CI set) a missing scanner the run needs is a
problem. doctor exits 1 when a check failed.`,
		Example: `  leuchtfeuer doctor
  leuchtfeuer doctor --offline
  leuchtfeuer doctor --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return doctor(cmd.Context(), g, o) },
	}
	cmd.Flags().StringVarP(&o.dir, "dir", "C", ".", "repository root")
	cmd.Flags().StringVarP(&o.configPath, "config", "c", "", "path to .leuchtfeuer.yml")
	cmd.Flags().BoolVar(&o.offline, "offline", false, "skip the server checks")
	cmd.Flags().BoolVar(&o.asJSON, "json", false, "print the checks as JSON (status ok, info, warn or fail; name; detail; hint)")
	return cmd
}

// configHint points at the reference of .leuchtfeuer.yml.
const configHint = "see the .leuchtfeuer.yml reference in the user guide (docs/user-guide.md), or run leuchtfeuer init --force to write a valid file"

func doctor(ctx context.Context, g *globalOpts, o *doctorOpts) error {
	c := &checker{g: g, asJSON: o.asJSON}
	cat := catalog.Default()
	if !o.asJSON {
		fmt.Fprintf(g.stdout, "Leuchtfeuer doctor %s CLI %s %s catalog %s\n", sym("·"), version.Version, sym("·"), cat.CatalogVersion)
	}

	root, err := absDir(o.dir)
	if err != nil {
		return usageError(err, "")
	}

	c.section("Configuration")
	cfg, cfgPath, err := loadConfig(root, o.configPath)
	switch {
	case err != nil:
		var ve *config.ValidationError
		if errors.As(err, &ve) {
			c.fail("%s is invalid:\n%s", configHint, cfgPath, strings.Join(ve.Problems, "\n"))
		} else {
			c.fail("cannot read %s: %v", "", cfgPath, err)
		}
		cfg, cfgPath = config.Default(), ""
	case cfgPath == "":
		c.info("no .leuchtfeuer.yml: the server profile decides which tools run (`leuchtfeuer init` creates one)")
	default:
		c.ok("%s is valid (schema version %d)", relTo(root, cfgPath), cfg.Version)
		for id := range cfg.Tools {
			if _, ok := cat.Get(id); !ok {
				c.warn("tools.%s is not in the tool catalog %s", "check the spelling; known ids: "+strings.Join(cat.IDs(), ", "), id, cat.CatalogVersion)
			}
		}
		for _, imp := range cfg.SARIFImport {
			if _, err := os.Stat(joinRoot(root, imp.Path)); err != nil {
				c.info("sarif_import %s: %s does not exist yet (produced by an earlier CI job?)", imp.Tool, imp.Path)
			}
		}
	}

	c.section("Repository")
	g2 := ci.Git{Dir: root}
	meta := ci.Detect(ctx, root, nil)
	inCI := meta.Provider != ci.Local || os.Getenv("CI") != ""
	if g2.IsRepo(ctx) {
		c.ok("Git work tree at %s (commit %s)", root, short(meta.CommitSHA))
		if g2.IsShallow(ctx) {
			c.warn("shallow clone: the merge base may be unavailable", "GitLab: set GIT_DEPTH: 0 (or ≥ 50) · GitHub: actions/checkout with fetch-depth: 0")
		}
	} else {
		c.warn("%s is not a Git work tree", "commit metadata and secret history scans need a Git checkout", root)
	}
	c.info("CI provider: %s %s branch %s%s", meta.Provider, sym("·"), orDash(meta.Branch), targetSuffix(meta))
	excl := append(append([]string{}, normalize.BuiltinExcludes...), cfg.Paths.Exclude...)
	stack, err := detect.Detect(root, detect.Options{Exclude: func(rel string) bool { return normalize.Excluded(rel, excl) }})
	if err == nil {
		c.info("stack: %s", languagesLine(stack))
	}

	var server map[string]bool
	if !o.offline {
		server = doctorServer(ctx, c, cfg, cfgPath)
	}

	c.section("Scanners")
	wanted := map[string]bool{}
	if stack != nil {
		for _, t := range scanners.Select(cat, cfg, server, stack, nil).Run {
			wanted[t.ID] = true
		}
	}
	if !inCI {
		c.info("outside CI: the pipeline runs every scanner in its own image, so a missing local install is fine")
	}
	for _, s := range scanners.Status(ctx, cat) {
		c.item = s.ID
		need := wanted[s.ID]
		role := "not needed here"
		if need {
			role = "enabled"
		}
		switch s.Status {
		case "ok":
			c.ok("%-14s %-10s (%s)", s.ID, s.Installed, role)
		case "mismatch":
			if need {
				c.warn("%-14s %-10s pinned %s (%s)", "results may differ from the server's expectations; use the pinned version (pipeline steps pin it)", s.ID, s.Installed, s.Pinned, role)
			} else {
				c.info("%-14s %-10s pinned %s (%s)", s.ID, s.Installed, s.Pinned, role)
			}
		case "unknown":
			c.info("%-14s version unknown at %s (%s)", s.ID, s.Path, role)
		default:
			switch {
			case need && inCI:
				c.fail("%-14s missing, pinned %s (%s)", "install "+s.Bin+" or let its pipeline step write a report to .leuchtfeuer/reports", s.ID, s.Pinned, role)
			case need:
				c.infoHint("%-14s not installed here, pinned %s (%s; CI runs it in its image)", "to run it locally (leuchtfeuer run --no-upload): install "+s.Bin, s.ID, s.Pinned, role)
			default:
				c.info("%-14s missing (%s)", s.ID, role)
			}
		}
	}
	c.item = ""
	if rules := envOrDefault(scanners.EnvRulesDir, scanners.DefaultRulesDir); wanted["opengrep"] {
		if _, err := os.Stat(rules); err != nil {
			if inCI {
				c.fail("opengrep rules directory %s missing", "set "+scanners.EnvRulesDir, rules)
			} else {
				c.info("opengrep rules directory %s missing here (CI has it in its image; set %s to run opengrep locally)", rules, scanners.EnvRulesDir)
			}
		}
	}

	if o.asJSON {
		if err := printJSON(g.stdout, doctorReport{CLIVersion: version.Version, CatalogVersion: cat.CatalogVersion, CI: inCI,
			Failed: c.failed, Warnings: c.warned, Checks: c.checks}); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(g.stdout)
		if c.failed > 0 {
			fmt.Fprintf(g.stdout, "%d problem(s), %d warning(s)\n", c.failed, c.warned)
		} else {
			fmt.Fprintf(g.stdout, "All checks passed (%d warning(s))\n", c.warned)
		}
	}
	if c.failed > 0 {
		return exitWith(ExitGateFailed, nil)
	}
	return nil
}

func envOrDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return orDash(sha)
}

func targetSuffix(m *ci.Metadata) string {
	if m.TargetBranch == nil {
		return ""
	}
	s := " → " + *m.TargetBranch
	if m.MRID != nil {
		s += " (MR/PR " + *m.MRID + ")"
	}
	return s
}

func relTo(root, p string) string {
	if r, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(r, "..") {
		return r
	}
	return p
}

func joinRoot(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}

// doctorServer checks the server URL, the token (by its kind) and the log relay's settings; it
// returns the server profile's tool switches when a CI token can read them.
func doctorServer(ctx context.Context, c *checker, cfg *config.Config, cfgPath string) map[string]bool {
	g := c.g
	c.section("Client and server")
	// People and agent commands never take the URL from .leuchtfeuer.yml; CI commands do.
	people, err := clientcfg.Load(nil)
	if err != nil {
		c.fail("%v", "fix or remove the file", err)
		return nil
	}
	ciSettings, err := resolveCI(cfg, cfgPath)
	if err != nil {
		c.fail("%v", "", err)
		return nil
	}
	if people.FileFound {
		c.ok("config file %s", people.Path)
	} else if people.Path != "" {
		c.info("no config file at %s (url, token and actor may live there; the environment wins)", people.Path)
	}
	for _, w := range people.Warnings {
		c.warn("%s", "", w)
	}
	if people.URL != ciSettings.URL {
		c.info("people and agent commands use %s (from %s); CI commands use %s (from %s)",
			orDash(people.URL), people.URLSourceName(), orDash(ciSettings.URL), ciSettings.URLSourceName())
	}
	// A CI token goes where the CI commands send it; every other token where the people commands do.
	settings := people
	if clientcfg.TokenKind(people.Token) == "ci" {
		settings = ciSettings
	}
	url, urlSource := settings.URL, settings.URLSourceName()
	switch {
	case settings.URLErr != nil:
		c.fail("%v", "fix it: the URL looks like https://leuchtfeuer.example.com", settings.URLErr)
		return nil
	case url == "":
		c.fail("no server URL", "people and agents: run leuchtfeuer login (or set "+upload.EnvURL+"); CI: set "+upload.EnvURL+" (CI/CD variable) or `server:` in .leuchtfeuer.yml")
		return nil
	}
	if !strings.HasPrefix(url, "https://") {
		c.warn("%s is not HTTPS: tokens travel in the clear", "use the server's https:// URL", url)
	}
	if warning, err := settings.CheckToken(); err != nil {
		c.fail("%v", "", err)
		return nil
	} else if warning != "" {
		c.warn("%s", "", warning)
	}
	serverBuild, err := checkLeuchtfeuer(ctx, g, url, settings.Token)
	if err != nil {
		c.fail("%s", "check "+urlSource+", proxy settings (HTTPS_PROXY) and the CA bundle (SSL_CERT_FILE)", describeError(err, nil, urlSource).message)
		return nil
	}
	if serverBuild.Version != "" {
		c.ok("%s is reachable (from %s), version %s", url, settings.URLSource, buildName(serverBuild))
	} else {
		c.ok("%s is reachable (from %s)", url, settings.URLSource)
	}
	if current := thisBuild(); selfupdate.Behind(current, serverBuild) {
		c.warn("this CLI (%s) is not the build the server runs (%s)", "run leuchtfeuer update", buildName(current), buildName(serverBuild))
	}
	cl := g.serverClient(url, settings.Token)
	var server map[string]bool
	switch kind := clientcfg.TokenKind(settings.Token); kind {
	case "":
		c.fail("no token", "CI: the repository's CI token in "+upload.EnvToken+" (masked); people and agents: leuchtfeuer login (in the browser) saves a personal token in the config file, or set "+upload.EnvToken)
	case "ci":
		server = doctorCIToken(ctx, c, cl)
	case "ingest":
		c.warn("the token is an ingest token (lfi_…): it only sends logs", "the other commands need a CI token (lfci_…) or a personal token (lfp_…)")
		doctorIngest(ctx, c, url, settings.Token, "token")
	default:
		who, err := api.New(cl).WhoAmI(ctx)
		if err != nil {
			c.fail("token rejected: %v", "the token is unknown, expired or revoked: log in again with leuchtfeuer login", err)
			break
		}
		if who.User != nil {
			c.ok("logged in as %s", describeUser(who.User))
			if who.User.MustChangePassword {
				c.warn("the password must be changed first", "run leuchtfeuer login, or change it in the web UI")
			}
		}
		c.ok("%s token %q (scopes %s, from %s)", who.Kind, who.Name, strings.Join(who.Scopes, ","), settings.TokenSource)
		if who.ExpiresAt != nil {
			c.info("expires %s", shortTime(*who.ExpiresAt))
		}
		if settings.Actor != "" {
			c.info("actor %q (from %s)", settings.Actor, settings.ActorSource)
		}
		if !contains(who.Scopes, "write") && !contains(who.Scopes, "admin") && who.Kind != "admin" {
			c.info("read-only token: triage, init and event changes need scope write")
		}
	}
	if tok := os.Getenv(EnvIngestToken); tok != "" {
		doctorIngest(ctx, c, url, tok, EnvIngestToken)
	}
	if os.Getenv(EnvArcaneURL) != "" || os.Getenv(EnvArcaneAPIKey) != "" {
		missing := []string{}
		for _, k := range []string{EnvArcaneURL, EnvArcaneAPIKey, EnvIngestToken} {
			if os.Getenv(k) == "" {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			c.fail("leuchtfeuer logs arcane: %s not set", "", strings.Join(missing, ", "))
		} else {
			c.ok("leuchtfeuer logs arcane: Arcane %s, environment %s", os.Getenv(EnvArcaneURL), orDash(os.Getenv(EnvArcaneEnvironment)))
		}
	}
	return server
}

func doctorCIToken(ctx context.Context, c *checker, cl *upload.Client) map[string]bool {
	cat := catalog.Default()
	who, err := cl.WhoAmI(ctx)
	if err != nil {
		hint := ""
		var ae *upload.APIError
		if errors.As(err, &ae) && (ae.Status == 401 || ae.Status == 403) {
			hint = "the token is invalid, expired or not a CI token (lfci_…) of this repository"
		}
		c.fail("token rejected: %v", hint, err)
		return nil
	}
	c.ok("CI token of %s / %s (server %s)", who.ProjectName, who.RepositoryPath, who.ServerVersion)
	sc, err := cl.Config(ctx)
	if err != nil {
		c.fail("read the server's measurement profile: %v", "", err)
		return nil
	}
	server := map[string]bool{}
	for id, t := range sc.Tools {
		server[id] = t.Enabled
	}
	c.ok("measurement profile %s", sc.ProfileVersion)
	if sc.CatalogVersion != "" && sc.CatalogVersion != cat.CatalogVersion {
		c.warn("server catalog %s ≠ CLI catalog %s", "download the CLI from the server: $LEUCHTFEUER_URL/api/v1/downloads/cli/<os>/<arch>", sc.CatalogVersion, cat.CatalogVersion)
	}
	return server
}

// doctorIngest sends an empty OTLP batch: the server answers 2xx for a valid ingest token.
func doctorIngest(ctx context.Context, c *checker, base, token, source string) {
	if clientcfg.TokenKind(token) != "ingest" {
		c.fail("%s is not an ingest token (lfi_…)", "leuchtfeuer token create --kind ingest --name <n>", source)
		return
	}
	cl := c.g.serverClient(base, token)
	if err := cl.Do(ctx, http.MethodPost, "/v1/logs", map[string]any{"resourceLogs": []any{}}, nil); err != nil {
		c.fail("%s rejected: %v", "the token is unknown, expired or revoked", source, err)
		return
	}
	c.ok("ingest token (%s) accepted by /v1/logs", source)
}
