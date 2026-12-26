package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/authcheck"
	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dast"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// Environment of `leuchtfeuer dast run` (the DAST image uses the defaults).
const (
	EnvDASTZAP             = "LEUCHTFEUER_DAST_ZAP"
	EnvDASTNuclei          = "LEUCHTFEUER_DAST_NUCLEI"
	EnvDASTNucleiTemplates = "LEUCHTFEUER_DAST_NUCLEI_TEMPLATES"
	EnvDASTChromium        = "LEUCHTFEUER_DAST_CHROMIUM"
	EnvDASTDenyHosts       = "LEUCHTFEUER_DAST_DENY_HOSTS"

	// dastEnvPrefix: the test users' credentials come only from variables with this prefix, so a
	// configuration cannot send another secret (the CI token) to the target.
	dastEnvPrefix = "LF_DAST_"
	dastCategory  = "dast"
)

// dastScanKinds are the scans of a run, in order.
var dastScanKinds = []string{"zap", "nuclei", "authcheck"}

var dastEnvName = regexp.MustCompile(`^` + dastEnvPrefix + `[A-Z0-9_]+$`)

type dastOpts struct {
	dir, configPath, outputDir string
	target                     string
	noUpload, asJSON           bool
}

func newDASTCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:     "dast",
		Short:   "Dynamic tests of a staging target",
		Example: `  leuchtfeuer dast run`,
	})
	cmd.AddCommand(newDASTRunCmd(g))
	return cmd
}

func newDASTRunCmd(g *globalOpts) *cobra.Command {
	o := &dastOpts{}
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Test the staging target (dast.target) with ZAP, Nuclei and the authentication checks, and upload",
		Long: `run tests the staging target that .leuchtfeuer.yml names in dast.target: it logs the test users
in, runs ZAP (spider or the OpenAPI document, passive scan, active scan in active mode), Nuclei (the
catalog's curated templates) and the authentication checks, converts the results to SARIF with
routes and fingerprints, masks recorded traffic and uploads it with the repository's CI token. New findings raise dast_findings.

Every connection goes to the target's host only (and the hosts and private ranges of
dast.allow_hosts / dast.allow_ranges); a production target allows passive scans only.

  dast:
    target: https://staging.example.com
    modes: [passive]            # passive (default) and active
    openapi: /openapi.json      # a path on the target, or a file in the repository
    include: ["/api/**"]
    exclude: ["/admin/**"]
    logged_in_path: /api/me
    logout_path: /logout
    identities:
      - name: user
        method: form            # bearer, header, basic or form
        url: /login
        username: tester
        password_env: LF_DAST_USER_PASSWORD

Credentials come only from CI variables named ` + dastEnvPrefix + `* (token_env, value_env, username_env,
password_env, totp_seed_env).

Environment: LEUCHTFEUER_URL, LEUCHTFEUER_TOKEN; LEUCHTFEUER_DAST_ZAP (default /zap/zap.sh),
LEUCHTFEUER_DAST_NUCLEI (nuclei), LEUCHTFEUER_DAST_NUCLEI_TEMPLATES (/opt/nuclei-templates),
LEUCHTFEUER_DAST_CHROMIUM, LEUCHTFEUER_DAST_DENY_HOSTS (hosts never reached).

Exit codes: 0 uploaded (a tool may have failed: its run says so) · 2 nothing uploaded (a usage or
other error) · 3 token rejected · 4 not found · 5 server unreachable or timed out (see
leuchtfeuer --help).`,
		Example: `  leuchtfeuer dast run
  leuchtfeuer dast run --target https://staging.example.com --no-upload`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return dastRun(cmd.Context(), g, o) },
	}
	f := cmd.Flags()
	f.StringVarP(&o.dir, "dir", "C", ".", "repository root")
	f.StringVarP(&o.configPath, "config", "c", "", "path to .leuchtfeuer.yml")
	f.StringVarP(&o.outputDir, "output-dir", "o", ".leuchtfeuer/dast", "where the SARIF files go (relative to --dir)")
	f.StringVar(&o.target, "target", "", "test this URL instead of dast.target")
	f.BoolVar(&o.noUpload, "no-upload", false, "only write the SARIF files")
	addJSONFlag(cmd, &o.asJSON)
	return cmd
}

func dastRun(ctx context.Context, g *globalOpts, o *dastOpts) error {
	root, err := absDir(o.dir)
	if err != nil {
		return exitWith(ExitError, err)
	}
	cfg, cfgPath, err := loadConfig(root, o.configPath)
	if err != nil {
		return exitWith(ExitError, err)
	}
	d := cfg.DAST
	if d == nil {
		d = &config.DAST{}
	}
	if o.target != "" {
		cp := *d
		cp.Target = o.target
		d = &cp
	}
	if strings.TrimSpace(d.Target) == "" {
		return exitWith(ExitError, errors.New("no target: set dast.target in .leuchtfeuer.yml (or --target)"))
	}
	var client *upload.Client
	if !o.noUpload {
		s, err := g.ciServer(cfg, cfgPath)
		if err != nil {
			return err
		}
		if s.URL == "" || s.Token == "" {
			return exitWith(ExitError, fmt.Errorf("%s and %s must be set to upload (--no-upload writes the SARIF only)", upload.EnvURL, upload.EnvToken))
		}
		if client, err = g.ciClient(s.URL, s.Token); err != nil {
			return err
		}
	}
	engine, err := dast.New(dastEngineConfig(g))
	if err != nil {
		return exitWith(ExitError, err)
	}
	meta := ci.Detect(ctx, root, nil)
	res, runs, err := dastScan(ctx, g, engine, root, d)
	if err != nil {
		return exitWith(ExitError, err)
	}
	outDir := joinRoot(root, o.outputDir)
	if err := writeDASTRuns(outDir, runs); err != nil {
		return exitWith(ExitError, err)
	}
	g.logf("SARIF written to %s", outDir)
	if client == nil {
		if o.asJSON {
			return printJSON(g.stdout, res)
		}
		return nil
	}
	up, err := uploadDAST(ctx, client, d, meta, runs)
	if err != nil {
		return exitWith(ExitError, err)
	}
	res.Upload = up
	if o.asJSON {
		return printJSON(g.stdout, res)
	}
	fmt.Fprintf(g.stdout, "Uploaded: %d new finding(s) (scan %s)\n", up.NewCount, up.ScanID)
	return nil
}

// runDAST tests d's target and uploads the results (leuchtfeuer daily).
func runDAST(ctx context.Context, g *globalOpts, engine *dast.Engine, root string, d *config.DAST, meta *ci.Metadata, client *upload.Client) (*upload.DASTResponse, error) {
	_, runs, err := dastScan(ctx, g, engine, root, d)
	if err != nil {
		return nil, err
	}
	return uploadDAST(ctx, client, d, meta, runs)
}

// dastResult is what `dast run --json` prints.
type dastResult struct {
	Target     string                         `json:"target"`
	Address    string                         `json:"address"`
	Identities map[string]dast.IdentityStatus `json:"identities"`
	OpenAPI    *dast.OpenAPIStatus            `json:"openapi,omitempty"`
	Scans      []dastScanStatus               `json:"scans"`
	Upload     *upload.DASTResponse           `json:"upload,omitempty"`
}

type dastScanStatus struct {
	Kind    string `json:"kind"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
	Results int    `json:"results"`
}

func dastEngineConfig(g *globalOpts) dast.Config {
	level := slog.LevelInfo
	if g.quiet {
		level = slog.LevelWarn
	}
	return dast.Config{
		ZAP:             os.Getenv(EnvDASTZAP),
		Nuclei:          os.Getenv(EnvDASTNuclei),
		NucleiTemplates: os.Getenv(EnvDASTNucleiTemplates),
		Chromium:        os.Getenv(EnvDASTChromium),
		DenyHosts:       splitList([]string{os.Getenv(EnvDASTDenyHosts)}),
		Logger:          slog.New(slog.NewTextHandler(g.stderr, &slog.HandlerOptions{Level: level})),
	}
}

// dastScan opens a run for d and runs its scans one after another.
func dastScan(ctx context.Context, g *globalOpts, engine *dast.Engine, root string, d *config.DAST) (*dastResult, []upload.DASTRun, error) {
	req, kinds, err := dastRequest(root, d, os.Getenv)
	if err != nil {
		return nil, nil, err
	}
	run, opened, err := engine.Open(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	defer run.Close()
	res := &dastResult{Target: req.Target, Address: opened.Address, Identities: opened.Identities, OpenAPI: opened.OpenAPI}
	for name, st := range opened.Identities {
		if !st.OK {
			g.logf("! identity %s did not log in: %s", name, st.Error)
		}
	}
	active := contains(req.Modes, "active")
	var runs []upload.DASTRun
	for _, kind := range kinds {
		if kind == "authcheck" && req.Production {
			continue
		}
		g.logf("Running %s against %s …", kind, req.Target)
		out, err := engine.Scan(ctx, run, &dast.ScanRequest{Kind: kind, Active: active && kind != "authcheck"})
		if err != nil {
			res.Scans = append(res.Scans, dastScanStatus{Kind: kind, Status: "refused", Error: err.Error()})
			g.logf("! %s: %v", kind, err)
			continue
		}
		st := dastScanStatus{Kind: kind, Status: out.Status, Error: out.Error}
		if out.SARIF != nil {
			for _, r := range out.SARIF.Runs {
				st.Results += len(r.Results)
				b, err := normalize.Canonical(sarif.NewLog(r))
				if err != nil {
					return nil, nil, err
				}
				runs = append(runs, upload.DASTRun{Tool: dastTool(kind), Category: dastCategory, SARIF: b})
			}
		}
		if out.Error != "" {
			g.logf("! %s %s: %s", kind, out.Status, out.Error)
		}
		res.Scans = append(res.Scans, st)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
	}
	if len(runs) == 0 {
		return nil, nil, errors.New("no scan produced results")
	}
	return res, runs, nil
}

func dastTool(kind string) string {
	if kind == "authcheck" {
		return authcheck.Tool
	}
	return kind
}

// dastRequest builds the engine's request from d; getenv reads the test users' credentials.
func dastRequest(root string, d *config.DAST, getenv func(string) string) (*dast.Request, []string, error) {
	target := strings.TrimRight(strings.TrimSpace(d.Target), "/")
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return nil, nil, fmt.Errorf("dast.target %q is not a URL", target)
	}
	hosts := append([]string{}, d.AllowHosts...)
	if net.ParseIP(u.Hostname()) == nil {
		hosts = append(hosts, u.Hostname())
	}
	req := &dast.Request{
		Target:        target,
		Allowlist:     dast.AllowlistSpec{Hosts: hosts, Ranges: d.AllowRanges},
		Production:    d.Production,
		Modes:         d.Modes,
		Include:       d.Include,
		Exclude:       d.Exclude,
		LoggedInPath:  d.LoggedInPath,
		LogoutPath:    d.LogoutPath,
		RatePerSecond: d.RatePerSecond,
		MaxSeconds:    int64(max(d.MaxMinutes, 0)) * 60,
	}
	if req.MaxSeconds == 0 {
		req.MaxSeconds = int64(time.Hour / time.Second)
	}
	if req.Modes == nil {
		req.Modes = []string{"passive"}
	}
	if spec := strings.TrimSpace(d.OpenAPI); spec != "" {
		if strings.HasPrefix(spec, "/") {
			req.OpenAPI = &dast.OpenAPISpec{URL: spec}
		} else {
			if !filepath.IsLocal(filepath.FromSlash(spec)) {
				return nil, nil, fmt.Errorf("dast.openapi %q: a path on the target (/…) or a file inside the repository", spec)
			}
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(spec)))
			if err != nil {
				return nil, nil, fmt.Errorf("dast.openapi: %w", err)
			}
			req.OpenAPI = &dast.OpenAPISpec{Content: string(b)}
		}
	}
	for _, id := range d.Identities {
		spec, err := dastIdentity(id, getenv)
		if err != nil {
			return nil, nil, err
		}
		req.Identities = append(req.Identities, spec)
	}
	kinds := d.Scans
	if len(kinds) == 0 {
		kinds = dastScanKinds
	}
	for _, k := range kinds {
		if !contains(dastScanKinds, k) {
			return nil, nil, fmt.Errorf("dast.scans: unknown scan %q (%s)", k, strings.Join(dastScanKinds, ", "))
		}
	}
	return req, kinds, nil
}

func dastIdentity(id config.DASTIdentity, getenv func(string) string) (dast.IdentitySpec, error) {
	read := func(field, name string) (string, error) {
		if name == "" {
			return "", nil
		}
		if !dastEnvName.MatchString(name) {
			return "", fmt.Errorf("dast.identities[%s].%s: %q must be a CI variable named %s…", id.Name, field, name, dastEnvPrefix)
		}
		v := getenv(name)
		if v == "" {
			return "", fmt.Errorf("dast.identities[%s].%s: %s is not set", id.Name, field, name)
		}
		return v, nil
	}
	l := dast.LoginSpec{Method: id.Method, Header: id.Header, Username: id.Username, URL: id.URL,
		UsernameField: id.UsernameField, PasswordField: id.PasswordField, ExtraFields: id.ExtraFields}
	var err error
	for _, f := range []struct {
		field, env string
		dst        *string
	}{
		{"token_env", id.TokenEnv, &l.Token},
		{"value_env", id.ValueEnv, &l.Value},
		{"password_env", id.PasswordEnv, &l.Password},
		{"totp_seed_env", id.TOTPSeedEnv, &l.TOTPSeed},
	} {
		if *f.dst, err = read(f.field, f.env); err != nil {
			return dast.IdentitySpec{}, err
		}
	}
	if id.UsernameEnv != "" {
		if l.Username, err = read("username_env", id.UsernameEnv); err != nil {
			return dast.IdentitySpec{}, err
		}
	}
	switch id.Method {
	case "bearer", "header", "basic", "form":
	default:
		return dast.IdentitySpec{}, fmt.Errorf("dast.identities[%s].method %q: bearer, header, basic or form", id.Name, id.Method)
	}
	return dast.IdentitySpec{Name: id.Name, Login: l}, nil
}

func writeDASTRuns(dir string, runs []upload.DASTRun) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for i, r := range runs {
		name := safeName(r.Tool) + ".sarif"
		if i > 0 && runs[i-1].Tool == r.Tool {
			name = fmt.Sprintf("%s-%d.sarif", safeName(r.Tool), i)
		}
		if err := os.WriteFile(filepath.Join(dir, name), r.SARIF, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func uploadDAST(ctx context.Context, client *upload.Client, d *config.DAST, meta *ci.Metadata, runs []upload.DASTRun) (*upload.DASTResponse, error) {
	if meta.CommitSHA == "" || meta.Branch == "" {
		return nil, errors.New("cannot determine the commit and branch (CI variables or a Git checkout)")
	}
	modes := d.Modes
	if modes == nil {
		modes = []string{"passive"}
	}
	res, err := client.ReportDAST(ctx, &upload.DASTRequest{
		TargetURL: strings.TrimRight(strings.TrimSpace(d.Target), "/"),
		Branch:    meta.Branch,
		CommitSHA: meta.CommitSHA,
		Modes:     modes,
		Runs:      runs,
	})
	if err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	return res, nil
}
