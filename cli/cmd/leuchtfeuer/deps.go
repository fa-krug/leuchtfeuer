package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/baseimage"
	"github.com/fa-krug/leuchtfeuer/cli/internal/deps"
	"github.com/fa-krug/leuchtfeuer/cli/internal/outdated"
)

type depsOpts struct {
	ecosystem  string
	dirs       []string
	allowMajor bool
	exclude    []string
	targets    []string
	root       string
	timeout    time.Duration
	noHolds    bool
}

// Ecosystems of dependency holds (the daily check's); deps update's uv is pypi.
var holdEcosystems = []string{outdated.NPM, outdated.PyPI, outdated.Go, baseimage.Ecosystem}

// holdBelow is the form of a hold's version ceiling (the server's pattern).
var holdBelow = regexp.MustCompile(`^v?\d+(\.\d+)*$`)

// Limits of a hold (the server's).
const (
	maxHoldName   = 300
	maxHoldBelow  = 100
	maxHoldReason = 2000
)

func newDepsCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:   "deps",
		Short: "Update a repository's dependencies in place, and hold some back",
		Long: `deps updates the dependencies of a repository in place (update) and records on the server which
direct dependencies are held back, with a reason (hold, holds, unhold). A hold keeps a package out of
the daily outdated-dependency check (it is listed as held, and raises no event) and out of
leuchtfeuer deps update: entirely, or only from versions at or above --below. Use it for a package
that cannot be upgraded yet, so that nobody (and no agent) keeps retrying.`,
		Example: `  leuchtfeuer deps update --ecosystem npm --project-dir . --project-dir web
  leuchtfeuer deps hold npm:typescript --below 7 --reason "typescript-eslint does not support TypeScript 7 yet"
  leuchtfeuer deps holds
  leuchtfeuer deps unhold npm:typescript`,
	})
	cmd.AddCommand(newDepsUpdateCmd(g, deps.ExecRunner{}), newDepsHoldCmd(g), newDepsHoldsCmd(g), newDepsUnholdCmd(g))
	return cmd
}

func newDepsUpdateCmd(g *globalOpts, runner deps.Runner) *cobra.Command {
	o := &depsOpts{}
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Bump the manifests of one ecosystem in place and regenerate its lock files",
		Long: `update bumps the manifests (package.json, pyproject.toml, go.mod) of the given project
directories (--project-dir, relative to the repository root -C) and lets the package manager regenerate the lock files without installing anything or
running install scripts. The files are changed in place; committing them is up to the caller.
--exclude leaves a direct dependency as it is and --target name@version updates one to that version
instead of the newest allowed one; a target older than the current version is refused (a dependency
is never pinned back) and reported in "errors".

The repository's dependency holds (leuchtfeuer deps hold) apply as well: a package held entirely
stays as it is, one held below a version is updated at most to the newest version under it; both
are named in "skipped". They are read from the server with your personal token (leuchtfeuer login)
for the repository of the root's Git remote origin; --exclude and --target win over a hold of the
same package. When they cannot be read (no personal token, server unreachable, repository unknown)
a note says why on stderr and the update goes on without them; --no-holds skips the lookup. Apart
from that it never talks to the server, needs no credentials and never runs Git commands that
change anything.

It prints one JSON object to stdout: {"ecosystem", "updates", "files" (changed paths relative to
the root), "errors", "skipped", "tool_version"}; log lines go to stderr. It exits with 2 when every
project failed.

Ecosystems: npm, uv, go.`,
		Example: `  leuchtfeuer deps update --ecosystem npm --project-dir . --project-dir web
  leuchtfeuer deps update --ecosystem uv --project-dir services/api --allow-major -C ~/src/shop
  leuchtfeuer deps update --ecosystem npm --exclude typescript --target @angular/core@20.3.0
  leuchtfeuer deps update --ecosystem go --no-holds`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return depsUpdate(cmd.Context(), g, o, runner)
		},
	}
	cmd.Flags().StringVar(&o.ecosystem, "ecosystem", "", "ecosystem to update: npm, uv or go")
	cmd.Flags().StringSliceVar(&o.dirs, "project-dir", nil, `project directory relative to the root, "." for the root; repeatable (default: the root)`)
	cmd.Flags().BoolVar(&o.allowMajor, "allow-major", false, "also update to new major versions")
	cmd.Flags().StringArrayVar(&o.exclude, "exclude", nil, "a direct dependency to leave as it is; repeatable")
	cmd.Flags().StringArrayVar(&o.targets, "target", nil, `name@version: update a direct dependency to this version instead of the newest (never to an older one); repeatable`)
	cmd.Flags().StringVarP(&o.root, "root", "C", ".", "repository root")
	cmd.Flags().BoolVar(&o.noHolds, "no-holds", false, "do not read the repository's dependency holds from the server")
	toolTimeoutFlag(cmd, &o.timeout, 20*time.Minute, "time limit of each package manager call")
	_ = cmd.MarkFlagRequired("ecosystem")
	completeListFlag(cmd, "ecosystem", []string{"npm", "uv", "go"})
	// --dir is the old spelling of --project-dir (fix prompts still use it), not the root as -C/--dir
	// is elsewhere.
	flagAlias(cmd, map[string]string{"dir": "project-dir"})
	return cmd
}

func depsUpdate(ctx context.Context, g *globalOpts, o *depsOpts, runner deps.Runner) error {
	if er, ok := runner.(deps.ExecRunner); ok && er.Timeout == 0 {
		er.Timeout = o.timeout
		runner = er
	}
	updater, err := deps.For(o.ecosystem, runner)
	if err != nil {
		return exitWith(ExitError, err)
	}
	if fi, err := os.Stat(o.root); err != nil || !fi.IsDir() {
		return exitWith(ExitError, fmt.Errorf("root %q is not a directory", o.root))
	}
	targets, err := parseTargets(o.targets)
	if err != nil {
		return exitWith(ExitError, err)
	}
	dirs := projectDirs(o.dirs)
	var holds []deps.ServerHold
	if !o.noHolds {
		var why string
		if holds, why = serverHolds(ctx, g, o.root, o.ecosystem); why != "" {
			g.logf("! server holds not applied: %s", why)
		}
	}
	g.logf("Updating %s dependencies in %d project(s)%s.", o.ecosystem, len(dirs), majorNote(o.allowMajor))
	req := &deps.Request{
		Manifests:  map[string][]string{o.ecosystem: dirs},
		AllowMajor: o.allowMajor,
		Exclude:    o.exclude,
		Targets:    targets,
		Holds:      holds,
	}
	res := deps.Update(ctx, o.root, o.ecosystem, req, updater)
	for _, c := range res.Updates {
		g.logf("  %s %s → %s (%s)", c.Name, c.From, c.To, c.Type)
	}
	for _, s := range res.Skipped {
		g.debugf("  skipped: %s", s)
	}
	for _, e := range res.Errors {
		g.logf("  error: %s", e)
	}
	g.logf("%d update(s), %d changed file(s).", len(res.Updates), len(res.Files))
	enc := json.NewEncoder(g.stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res); err != nil {
		return exitWith(ExitError, fmt.Errorf("writing the result: %w", err))
	}
	if len(res.Errors) > 0 && len(res.Updates) == 0 {
		return exitWith(ExitError, fmt.Errorf("%d project(s) could not be updated", len(res.Errors)))
	}
	return nil
}

// projectDirs turns the --dir values into the clean, slash-separated directories deps.Update expects
// ("" is the root), without duplicates. Paths leaving the root stay as they are; deps.Update rejects
// them.
func projectDirs(in []string) []string {
	if len(in) == 0 {
		return []string{""}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(filepath.ToSlash(d))
		if d != "" {
			d = path.Clean(d)
		}
		if d == "." {
			d = ""
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// parseTargets reads the --target values (name@version; a scoped npm name keeps its leading @).
func parseTargets(in []string) (map[string]string, error) {
	out := map[string]string{}
	for _, t := range in {
		at := strings.LastIndex(t, "@")
		name, version := "", ""
		if at > 0 {
			name, version = strings.TrimSpace(t[:at]), strings.TrimSpace(t[at+1:])
		}
		if name == "" || version == "" || strings.HasPrefix(name, "-") {
			return nil, fmt.Errorf("--target %q: want name@version", t)
		}
		out[name] = version
	}
	return out, nil
}

func majorNote(allow bool) string {
	if allow {
		return ", major versions included"
	}
	return ", major versions excluded"
}

// serverHolds reads the active dependency holds of the ecosystem (deps update's: npm, uv, go) for
// the repository of root's Git remote origin, with the personal token. why says why they could not
// be read ("" when they were).
func serverHolds(ctx context.Context, g *globalOpts, root, ecosystem string) (holds []deps.ServerHold, why string) {
	s, err := g.peopleServer()
	if err != nil {
		return nil, err.Error()
	}
	switch {
	case s.URL == "":
		return nil, "no server URL (run leuchtfeuer login, or pass --no-holds)"
	case s.Token == "":
		return nil, "no personal token (run leuchtfeuer login, or pass --no-holds)"
	case strings.HasPrefix(s.Token, "lfci_") || strings.HasPrefix(s.Token, "lfi_"):
		return nil, "the token is a CI or ingest token, not a personal one (lfp_…)"
	}
	c, _, err := g.apiClient()
	if err != nil {
		return nil, err.Error()
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err.Error()
	}
	repo, err := currentRepository(ctx, c, abs)
	if err != nil {
		return nil, err.Error()
	}
	all, err := c.DependencyHolds(ctx, repo.ID)
	if err != nil {
		return nil, apiErr("list the dependency holds of "+repo.Path, err).Error()
	}
	for _, h := range all {
		if h.Active && h.Ecosystem == holdEcosystem(ecosystem) {
			holds = append(holds, deps.ServerHold{Name: h.Name, Below: deref(h.Below), Reason: h.Reason})
		}
	}
	if len(holds) > 0 {
		g.logf("Applying %d dependency hold(s) of %s (leuchtfeuer deps holds lists them).", len(holds), repo.Path)
	}
	return holds, ""
}

// holdEcosystem is the hold ecosystem of a deps update ecosystem or a hold reference (uv is pypi).
func holdEcosystem(ecosystem string) string {
	if ecosystem == "uv" {
		return outdated.PyPI
	}
	return ecosystem
}

// currentRepository finds the repository the Git remote origin of dir names on the server.
func currentRepository(ctx context.Context, c *api.Client, dir string) (*api.Repository, error) {
	info, err := remoteRepository(ctx, dir, "origin")
	if err != nil {
		return nil, exitWith(ExitError, fmt.Errorf("%w: pass --repo <path or id>", err))
	}
	if info == nil {
		return nil, exitWith(ExitError, errors.New("no Git remote origin to find the repository by: pass --repo <path or id>"))
	}
	repo, err := c.ResolveRepository(ctx, nil, info.Path)
	if err != nil {
		return nil, apiErr("repository of the Git remote origin", err)
	}
	return repo, nil
}

// holdRepository resolves --repo (a path or id), else the repository of the current directory's
// Git remote origin.
func holdRepository(ctx context.Context, c *api.Client, ref string) (*api.Repository, error) {
	if ref != "" {
		repo, err := c.ResolveRepository(ctx, nil, ref)
		if err != nil {
			return nil, apiErr("repository", err)
		}
		return repo, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, exitWith(ExitError, err)
	}
	return currentRepository(ctx, c, dir)
}

// parseHoldRef reads <ecosystem>:<name>, split at the first colon (npm scopes and Go module paths
// hold @ and /); uv is accepted for pypi.
func parseHoldRef(ref string) (ecosystem, name string, err error) {
	eco, name, ok := strings.Cut(strings.TrimSpace(ref), ":")
	eco, name = strings.ToLower(strings.TrimSpace(eco)), strings.TrimSpace(name)
	if !ok || eco == "" || name == "" {
		return "", "", usageErrorf("%q: want <ecosystem>:<name>, like npm:typescript, pypi:fastapi or go:golang.org/x/text", ref)
	}
	ecos, err := checkEnum("ecosystem", []string{holdEcosystem(eco)}, holdEcosystems)
	if err != nil {
		return "", "", err
	}
	if len(name) > maxHoldName || strings.ContainsAny(name, " \t\n") {
		return "", "", usageErrorf("%q is not a package name", name)
	}
	return ecos[0], name, nil
}

// belowNote is " below <version>" for a hold with a ceiling, else "".
func belowNote(below string) string {
	if below == "" {
		return ""
	}
	return " below " + below
}

func newDepsHoldCmd(g *globalOpts) *cobra.Command {
	var (
		below, until, reason, repo string
		asJSON                     bool
	)
	cmd := &cobra.Command{
		Use:   "hold <ecosystem>:<name>",
		Short: "Hold a direct dependency back, with a reason (maintainer)",
		Long: `hold records on the server that a direct dependency of the repository is held back: entirely, or
with --below only from that version on (exclusive: --below 7 allows 6.9.9 but not 7.0.0). The daily
outdated-dependency check then lists the package as held instead of outdated (no event), and
leuchtfeuer deps update leaves it alone or updates it at most to the newest version under --below.

--reason is required: say what blocks the upgrade, so that nobody retries it in vain. --until ends
the hold after that day (YYYY-MM-DD); then the package counts as outdated again. Holding a package
that is held already replaces its hold.

Ecosystems: npm, pypi (uv is accepted for it), go, docker (a base image as its FROM line names it,
without the tag: docker:python, docker:ghcr.io/acme/base). Only the first colon separates the
ecosystem, so scoped npm packages, Go module paths and registry ports are written as they are. The repository is --repo (path or
id), else the one of the current directory's Git remote origin. Needs a maintainer of the project.`,
		Example: `  leuchtfeuer deps hold npm:typescript --below 7 --reason "typescript-eslint does not support TypeScript 7 yet"
  leuchtfeuer deps hold npm:jsdom --below 31 --reason "Vitest reads a jsdom internal renamed in 31" --until 2027-03-31
  leuchtfeuer deps hold npm:@angular/core --reason "upgraded together with the design system" --repo acme/shop
  leuchtfeuer deps hold uv:sqlalchemy --below 2 --reason "the ORM layer still uses the 1.4 API"
  leuchtfeuer deps hold go:github.com/spf13/cobra --reason "flag parsing changed, see #142"
  leuchtfeuer deps hold docker:node --reason "the image is updated together with the frontend release"`,
		Args: exactArgs("a package (<ecosystem>:<name>)", "like npm:typescript"),
		RunE: func(cmd *cobra.Command, args []string) error {
			eco, name, err := parseHoldRef(args[0])
			if err != nil {
				return err
			}
			in := &api.DependencyHoldIn{Ecosystem: eco, Name: name, Reason: strings.TrimSpace(reason)}
			switch {
			case in.Reason == "":
				return exitWith(ExitError, errors.New("--reason is required: say what blocks the upgrade"))
			case len([]rune(in.Reason)) > maxHoldReason:
				return exitWith(ExitError, fmt.Errorf("--reason is longer than %d characters", maxHoldReason))
			}
			if below = strings.TrimSpace(below); below != "" {
				if len(below) > maxHoldBelow || !holdBelow.MatchString(below) {
					return usageErrorf("--below %q: want a version like 7, 7.1 or v1.2.3", below)
				}
				in.Below = &below
			}
			if until != "" {
				end, err := parseUntil(until)
				if err != nil {
					return err
				}
				in.ExpiresAt = &end
			}
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			r, err := holdRepository(cmd.Context(), c, repo)
			if err != nil {
				return err
			}
			h, err := c.SetDependencyHold(cmd.Context(), r.ID, in)
			if err != nil {
				return apiErr("hold "+eco+":"+name, err)
			}
			if asJSON {
				return printJSON(g.stdout, h)
			}
			expiry := ""
			if e := deref(h.ExpiresAt); e != "" {
				expiry = " until " + shortDay(e)
			}
			fmt.Fprintf(g.stdout, "Holding %s %s%s in %s%s: %s\n", h.Ecosystem, h.Name, belowNote(deref(h.Below)), r.Path, expiry, oneLine(h.Reason, 200))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&reason, "reason", "", "what blocks the upgrade (required)")
	f.StringVar(&below, "below", "", "hold only versions from this one on (exclusive ceiling, like 7 or 1.4); default: every newer version")
	f.StringVar(&until, "until", "", "last day of the hold (YYYY-MM-DD; default: until unhold)")
	f.StringVarP(&repo, "repo", "r", "", "repository (path or id; default: the Git remote origin of the current directory)")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func newDepsHoldsCmd(g *globalOpts) *cobra.Command {
	var (
		repo        string
		all, asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "holds",
		Short: "List the repository's dependency holds",
		Long: `holds lists the dependency holds of the repository (--repo, a path or id; default: the one of the
current directory's Git remote origin): ecosystem, package, ceiling, what the last daily check saw
(current and newest version), expiry and reason. Expired holds no longer apply and are left out;
--all shows them too.`,
		Example: `  leuchtfeuer deps holds
  leuchtfeuer deps holds --repo acme/shop --all --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			r, err := holdRepository(cmd.Context(), c, repo)
			if err != nil {
				return err
			}
			list, err := c.DependencyHolds(cmd.Context(), r.ID)
			if err != nil {
				return apiErr("list dependency holds", err)
			}
			shown := make([]api.DependencyHold, 0, len(list))
			for _, h := range list {
				if all || h.Active {
					shown = append(shown, h)
				}
			}
			if asJSON {
				return printJSON(g.stdout, shown)
			}
			if len(shown) == 0 {
				fmt.Fprintf(g.stdout, "No dependency holds in %s.\n", r.Path)
				return nil
			}
			tw := newTable(g.stdout)
			head := "ECOSYSTEM\tPACKAGE\tBELOW\tCURRENT\tNEWEST\tUNTIL\tBY\tREASON"
			if all {
				head = "ECOSYSTEM\tPACKAGE\tBELOW\tCURRENT\tNEWEST\tUNTIL\tSTATE\tBY\tREASON"
			}
			fmt.Fprintln(tw, head)
			for _, h := range shown {
				cols := []string{h.Ecosystem, h.Name, orDash(deref(h.Below)), orDash(deref(h.Current)), orDash(deref(h.Latest)),
					orDash(shortDay(deref(h.ExpiresAt)))}
				if all {
					state := "active"
					if !h.Active {
						state = "expired"
					}
					cols = append(cols, state)
				}
				cols = append(cols, orDash(h.CreatedBy), oneLine(h.Reason, 80))
				fmt.Fprintln(tw, strings.Join(cols, "\t"))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVarP(&repo, "repo", "r", "", "repository (path or id; default: the Git remote origin of the current directory)")
	cmd.Flags().BoolVar(&all, "all", false, "include expired holds")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func newDepsUnholdCmd(g *globalOpts) *cobra.Command {
	var (
		repo   string
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "unhold <ecosystem>:<name>",
		Short: "Remove a dependency hold (maintainer)",
		Long: `unhold removes the hold of a package (active or expired), so that the daily check reports it as
outdated again and leuchtfeuer deps update updates it. The package is named as for hold
(<ecosystem>:<name>; pypi names match however they are spelled). The repository is --repo (path
or id), else the one of the current directory's Git remote origin. Needs a maintainer of the
project.`,
		Example: `  leuchtfeuer deps unhold npm:typescript
  leuchtfeuer deps unhold pypi:SQLAlchemy --repo acme/shop-api`,
		Args: exactArgs("a package (<ecosystem>:<name>)", "leuchtfeuer deps holds lists them"),
		RunE: func(cmd *cobra.Command, args []string) error {
			eco, name, err := parseHoldRef(args[0])
			if err != nil {
				return err
			}
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			r, err := holdRepository(cmd.Context(), c, repo)
			if err != nil {
				return err
			}
			list, err := c.DependencyHolds(cmd.Context(), r.ID)
			if err != nil {
				return apiErr("list dependency holds", err)
			}
			var found *api.DependencyHold
			for i := range list {
				if outdated.HoldKey(list[i].Ecosystem, list[i].Name) == outdated.HoldKey(eco, name) {
					found = &list[i]
					break
				}
			}
			if found == nil {
				return notFoundErrorf("no hold of %s:%s in %s (leuchtfeuer deps holds lists them)", eco, name, r.Path)
			}
			if err := c.DeleteDependencyHold(cmd.Context(), found.ID); err != nil {
				return apiErr("unhold "+eco+":"+name, err)
			}
			if asJSON {
				return printJSON(g.stdout, map[string]any{"deleted": found.ID})
			}
			fmt.Fprintf(g.stdout, "Removed the hold of %s %s%s in %s\n", found.Ecosystem, found.Name, belowNote(deref(found.Below)), r.Path)
			return nil
		},
	}
	cmd.Flags().StringVarP(&repo, "repo", "r", "", "repository (path or id; default: the Git remote origin of the current directory)")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

// shortDay cuts an RFC 3339 time to its day.
func shortDay(t string) string {
	if len(t) >= 10 {
		return t[:10]
	}
	return t
}
