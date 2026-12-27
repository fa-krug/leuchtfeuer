package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/selfupdate"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// updateTarget finds the file an update replaces (tests point it elsewhere).
var updateTarget = selfupdate.Target

// updateProbe runs the downloaded build (nil: `<file> --version`; tests replace it).
var updateProbe func(ctx context.Context, path string) (string, error)

type updateOutput struct {
	Current         string `json:"current"`
	CurrentRevision string `json:"current_revision,omitempty"`
	Latest          string `json:"latest"`
	LatestRevision  string `json:"latest_revision,omitempty"`
	Server          string `json:"server"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	Path            string `json:"path,omitempty"`
}

func newUpdateCmd(g *globalOpts) *cobra.Command {
	var check, force, asJSON bool
	cmd := &cobra.Command{
		Use:     "update",
		Aliases: []string{"self-update", "upgrade"},
		Short:   "Update the CLI to the version its server runs",
		Long: `Replaces this CLI with the build its server serves, so that both run the same version. The
server is the one of the people commands (LEUCHTFEUER_URL, else url in the config file); no
token is needed. The download (/api/v1/downloads/cli/<os>/<arch>) is checked against the server's
SHA256SUMS and run once before it replaces the file the CLI was started from (symbolic links
such as lfr are resolved and keep working).

Two releases are compared by version: an older server changes nothing. Otherwise the version is
only a name (a server that follows a branch always says main), so the Git commits the CLI and the
server were built from decide, and the CLI is updated whenever they differ. A CLI built from a
working tree is left alone. --force installs the server's build in every case. The server
serves linux and darwin builds; on Windows install the GitHub release with install.sh.

Commands run in a terminal mention a new build on their own (checked at most once a day,
never in CI or with --quiet; LEUCHTFEUER_NO_UPDATE_CHECK=1 turns it off).`,
		Example: `  leuchtfeuer update            update when the server runs a newer build
  leuchtfeuer update --check    only tell whether there is one
  leuchtfeuer update --force    install the server's build whatever its version`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			s, err := g.peopleServer()
			if err != nil {
				return err
			}
			switch {
			case s.URLErr != nil:
				return usageError(s.URLErr, "")
			case s.URL == "":
				return withHint(exitWith(ExitError, errors.New("no server URL to update from")),
					"run leuchtfeuer login --url <server>, or set "+clientcfg.EnvURL)
			}
			latest, err := checkLeuchtfeuer(ctx, g, s.URL, "")
			if err != nil {
				return err
			}
			if latest.Version == "" {
				return exitWith(ExitError, fmt.Errorf("%s reports no version", s.URL))
			}
			current := thisBuild()
			out := updateOutput{
				Current: current.Version, CurrentRevision: current.Short(),
				Latest: latest.Version, LatestRevision: latest.Short(),
				Server: s.URL, UpdateAvailable: selfupdate.Behind(current, latest),
			}
			saveUpdateState(s.URL, latest)
			if check || (!out.UpdateAvailable && !force) {
				if asJSON {
					return printJSON(g.stdout, out)
				}
				fmt.Fprintln(g.stdout, updateStatus(current, latest, s.URL, check))
				return nil
			}
			target, err := updateTarget()
			if err != nil {
				return exitWith(ExitError, err)
			}
			warnPlainHTTP(g, s.URL, "the new CLI travels")
			g.logf("Downloading leuchtfeuer %s (%s/%s) from %s", buildName(latest), runtime.GOOS, runtime.GOARCH, s.URL)
			u := &selfupdate.Updater{
				BaseURL:   s.URL,
				UserAgent: "leuchtfeuer-cli/" + current.Version,
				GOOS:      runtime.GOOS,
				GOARCH:    runtime.GOARCH,
				Probe:     updateProbe,
			}
			if g.timeout > 0 {
				u.HTTP = &http.Client{Timeout: g.timeout}
			}
			got, err := u.Install(ctx, target)
			if err != nil {
				return updateErr(err, target, s.URL)
			}
			if got != latest.Version && strings.TrimPrefix(got, "v") != strings.TrimPrefix(latest.Version, "v") {
				g.warnOnce(fmt.Sprintf("the new CLI reports version %s, the server %s", printable(got), printable(latest.Version)))
			}
			saveUpdateState(s.URL, latest)
			out.Updated, out.Path = true, target
			if asJSON {
				return printJSON(g.stdout, out)
			}
			fmt.Fprintf(g.stdout, "Updated leuchtfeuer %s %s %s (%s)\n", buildName(current), sym("→"), buildName(selfupdate.Build{Version: got, Revision: latest.Revision}), target)
			return nil
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only tell whether the server runs a newer build")
	cmd.Flags().BoolVar(&force, "force", false, "install the server's build even when it is not newer")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

// thisBuild identifies the running CLI.
func thisBuild() selfupdate.Build {
	return selfupdate.Build{Version: version.Version, Revision: version.Get().Commit}
}

// buildName is a build safe to print: a release's version, else its version and commit ("main
// (505152cc74fe)"), as the version alone does not tell two builds apart.
func buildName(b selfupdate.Build) string {
	if short := b.Short(); short != "" && !selfupdate.IsRelease(b.Version) {
		return printable(b.Version) + " (" + short + ")"
	}
	return printable(b.Version)
}

// updateStatus describes where the CLI stands against the server when nothing is installed.
func updateStatus(current, latest selfupdate.Build, server string, check bool) string {
	cur, lat := buildName(current), buildName(latest)
	if selfupdate.Behind(current, latest) {
		if check {
			return fmt.Sprintf("leuchtfeuer %s is available (this CLI is %s): run leuchtfeuer update", lat, cur)
		}
		return fmt.Sprintf("leuchtfeuer %s is available (this CLI is %s)", lat, cur)
	}
	same, known := selfupdate.SameRevision(current, latest)
	cmp, ok := selfupdate.Compare(current.Version, latest.Version)
	switch {
	case selfupdate.IsLocal(current.Version):
		return fmt.Sprintf("this CLI is a development build (%s), %s runs %s: --force installs the server's build", cur, server, lat)
	case same, ok && cmp == 0:
		return fmt.Sprintf("leuchtfeuer %s is up to date (the build %s runs)", cur, server)
	case ok && cmp > 0:
		return fmt.Sprintf("this CLI (%s) is newer than %s (%s): nothing to update; --force installs the server's build", cur, server, lat)
	case !known:
		return fmt.Sprintf("cannot tell whether %s (%s) runs another build than this CLI (%s), a commit is missing: --force installs the server's build", server, lat, cur)
	}
	return fmt.Sprintf("%s runs %s, this CLI is %s: --force installs the server's build", server, lat, cur)
}

// updateErr turns a failed install into an exit error with a hint for the common causes.
func updateErr(err error, target, server string) error {
	install := "curl -fsSL " + server + "/install.sh | sh -s -- --from " + server
	switch {
	case errors.Is(err, selfupdate.ErrUnsupportedPlatform):
		return withHint(exitWith(ExitError, err), "install the GitHub release: see install.sh in the repository")
	case errors.Is(err, fs.ErrPermission):
		return withHint(exitWith(ExitError, fmt.Errorf("no permission to replace %s: %w", target, err)),
			"run it with the rights to write there (sudo leuchtfeuer update), or install into a directory of yours: "+install+" --dir ~/.local/bin")
	}
	return withHint(exitWith(ExitError, fmt.Errorf("update failed: %w", err)), "nothing was changed; the installer does the same: "+install)
}

// printable is a version as the server reported it, safe to print: anything but letters, digits
// and . + - _ is quoted (a server's answer must not reach the terminal raw).
func printable(v string) string {
	if v == "" || len(v) > 64 || strings.ContainsFunc(v, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '+' || r == '-' || r == '_')
	}) {
		return fmt.Sprintf("%q", v)
	}
	return v
}
