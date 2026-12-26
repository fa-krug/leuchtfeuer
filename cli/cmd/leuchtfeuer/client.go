package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// apiClient builds the client of the result and administration commands (clientcfg.Resolve: the
// environment, then the config file; never `server:` of ./.leuchtfeuer.yml); --actor wins over
// LEUCHTFEUER_ACTOR and the file's actor. Each request has a time limit of 30s (--timeout,
// LEUCHTFEUER_TIMEOUT); a refused connection or an unknown host fails at once.
func (g *globalOpts) apiClient() (*api.Client, *clientcfg.Settings, error) {
	s, err := g.peopleServer()
	if err != nil {
		return nil, nil, err
	}
	where := "run leuchtfeuer login, or set " + clientcfg.EnvURL + " and " + clientcfg.EnvToken
	switch {
	case s.URLErr != nil:
		return nil, s, usageError(s.URLErr, "")
	case s.URL == "":
		return nil, s, exitWith(ExitError, errors.New("no server URL: "+where))
	case s.Token == "":
		return nil, s, authErrorf("no token: %s", where)
	}
	warning, err := s.CheckToken()
	if err != nil {
		return nil, s, authErrorf("%v", err)
	}
	if warning != "" {
		g.warnOnce(warning)
	}
	timeout, err := g.interactiveTimeout()
	if err != nil {
		return nil, s, err
	}
	c := upload.New(s.URL, s.Token)
	c.Actor = s.Actor
	c.MaxRetries = 2
	c.FailFast = true
	c.HTTP.Timeout = timeout
	return api.New(c), s, nil
}

// peopleServer resolves URL, token and actor of the people and agent commands: the environment,
// then the config file. `server:` of ./.leuchtfeuer.yml is never used for them: a cloned or
// changed checkout must not receive the personal token.
func (g *globalOpts) peopleServer() (*clientcfg.Settings, error) {
	s, err := clientcfg.Load(nil)
	if err != nil {
		return nil, exitWith(ExitError, err)
	}
	for _, w := range s.Warnings {
		g.warnOnce(w)
	}
	if g.actor != "" {
		s.Actor, s.ActorSource = strings.TrimSpace(g.actor), clientcfg.SourceFlag
	}
	if s.URL != "" {
		g.urlSource = s.URLSourceName()
	}
	return s, nil
}

// apiErr turns an API error into an exit error with a hint for the common causes.
func apiErr(what string, err error) error {
	var ae *upload.APIError
	if errors.As(err, &ae) {
		hint := ""
		switch {
		case ae.Code == "insufficient_scope" && strings.Contains(ae.Detail, "own endpoints"):
			hint = " (a CI or ingest token only reaches its own endpoints: use a personal token, lfp_…)"
		case ae.Code == "insufficient_scope":
			hint = " (the token may only read: log in again with leuchtfeuer login for one with scope write)"
		case ae.Code == "admin_required":
			hint = " (needs a token with the admin scope)"
		case ae.Status == 401:
			hint = " (check " + clientcfg.EnvToken + ", or log in again: leuchtfeuer login)"
		}
		return exitWith(ExitError, fmt.Errorf("%s: %w%s", what, err, hint))
	}
	return exitWith(ExitError, fmt.Errorf("%s: %w", what, err))
}

// resolveEventID turns an event id, a unique prefix of one, or a problem's full id or link into
// the full id of the event whose state changes (api.Client.ResolveEventID: no problem prefixes).
// viaProblem is set when the reference named a problem.
func resolveEventID(ctx context.Context, c *api.Client, ref string) (id string, viaProblem *api.Event, err error) {
	id, viaProblem, err = c.ResolveEventID(ctx, ref, false)
	return id, viaProblem, idErr("event "+ref, err)
}

// resolveFindingIDs turns finding ids or unique prefixes into full ids, in scope.
func resolveFindingIDs(ctx context.Context, c *api.Client, refs []string, scope api.FindingScope) ([]string, error) {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		id, err := c.ResolveFindingID(ctx, ref, scope)
		if err != nil {
			return nil, idErr("finding "+ref, err)
		}
		out = append(out, id)
	}
	return out, nil
}

// idErr reports a failed id lookup: an unknown or ambiguous prefix as is, an API error with its hint.
func idErr(what string, err error) error {
	if err == nil {
		return nil
	}
	var ae *upload.APIError
	if errors.As(err, &ae) {
		return apiErr(what, err)
	}
	return exitWith(ExitError, err)
}

// addIDFlag adds --full-ids to a command whose table shows ids cut to 8 characters.
func addIDFlag(cmd *cobra.Command, v *bool) {
	cmd.Flags().BoolVar(v, "full-ids", false, "show full ids in the table (short ids of at least 6 characters are accepted wherever an id is expected)")
}

// showID is an id as a table shows it: its first 8 characters, or all of it with --full-ids.
func showID(id string, full bool) string {
	if full {
		return id
	}
	return api.ShortID(id)
}

// addJSONFlag adds --json to cmd.
func addJSONFlag(cmd *cobra.Command, v *bool) {
	cmd.Flags().BoolVar(v, "json", false, "print JSON")
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return exitWith(ExitError, err)
	}
	return nil
}

func newTable(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// oneLine shortens s to one line of at most n runes.
func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// splitList splits comma-separated flag values ("a,b" "c") into trimmed, non-empty items.
func splitList(values []string) []string {
	var out []string
	for _, v := range values {
		for p := range strings.SplitSeq(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}
