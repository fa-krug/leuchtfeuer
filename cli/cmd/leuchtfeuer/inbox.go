package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/clientcfg"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// eventTypes are the notification events (EventDetail.type in the API contract).
var eventTypes = []string{"gate_failed", "findings_new", "cve_new", "dependencies_outdated", "pipeline_failed",
	"pipeline_standard", "dast_findings", "bug", "accepted_risk_expired"}

// checkEventTypes lower-cases the event types and checks them against eventTypes.
func checkEventTypes(types []string) ([]string, error) {
	return checkEnum("event type", types, eventTypes)
}

// inboxStates are the states inbox lists (the state filter of GET /api/v1/events).
var inboxStates = []string{"open", "closed", "fixed", "triaged", "dismissed", "all"}

// Inbox limits.
const (
	inboxDefaultLimit = 500
	inboxMaxLimit     = 5000
)

// eventRefHelp explains what the commands taking an event accept.
const eventRefHelp = `The event may be given by its id, a unique prefix of at least 6 characters (as inbox shows it), the
id of its problem, or the problem's link from a notification (https://<server>/problems/<id>).`

// eventStateRefHelp: what event fixed, dismiss and reopen accept (no problem id prefixes).
const eventStateRefHelp = `The event may be given by its id or a unique prefix of at least 6 characters (as inbox shows it),
or its problem by the full problem id or the problem's link from a notification
(https://<server>/problems/<id>); a shortened problem id is not enough to change a state.`

func newInboxCmd(g *globalOpts) *cobra.Command {
	var (
		project string
		types   []string
		all     bool
		state   string
		limit   int
		asJSON  bool
		fullIDs bool
	)
	cmd := &cobra.Command{
		Use:   "inbox",
		Short: "List the open problems with their handoff (for clients without webhooks)",
		Long: `inbox lists the latest event of every open problem, newest first: its id, type, project and
summary, the handoff (what is wrong and where) and the link to the problem's page in the web
UI (Open: …). A problem leaves the inbox when a later scan
shows it fixed, when it is triaged, or with leuchtfeuer event fixed|dismiss. --all lists every
event, closed ones included. --state closed lists the latest event of every closed problem
(fixed, triaged or dismissed; or one of these); --limit caps the list (default 500). leuchtfeuer prompt <id> prints
the full fix prompt.

Ids are shown with their first 8 characters (--full-ids: whole); every command that takes an id
accepts a unique prefix of at least 6 characters. --json always has the full ids.`,
		Example: `  leuchtfeuer inbox
  leuchtfeuer inbox --project shop --type gate_failed,bug --json
  leuchtfeuer inbox --state closed --project shop
  leuchtfeuer inbox --all --limit 50`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ts, err := checkEventTypes(splitList(types))
			if err != nil {
				return err
			}
			if limit < 1 || limit > inboxMaxLimit {
				return usageErrorf("--limit %d: between 1 and %d", limit, inboxMaxLimit)
			}
			c, settings, err := g.apiClient()
			if err != nil {
				return err
			}
			states, err := checkEnum("state", []string{state}, inboxStates)
			if err != nil {
				return err
			}
			if all && cmd.Flags().Changed("state") && states[0] != "all" {
				return usageErrorf("--all lists every event: give it or --state, not both")
			}
			q := api.EventQuery{Types: ts, State: states[0]}
			if all {
				q.State = "all"
			}
			if project != "" {
				p, err := c.ResolveProject(cmd.Context(), project)
				if err != nil {
					return apiErr("project", err)
				}
				q.ProjectID = p.ID
			}
			events, total, err := c.Events(cmd.Context(), q, limit)
			if err != nil {
				return apiErr("list events", err)
			}
			if asJSON {
				return printJSON(g.stdout, map[string]any{"total": total, "items": events})
			}
			if len(events) == 0 {
				if q.State == "open" {
					fmt.Fprintln(g.stdout, "Inbox empty: no open problems.")
				} else {
					fmt.Fprintf(g.stdout, "No events (state %s).\n", q.State)
				}
				return nil
			}
			for _, e := range events {
				where := deref(e.Project.Name)
				if r := deref(e.Project.Repository); r != "" {
					where += " · " + r
				}
				if b := deref(e.Branch); b != "" {
					where += "@" + b
				}
				state := ""
				if q.State != "open" {
					state = " [" + e.State + "]"
				}
				fmt.Fprintf(g.stdout, "%s  %s%s  %s  (%s)\n", showID(e.ID, fullIDs), e.Type, state, where, shortTime(e.LastSeenAt))
				fmt.Fprintf(g.stdout, "    %s\n", oneLine(e.Summary, 120))
				if h := strings.TrimSpace(e.Handoff); h != "" {
					for line := range strings.SplitSeq(h, "\n") {
						fmt.Fprintf(g.stdout, "    %s\n", line)
					}
				}
				if u := problemURL(settings.URL, e.URL); u != "" {
					fmt.Fprintf(g.stdout, "    Open: %s\n", u)
				}
				fmt.Fprintln(g.stdout)
			}
			if total > len(events) {
				fmt.Fprintf(g.stdout, "%d of %d shown (--limit)\n", len(events), total)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&project, "project", "p", "", "only this project (name or id)")
	cmd.Flags().StringSliceVar(&types, "type", nil, "only these event types (comma-separated): "+strings.Join(eventTypes, ", "))
	cmd.Flags().BoolVar(&all, "all", false, "every event, closed problems included (--state all)")
	cmd.Flags().StringVar(&state, "state", "open", "the problems' state: "+strings.Join(inboxStates, ", "))
	completeListFlag(cmd, "state", inboxStates)
	cmd.Flags().IntVar(&limit, "limit", inboxDefaultLimit, fmt.Sprintf("at most this many events (up to %d)", inboxMaxLimit))
	addIDFlag(cmd, &fullIDs)
	addJSONFlag(cmd, &asJSON)
	completeProjectFlag(g, cmd)
	completeListFlag(cmd, "type", eventTypes)
	return cmd
}

func newPromptCmd(g *globalOpts) *cobra.Command {
	var handoff, asJSON bool
	cmd := &cobra.Command{
		Use:   "prompt <event-id>",
		Short: "Print an event's fix prompt (Markdown, ready for a coding agent)",
		Long: `prompt prints the fix prompt of an event: what is wrong, where, and how to verify the fix.
--handoff prints the short version instead, followed by the link to the problem's page in the
web UI.

` + eventRefHelp,
		Example: `  leuchtfeuer prompt 7d1e04c2 | claude
  leuchtfeuer prompt 7d1e04 --handoff
  leuchtfeuer prompt https://leuchtfeuer.example/problems/0b6f9a1e-2c4d-4e8f-9a7b-1c2d3e4f5a6b`,
		Args:              exactArgs("an event id", "leuchtfeuer inbox lists them"),
		ValidArgsFunction: completeEventIDs(g),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, settings, err := g.apiClient()
			if err != nil {
				return err
			}
			e, err := c.ResolveEvent(cmd.Context(), args[0])
			if err != nil {
				return idErr("event "+args[0], err)
			}
			if asJSON {
				return printJSON(g.stdout, e)
			}
			text := e.Prompt
			if handoff {
				text = strings.TrimRight(e.Handoff, "\n")
				if u := problemURL(settings.URL, e.URL); u != "" {
					text += "\n\nOpen: " + u
				}
			}
			fmt.Fprint(g.stdout, strings.TrimRight(text, "\n")+"\n")
			return nil
		},
	}
	cmd.Flags().BoolVar(&handoff, "handoff", false, "print the short handoff instead of the full prompt")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func newEventCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:   "event",
		Short: "Close or reopen an event's problem (fixed, dismiss, reopen)",
		Long: `event closes or reopens the problem of an event.

` + eventStateRefHelp + `

After a release, a coding agent marks the problem fixed without a login: event fixed with the
problem's link and the one-time token (--token lfo_…) that the fix prompt on the problem's page
in the web UI carries (see leuchtfeuer event fixed --help).`,
		Example: `  leuchtfeuer event fixed 7d1e04c2 --reason "deployed 1.4.2"
  leuchtfeuer event fixed ` + exampleProblemURL + ` --token lfo_… --reason "released 1.4.2"
  leuchtfeuer event reopen 7d1e04`,
	})
	state := func(use, short, long, example, state string, token *string) *cobra.Command {
		var (
			reason string
			asJSON bool
		)
		c := &cobra.Command{
			Use:               use + " <event-id>",
			Short:             short,
			Long:              long,
			Example:           "  leuchtfeuer event " + use + " 7d1e04c2 --reason \"…\"" + example,
			Args:              exactArgs("an event id", "leuchtfeuer inbox lists them"),
			ValidArgsFunction: completeEventIDs(g),
			RunE: func(cmd *cobra.Command, args []string) error {
				if token != nil && cmd.Flags().Changed("token") {
					return releaseProblem(cmd.Context(), g, args[0], *token, reason, asJSON)
				}
				return setEventState(cmd.Context(), g, args[0], state, reason, asJSON)
			},
		}
		c.Flags().StringVar(&reason, "reason", "", "why (recorded with the change)")
		if token != nil {
			c.Flags().StringVar(token, "token", "", "the problem's one-time token (lfo_…) from its fix prompt: no login needed")
		}
		addJSONFlag(c, &asJSON)
		return c
	}
	var token string
	cmd.AddCommand(
		state("fixed", "Mark the event's problem as fixed (a fix is deployed)",
			"fixed closes the event's problem: a fix is deployed. Use it for problems no scan re-checks (bugs\nfrom logs); a later occurrence opens the problem again.\n\n"+
				eventStateRefHelp+"\n\n"+releaseTokenHelp,
			"\n  leuchtfeuer event fixed "+exampleProblemURL+" --token lfo_… --reason \"released 1.4.2\"",
			"fixed", &token),
		state("dismiss", "Dismiss the event's problem (nothing to do)",
			"dismiss closes the event's problem without a fix: nothing to do.\n\n"+eventStateRefHelp, "", "dismissed", nil),
		state("reopen", "Open the event's problem again", "reopen takes fixed or dismiss back.\n\n"+eventStateRefHelp, "", "open", nil),
	)
	return cmd
}

// exampleProblemURL is the problem link the help examples use.
const exampleProblemURL = "https://leuchtfeuer.example/problems/0b6f9a1e-2c4d-4e8f-9a7b-1c2d3e4f5a6b"

// releaseTokenHelp explains event fixed --token.
const releaseTokenHelp = `--token marks the problem fixed with its one-time token (lfo_…) instead of a login: the fix
prompt on the problem's page in the web UI carries one for the coding agent that releases the
fix. No leuchtfeuer login and no ` + clientcfg.EnvToken + ` are needed. The problem must then be given by
its link (https://<server>/problems/<id>; the server is taken from it) or its full problem id
(the server of ` + clientcfg.EnvURL + ` or the config file); event ids and shortened ids need a login.
The token marks only its own problem fixed, works once and expires; a problem that is already
closed stays as it is (the token is used up either way).`

func setEventState(ctx context.Context, g *globalOpts, ref, state, reason string, asJSON bool) error {
	c, _, err := g.apiClient()
	if err != nil {
		return err
	}
	id, viaProblem, err := resolveEventID(ctx, c, ref)
	if err != nil {
		return err
	}
	if viaProblem != nil {
		// Say which problem the id or link named before its state changes.
		what := viaProblem.Type
		if n := deref(viaProblem.Project.Name); n != "" {
			what += " in " + n
		}
		g.logf("problem %s (%s): %s", viaProblem.ProblemID, what, oneLine(viaProblem.Summary, 100))
	}
	e, err := c.SetEventState(ctx, id, state, reason)
	if err != nil {
		return apiErr("event "+id, err)
	}
	if asJSON {
		return printJSON(g.stdout, e)
	}
	fmt.Fprintf(g.stdout, "%s (%s): problem %s\n", e.ID, e.Type, e.State)
	return nil
}

// releaseProblem marks a problem fixed with its one-time release token (event fixed --token):
// no login and no personal token are used. The server is the problem link's, else the configured
// one (a bare problem id); event ids and prefixes cannot be looked up without a login.
func releaseProblem(ctx context.Context, g *globalOpts, ref, token, reason string, asJSON bool) error {
	token = strings.TrimSpace(token)
	if err := checkReleaseToken(token); err != nil {
		return err
	}
	if n := utf8.RuneCountInString(reason); n > api.ReleaseMaxReason {
		return usageErrorf("--reason has %d characters: at most %d", n, api.ReleaseMaxReason)
	}
	timeout, err := g.interactiveTimeout()
	if err != nil {
		return err
	}
	s, err := g.peopleServer()
	if err != nil {
		return err
	}
	base, id, ok := api.ProblemURLParts(ref)
	if !ok {
		id = strings.ToLower(strings.TrimSpace(ref))
		if !api.IsUUID(id) {
			return usageErrorf("%q: with --token give the problem's link (https://<server>/problems/<id>) or its full problem id; "+
				"event ids and shortened ids need a login (the one-time token cannot look them up)", ref)
		}
	}
	if base == "" {
		switch {
		case s.URLErr != nil:
			return usageError(s.URLErr, "")
		case s.URL == "":
			return exitWith(ExitError, fmt.Errorf("no server URL for problem %s: give the problem's link "+
				"(https://<server>/problems/<id>) instead of its id, or set %s", id, clientcfg.EnvURL))
		}
		base = s.URL
	} else {
		if base, err = clientcfg.NormalizeURL(base); err != nil {
			return usageError(fmt.Errorf("the problem's link: %w", err), "")
		}
		g.urlSource = "the problem's link"
	}
	cl := upload.New(base, token)
	cl.Actor = s.Actor
	cl.MaxRetries = 0
	cl.FailFast = true
	cl.HTTP.Timeout = timeout
	g.debugf("POST %s/api/v1/problems/%s/release with a one-time token (%s…)", base, id, api.ReleaseTokenPrefix)
	r, err := api.New(cl).ReleaseProblem(ctx, id, reason)
	if err != nil {
		return releaseErr(id, token, err)
	}
	if asJSON {
		return printJSON(g.stdout, r)
	}
	if r.ProblemID == "" {
		r.ProblemID = id
	}
	line := fmt.Sprintf("problem %s: %s", r.ProblemID, r.State)
	if res := oneLine(deref(r.Resolution), 200); res != "" {
		line += " (" + res + ")"
	}
	fmt.Fprintln(g.stdout, line)
	if r.State != "fixed" {
		g.logf("the problem was not open: it stays %s (the one-time token is used up)", r.State)
	}
	return nil
}

// checkReleaseToken checks the shape of a one-time release token without ever echoing it.
func checkReleaseToken(token string) error {
	switch {
	case strings.HasPrefix(token, "<"):
		return usageErrorf("--token holds the prompt's placeholder: copy or share the fix prompt on the problem's page " +
			"to get it with a one-time token (lfo_…)")
	case !strings.HasPrefix(token, api.ReleaseTokenPrefix) || len(token) == len(api.ReleaseTokenPrefix):
		return usageErrorf("--token takes the one-time token (lfo_…) of the problem's fix prompt; " +
			"a personal token is used without --token (leuchtfeuer login, " + clientcfg.EnvToken + ")")
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= ' ' || token[i] >= 0x7f {
			return usageErrorf("--token contains spaces or other characters no one-time token has: copy it again")
		}
	}
	return nil
}

// releaseErr reports a failed release; the token never appears in the message.
func releaseErr(id, token string, err error) error {
	var ae *upload.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return authErrorf("problem %s: the one-time token is wrong, used or expired (create a new one on the problem page)", id)
	}
	err = &redactedError{err: fmt.Errorf("problem %s: %w", id, err), secret: token}
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return withHint(exitWith(ExitError, err), "check the link: the problem may be on another server, or the server is older than this CLI")
	}
	return exitWith(ExitError, err)
}

// redactedError hides a secret in the message of the error it wraps (errors.As still sees it).
type redactedError struct {
	err    error
	secret string
}

func (e *redactedError) Error() string {
	msg := e.err.Error()
	if e.secret != "" {
		msg = strings.ReplaceAll(msg, e.secret, "lfo_***")
	}
	return msg
}

func (e *redactedError) Unwrap() error { return e.err }

// problemURL is the link to an event's problem page: the event's url, joined to the server URL
// when the server sent only a path (it knows no public URL yet).
func problemURL(server, u string) string {
	if strings.HasPrefix(u, "/") && server != "" {
		return strings.TrimRight(server, "/") + u
	}
	return u
}
