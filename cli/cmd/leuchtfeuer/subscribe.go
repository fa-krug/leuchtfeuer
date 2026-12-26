package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// EnvWebhookSecret may carry the webhook secret instead of --secret (keeps it out of the process list).
const EnvWebhookSecret = "LEUCHTFEUER_WEBHOOK_SECRET"

func newSubscribeCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:   "subscribe",
		Short: "Send events to a webhook or an email address",
		Long: `subscribe manages notifications. Each event carries a summary, details, the fix prompt, a short
handoff and the link to the problem's page in the web UI (url). A subscription belongs to one
project (--project) or, without it, to every project (admin scope). --events limits it to some
event types; without it every type is sent.`,
		Example: `  leuchtfeuer subscribe email team@example.com --project shop --events gate_failed,cve_new
  leuchtfeuer subscribe list
  leuchtfeuer subscribe delete 5f3c2a1b`,
	})
	cmd.AddCommand(newSubscribeWebhookCmd(g), newSubscribeEmailCmd(g), newSubscribeListCmd(g), newSubscribeDeleteCmd(g))
	return cmd
}

type subscribeCommon struct {
	project, name string
	events        []string
	asJSON        bool
}

func (s *subscribeCommon) flags(g *globalOpts, cmd *cobra.Command) {
	cmd.Flags().StringVarP(&s.project, "project", "p", "", "project (name or id); default: every project")
	cmd.Flags().StringVar(&s.name, "name", "", "a name to recognize it")
	cmd.Flags().StringSliceVar(&s.events, "events", nil, "event types (comma-separated; default: all): "+strings.Join(eventTypes, ", "))
	addJSONFlag(cmd, &s.asJSON)
	completeProjectFlag(g, cmd)
	completeListFlag(cmd, "events", eventTypes)
}

func (s *subscribeCommon) create(ctx context.Context, g *globalOpts, in *api.SubscriptionIn) error {
	var err error
	if in.EventTypes, err = checkEventTypes(splitList(s.events)); err != nil {
		return err
	}
	if in.EventTypes == nil {
		in.EventTypes = []string{}
	}
	in.Name = s.name
	c, _, err := g.apiClient()
	if err != nil {
		return err
	}
	if s.project != "" {
		p, err := c.ResolveProject(ctx, s.project)
		if err != nil {
			return apiErr("project", err)
		}
		in.ProjectID = &p.ID
	}
	sub, err := c.CreateSubscription(ctx, in)
	var ae *upload.APIError
	if errors.As(err, &ae) && ae.Code == "email_required" {
		return withHint(apiErr("create subscription", err), "your user has no e-mail address: set one on your account page in the web UI, or give an address instead of --me")
	}
	if err != nil {
		return apiErr("create subscription", err)
	}
	if s.asJSON {
		return printJSON(g.stdout, sub)
	}
	fmt.Fprintf(g.stdout, "Created subscription %s (%s → %s, events: %s)\n", sub.ID, sub.Kind, subTarget(sub), orDash(strings.Join(sub.EventTypes, ",")))
	return nil
}

func newSubscribeWebhookCmd(g *globalOpts) *cobra.Command {
	var (
		common              subscribeCommon
		target, format, ref string
		secret              string
		headers             []string
	)
	cmd := &cobra.Command{
		Use:   "webhook",
		Short: "Send events to a webhook",
		Long: `webhook sends every event as an HTTP POST to --url. Formats:

  json             the event as JSON (default; what Home Assistant's webhook trigger reads),
                   signed with --secret in X-Leuchtfeuer-Signature (HMAC-SHA256)
  github-dispatch  a repository_dispatch body (--url https://api.github.com/repos/<owner>/<repo>/dispatches,
                   --header "Authorization=Bearer <token>")
  gitlab-trigger   a pipeline trigger with the event as variables (--secret is the trigger token,
                   --ref the branch)

--secret - reads the secret from stdin; ` + EnvWebhookSecret + ` works too. Secret and header values are
write-only: the server never shows them again.`,
		Example: `  leuchtfeuer subscribe webhook --url http://homeassistant.local:8123/api/webhook/leuchtfeuer --events bug,gate_failed
  leuchtfeuer subscribe webhook --project shop --url https://api.github.com/repos/acme/shop/dispatches \
      --format github-dispatch --header "Authorization=Bearer $GH_TOKEN"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := url.Parse(target)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return exitWith(ExitError, fmt.Errorf("--url %q: want an http(s) URL", target))
			}
			formats, err := checkEnum("--format", []string{format}, webhookFormats)
			if err != nil {
				return err
			}
			format = formats[0]
			if ref != "" && format != "gitlab-trigger" {
				return exitWith(ExitError, errors.New("--ref goes with --format gitlab-trigger"))
			}
			in := &api.SubscriptionIn{Kind: "webhook", URL: &target, Format: format}
			if ref != "" {
				in.Ref = &ref
			}
			sec, err := readSecret(secret, cmd.InOrStdin())
			if err != nil {
				return exitWith(ExitError, err)
			}
			if sec != "" {
				in.Secret = &sec
			}
			if format == "gitlab-trigger" && sec == "" {
				return exitWith(ExitError, errors.New("--format gitlab-trigger needs --secret (the pipeline trigger token)"))
			}
			if in.Headers, err = parseHeaders(headers); err != nil {
				return exitWith(ExitError, err)
			}
			return common.create(cmd.Context(), g, in)
		},
	}
	cmd.Flags().StringVar(&target, "url", "", "the webhook URL")
	cmd.Flags().StringVar(&format, "format", "json", "json, github-dispatch or gitlab-trigger")
	completeListFlag(cmd, "format", webhookFormats)
	cmd.Flags().StringVar(&secret, "secret", "", "HMAC key (json, github-dispatch) or trigger token (gitlab-trigger); - reads stdin")
	cmd.Flags().StringArrayVar(&headers, "header", nil, "custom header K=V (repeatable), e.g. Authorization=Bearer …")
	cmd.Flags().StringVar(&ref, "ref", "", "gitlab-trigger: the branch the pipeline runs on")
	_ = cmd.MarkFlagRequired("url")
	common.flags(g, cmd)
	return cmd
}

// readSecret resolves --secret: "-" reads one line from stdin, "" falls back to the environment.
func readSecret(flag string, stdin io.Reader) (string, error) {
	switch flag {
	case "-":
		line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read the secret from stdin: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return "", errors.New("--secret -: stdin was empty")
		}
		return line, nil
	case "":
		return os.Getenv(EnvWebhookSecret), nil
	}
	return flag, nil
}

// parseHeaders reads K=V pairs (also "K: V").
func parseHeaders(in []string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := map[string]string{}
	for _, h := range in {
		k, v, ok := strings.Cut(h, "=")
		if !ok {
			k, v, ok = strings.Cut(h, ":")
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || strings.ContainsAny(k, " \t\r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("--header %q: want Name=value", redactHeader(h))
		}
		out[k] = v
	}
	return out, nil
}

// redactHeader keeps a header's name for an error message, never its value.
func redactHeader(h string) string {
	if i := strings.IndexAny(h, "=:"); i >= 0 {
		return h[:i] + "=…"
	}
	if len(h) > 20 {
		return h[:20] + "…"
	}
	return h
}

func newSubscribeEmailCmd(g *globalOpts) *cobra.Command {
	var (
		common subscribeCommon
		to     string
		me     bool
	)
	cmd := &cobra.Command{
		Use:   "email [<address>]",
		Short: "Send events to an email address (or your own, --me)",
		Long: `email sends events by mail: to the address given (as argument or --to), or with --me to your own
address, the one of your user (a personal subscription: any member of a project may create one for
it; it follows your address when it changes).`,
		Example: `  leuchtfeuer subscribe email team@example.com --project shop --events gate_failed,cve_new
  leuchtfeuer subscribe email --me --project shop`,
		Args: func(c *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usageErrorf("email takes one address, got %d: %s", len(args), useLine(c))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if me && cmd.Flags().Changed("to") {
				return usageErrorf("--me and --to exclude each other: give one of them")
			}
			addr := strings.TrimSpace(to)
			if len(args) == 1 {
				if addr != "" {
					return usageErrorf("give the address once: as argument or with --to")
				}
				addr = strings.TrimSpace(args[0])
			}
			switch {
			case me && addr != "":
				return usageErrorf("--me sends to your own address: give no other address with it")
			case me:
				return common.create(cmd.Context(), g, &api.SubscriptionIn{Kind: "email", Personal: true})
			case addr == "":
				return usageErrorf("email needs an address: %s, or --me for your own", useLine(cmd))
			case !strings.Contains(addr, "@") || strings.ContainsAny(addr, " \r\n"):
				return usageErrorf("%q is not an email address", addr)
			}
			return common.create(cmd.Context(), g, &api.SubscriptionIn{Kind: "email", Email: &addr})
		},
	}
	cmd.Flags().StringVar(&to, "to", "", "the address (instead of the argument)")
	cmd.Flags().BoolVar(&me, "me", false, "send to your own e-mail address (a personal subscription)")
	common.flags(g, cmd)
	return cmd
}

func newSubscribeListCmd(g *globalOpts) *cobra.Command {
	var (
		project         string
		asJSON, fullIDs bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the subscriptions",
		Long: `list shows the subscriptions you may see (one project's with --project). Ids are shown with their
first 8 characters (--full-ids: whole); subscribe delete accepts them, or any unique prefix of at
least 6 characters. --json always has the full ids.`,
		Example: `  leuchtfeuer subscribe list
  leuchtfeuer subscribe list --project shop --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			pid := ""
			if project != "" {
				p, err := c.ResolveProject(cmd.Context(), project)
				if err != nil {
					return apiErr("project", err)
				}
				pid = p.ID
			}
			subs, err := c.Subscriptions(cmd.Context(), pid)
			if err != nil {
				return apiErr("list subscriptions", err)
			}
			if asJSON {
				return printJSON(g.stdout, subs)
			}
			tw := newTable(g.stdout)
			fmt.Fprintln(tw, "ID\tKIND\tTARGET\tFORMAT\tPROJECT\tEVENTS\tOWNER\tENABLED")
			for _, s := range subs {
				project := "-"
				if s.ProjectID != nil {
					project = showID(*s.ProjectID, fullIDs)
				}
				kind, owner := s.Kind, "-"
				if s.Personal {
					kind, owner = s.Kind+" (personal)", orDash(deref(s.Owner))
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%v\n", showID(s.ID, fullIDs), kind, oneLine(subTarget(&s), 60), orDash(deref(s.Format)),
					project, orDash(strings.Join(s.EventTypes, ",")), owner, s.Enabled)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVarP(&project, "project", "p", "", "only this project's (name or id)")
	addIDFlag(cmd, &fullIDs)
	addJSONFlag(cmd, &asJSON)
	completeProjectFlag(g, cmd)
	return cmd
}

func newSubscribeDeleteCmd(g *globalOpts) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "delete <subscription-id>",
		Short: "Delete a subscription",
		Long: `delete removes a subscription: no more events go there. The id may be shortened to a unique
prefix of at least 6 characters, as subscribe list shows it.`,
		Example: `  leuchtfeuer subscribe delete 5f3c2a1b`,
		Args:    exactArgs("a subscription id", "leuchtfeuer subscribe list lists them"),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			id, err := c.ResolveSubscriptionID(cmd.Context(), args[0])
			if err != nil {
				return idErr("subscription "+args[0], err)
			}
			if err := c.DeleteSubscription(cmd.Context(), id); err != nil {
				return apiErr("delete subscription", err)
			}
			if asJSON {
				return printJSON(g.stdout, map[string]any{"deleted": id})
			}
			fmt.Fprintf(g.stdout, "Deleted %s\n", id)
			return nil
		},
	}
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func subTarget(s *api.Subscription) string {
	if s.Kind == "email" {
		return deref(s.Email)
	}
	return redactURL(deref(s.URL))
}

// redactURL hides a URL's user info and query (they may hold tokens).
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.User != nil {
		u.User = url.User("…")
	}
	if u.RawQuery != "" {
		u.RawQuery = "…"
	}
	return u.String()
}
