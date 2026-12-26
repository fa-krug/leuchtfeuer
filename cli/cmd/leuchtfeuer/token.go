package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

func newTokenCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:   "token",
		Short: "Create, list and revoke tokens (admin scope)",
		Long: `token manages the server's tokens (needs a token with the admin scope):

  personal (lfp_…)  people, agents and scripts; scopes read, write (includes read), admin
  ingest (lfi_…)    OTLP log ingest only (leuchtfeuer logs arcane, OpenTelemetry exporters)
  ci (lfci_…)       one repository's pipeline: upload scans, read the gate (leuchtfeuer init creates it)

A token's value is shown only once, when it is created.`,
		Example: `  leuchtfeuer token create --name claude --scope write
  leuchtfeuer token list
  leuchtfeuer token revoke 9c1d2e3f`,
	})
	cmd.AddCommand(newTokenCreateCmd(g), newTokenListCmd(g), newTokenRevokeCmd(g))
	return cmd
}

func newTokenCreateCmd(g *globalOpts) *cobra.Command {
	var (
		name, kind, repo, expires, user string
		scopes                          []string
		asJSON                          bool
	)
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a token and print its value (shown only now)",
		Long: `create makes a token and prints its value, the only time it is shown. A personal token acts as
its user, by default you; --user creates one for another user (admin only). --scope narrows what
it may do: read, write (includes read) or admin. An ingest token only sends logs; a CI token
belongs to one repository (--repo; leuchtfeuer init creates it for you).`,
		Example: `  leuchtfeuer token create --name ops --scope admin
  leuchtfeuer token create --name claude --scope write
  leuchtfeuer token create --name jane-laptop --user jane --scope write
  leuchtfeuer token create --kind ingest --name pi-logs
  leuchtfeuer token create --kind ci --repo group/shop-api --name "GitLab CI"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name = strings.TrimSpace(name)
			if name == "" {
				return exitWith(ExitError, errors.New("--name is required: it is recorded with every change the token makes"))
			}
			var exp *string
			if expires != "" {
				day, err := time.Parse(time.DateOnly, expires)
				if err != nil {
					return exitWith(ExitError, fmt.Errorf("--expires %q: want YYYY-MM-DD", expires))
				}
				s := day.Add(24*time.Hour - time.Second).Format(time.RFC3339)
				exp = &s
			}
			sc, err := checkEnum("scope", splitList(scopes), tokenScopes)
			if err != nil {
				return err
			}
			kinds, err := checkEnum("--kind", []string{kind}, tokenKinds)
			if err != nil {
				return err
			}
			kind = kinds[0]
			if user != "" && kind != "personal" {
				return usageErrorf("--user goes with personal tokens; %s tokens belong to no user", kind)
			}
			switch kind {
			case "personal":
				if len(sc) == 0 {
					sc = []string{"read"}
				}
			case "ingest", "ci":
				if cmd.Flags().Changed("scope") {
					return exitWith(ExitError, fmt.Errorf("--scope applies to personal tokens; %s tokens have fixed rights", kind))
				}
			}
			if (kind == "ci") != (repo != "") {
				return exitWith(ExitError, errors.New("--repo goes with --kind ci (and a ci token needs it)"))
			}
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			var t *api.Token
			if kind == "ci" {
				r, err := c.ResolveRepository(cmd.Context(), nil, repo)
				if err != nil {
					return apiErr("repository", err)
				}
				t, err = c.CreateCIToken(cmd.Context(), r.ID, &api.CITokenIn{Name: name, ExpiresAt: exp})
				if err != nil {
					return apiErr("create token", err)
				}
			} else {
				in := &api.TokenIn{Name: name, Kind: kind, Scopes: sc, ExpiresAt: exp}
				if user != "" {
					u, err := c.ResolveUser(cmd.Context(), user)
					if err != nil {
						return userErr(err)
					}
					in.UserID = &u.ID
				}
				t, err = c.CreateToken(cmd.Context(), in)
				if err != nil {
					return apiErr("create token", err)
				}
			}
			if asJSON {
				return printJSON(g.stdout, t)
			}
			fmt.Fprintln(g.stdout, t.Value)
			owner := ""
			if u := deref(t.Username); u != "" {
				owner = " for " + u
			}
			g.logf("Created %s token %q%s (%s, id %s). The value above is shown only now: store it.", t.Kind, t.Name, owner, orDash(strings.Join(t.Scopes, ",")), t.ID)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&name, "name", "", "name (recorded with every change the token makes)")
	f.StringSliceVar(&scopes, "scope", nil, "personal tokens: read, write or admin (default read)")
	f.StringVar(&kind, "kind", "personal", "personal, ingest or ci")
	f.StringVarP(&repo, "repo", "r", "", "ci tokens: the repository (path or id)")
	f.StringVar(&user, "user", "", "personal tokens: the user it acts as (user name; default: you; admin only)")
	f.StringVar(&expires, "expires", "", "last day it is valid (YYYY-MM-DD; default: no expiry)")
	addJSONFlag(cmd, &asJSON)
	completeListFlag(cmd, "kind", tokenKinds)
	completeListFlag(cmd, "scope", tokenScopes)
	return cmd
}

// userErr explains a failed user lookup: listing users needs an admin.
func userErr(err error) error {
	var ae *upload.APIError
	if errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Code == "admin_required") {
		return exitWith(ExitError, fmt.Errorf("--user: only an admin may create a token for another user (%w)", err))
	}
	return apiErr("--user", err)
}

func newTokenListCmd(g *globalOpts) *cobra.Command {
	var (
		kind                 string
		all, asJSON, fullIDs bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the tokens (never their values)",
		Long: `list shows every token of the server (admin scope), never their values. Ids are shown with their
first 8 characters (--full-ids: whole); token revoke accepts them, or any unique prefix of at least
6 characters. --json always has the full ids.`,
		Example: `  leuchtfeuer token list
  leuchtfeuer token list --kind ci --all`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if kind != "" {
				kinds, err := checkEnum("--kind", []string{kind}, tokenKinds)
				if err != nil {
					return err
				}
				kind = kinds[0]
			}
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			ts, err := c.Tokens(cmd.Context(), kind, all)
			if err != nil {
				return apiErr("list tokens", err)
			}
			if asJSON {
				return printJSON(g.stdout, ts)
			}
			tw := newTable(g.stdout)
			fmt.Fprintln(tw, "ID\tKIND\tNAME\tUSER\tPREFIX\tSCOPES\tLAST USED\tEXPIRES\tREVOKED")
			for _, t := range ts {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", showID(t.ID, fullIDs), t.Kind, t.Name, orDash(deref(t.Username)), t.Prefix, orDash(strings.Join(t.Scopes, ",")),
					orDash(shortTime(deref(t.LastUsedAt))), orDash(shortTime(deref(t.ExpiresAt))), orDash(shortTime(deref(t.RevokedAt))))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "", "only personal, ingest or ci tokens")
	cmd.Flags().BoolVar(&all, "all", false, "include revoked tokens")
	addIDFlag(cmd, &fullIDs)
	addJSONFlag(cmd, &asJSON)
	completeListFlag(cmd, "kind", tokenKinds)
	return cmd
}

func newTokenRevokeCmd(g *globalOpts) *cobra.Command {
	var (
		ci, asJSON bool
		repo       string
	)
	cmd := &cobra.Command{
		Use:   "revoke <token-id>",
		Short: "Revoke a token (it stops working at once)",
		Long: `revoke ends a token of any kind: requests with it fail from now on. The id may be shortened to a
unique prefix of at least 6 characters, as token list shows it; personal, ingest and CI tokens
are all searched (--ci only looks among CI tokens). Listing every token needs the admin scope:
a maintainer revokes a CI token of their repository with --repo (it implies --ci), or with the
full token id.`,
		Example: `  leuchtfeuer token revoke 9c1d2e3f
  leuchtfeuer token revoke 4a7b8c --ci
  leuchtfeuer token revoke 4a7b8c --repo group/shop-api`,
		Args: exactArgs("a token id", "leuchtfeuer token list lists them"),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			var t *api.Token
			if repo != "" {
				r, err := c.ResolveRepository(cmd.Context(), nil, repo)
				if err != nil {
					return apiErr("repository", err)
				}
				if t, err = c.ResolveCIToken(cmd.Context(), r.ID, args[0]); err != nil {
					return idErr("token "+args[0], err)
				}
			} else if t, err = c.ResolveToken(cmd.Context(), args[0], ci); err != nil {
				var ae *upload.APIError
				if errors.As(err, &ae) && ae.Code == "admin_required" {
					return withHint(exitWith(ExitError, fmt.Errorf("token %s: %w", args[0], err)),
						"listing every token needs the admin scope: pass the full token id, or --repo <repository>")
				}
				return idErr("token "+args[0], err)
			}
			if err := c.RevokeToken(cmd.Context(), t.ID, t.Kind == "ci"); err != nil {
				return apiErr("revoke token", err)
			}
			if asJSON {
				return printJSON(g.stdout, map[string]any{"revoked": t.ID})
			}
			what := t.ID
			if t.Name != "" {
				what = fmt.Sprintf("%s token %q (%s)", t.Kind, t.Name, t.ID)
			}
			fmt.Fprintf(g.stdout, "Revoked %s\n", what)
			return nil
		},
	}
	cmd.Flags().BoolVar(&ci, "ci", false, "look only among the repositories' CI tokens")
	cmd.Flags().StringVarP(&repo, "repo", "r", "", "look among this repository's CI tokens (path or id; implies --ci, no admin scope needed)")
	addJSONFlag(cmd, &asJSON)
	return cmd
}
