package main

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
)

// whoamiResult is what whoami prints with --json (never the token).
type whoamiResult struct {
	URL       string `json:"url"`
	URLSource string `json:"url_source"`
	*api.WhoAmI
}

func newWhoamiCmd(g *globalOpts) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the server, the user and the token the CLI uses",
		Long: `whoami asks the server who is behind the token the CLI uses: the user
name, whether the user is an admin, the projects the user is a member of with their role
(viewer or maintainer), and the token's kind (personal or admin), name, scopes and expiry.
URL and token come from LEUCHTFEUER_URL and LEUCHTFEUER_TOKEN, else the config file that
leuchtfeuer login writes (the URL last from server: in .leuchtfeuer.yml).`,
		Example: `  leuchtfeuer whoami
  leuchtfeuer whoami --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, s, err := g.apiClient()
			if err != nil {
				return err
			}
			c.C.MaxRetries = 0
			who, err := c.WhoAmI(cmd.Context())
			if err != nil {
				return apiErr("whoami at "+s.URL, err)
			}
			if asJSON {
				return printJSON(g.stdout, whoamiResult{URL: s.URL, URLSource: s.URLSource, WhoAmI: who})
			}
			tw := newTable(g.stdout)
			fmt.Fprintf(tw, "Server\t%s (from %s)\n", s.URL, s.URLSource)
			if u := who.User; u != nil {
				name := u.Username
				if u.DisplayName != "" && u.DisplayName != u.Username {
					name += " (" + u.DisplayName + ")"
				}
				if u.IsAdmin {
					name += ", admin"
				}
				fmt.Fprintf(tw, "User\t%s\n", name)
				fmt.Fprintf(tw, "Projects\t%s\n", projectsLine(u))
			}
			token := fmt.Sprintf("%s %q, scopes %s", who.Kind, who.Name, orDash(strings.Join(who.Scopes, ", ")))
			if who.ExpiresAt != nil {
				token += ", expires " + shortTime(*who.ExpiresAt)
			}
			fmt.Fprintf(tw, "Token\t%s (from %s)\n", token, s.TokenSource)
			if s.Actor != "" {
				fmt.Fprintf(tw, "Actor\t%s (from %s)\n", s.Actor, s.ActorSource)
			}
			_ = tw.Flush()
			if who.User != nil && who.User.MustChangePassword {
				g.logf("! the password must be changed first: run leuchtfeuer login, or use the web UI")
			}
			return nil
		},
	}
	addJSONFlag(cmd, &asJSON)
	return cmd
}

// projectsLine lists a user's projects with their role: "shop (maintainer), api (viewer)".
func projectsLine(u *api.WhoAmIUser) string {
	parts := make([]string, 0, len(u.Memberships))
	for _, m := range u.Memberships {
		parts = append(parts, m.ProjectName+" ("+m.Role+")")
	}
	line := strings.Join(parts, ", ")
	switch {
	case u.IsAdmin && line == "":
		return "every project (admin)"
	case u.IsAdmin:
		return "every project (admin); member of " + line
	case line == "":
		return "none yet: an admin adds you to a project"
	}
	return line
}
