package main

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
)

func newProjectCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:   "project",
		Short: "List, show and create projects; set their log service names",
		Example: `  leuchtfeuer project list
  leuchtfeuer project show shop
  leuchtfeuer project create shop --owner team-web`,
	})
	cmd.AddCommand(newProjectListCmd(g), newProjectShowCmd(g), newProjectCreateCmd(g), newProjectServicesCmd(g))
	return cmd
}

func newProjectListCmd(g *globalOpts) *cobra.Command {
	var asJSON, fullIDs bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the projects",
		Long: `list shows the projects you may see with their repositories, last gate and log service names.
Ids are shown with their first 8 characters (--full-ids: whole); --json always has the full ids.`,
		Example: `  leuchtfeuer project list
  leuchtfeuer project list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			ps, err := c.Projects(cmd.Context())
			if err != nil {
				return apiErr("list projects", err)
			}
			sort.SliceStable(ps, func(i, j int) bool { return strings.ToLower(ps[i].Name) < strings.ToLower(ps[j].Name) })
			if asJSON {
				return printJSON(g.stdout, ps)
			}
			tw := newTable(g.stdout)
			fmt.Fprintln(tw, "ID\tNAME\tREPOS\tLAST GATE\tSERVICES")
			for _, p := range ps {
				fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", showID(p.ID, fullIDs), p.Name, p.RepositoryCount, orDash(deref(p.LastGateStatus)), orDash(strings.Join(p.Services, ",")))
			}
			return tw.Flush()
		},
	}
	addIDFlag(cmd, &fullIDs)
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func newProjectShowCmd(g *globalOpts) *cobra.Command {
	var asJSON, fullIDs bool
	cmd := &cobra.Command{
		Use:   "show <project>",
		Short: "Show a project (name or id) with its repositories",
		Long: `show prints a project with its grades, last gate, log service names and repositories. Ids are
shown with their first 8 characters (--full-ids: whole); --json always has the full ids.`,
		Example: `  leuchtfeuer project show shop
  leuchtfeuer project show shop --json`,
		Args:              exactArgs("a project (name or id)", "leuchtfeuer project list lists them"),
		ValidArgsFunction: completeProjectArg(g),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			p, err := c.ResolveProject(cmd.Context(), args[0])
			if err != nil {
				return apiErr("project", err)
			}
			repos, err := c.Repositories(cmd.Context(), p.ID)
			if err != nil {
				return apiErr("list repositories", err)
			}
			if asJSON {
				return printJSON(g.stdout, map[string]any{"project": p, "repositories": repos})
			}
			w := g.stdout
			fmt.Fprintf(w, "%s (%s)\n", p.Name, showID(p.ID, fullIDs))
			if p.Owner != "" {
				fmt.Fprintf(w, "Owner:     %s\n", p.Owner)
			}
			if p.Description != "" {
				fmt.Fprintf(w, "About:     %s\n", oneLine(p.Description, 100))
			}
			fmt.Fprintf(w, "Services:  %s\n", orDash(strings.Join(p.Services, ", ")))
			fmt.Fprintf(w, "Last gate: %s %s %s\n", orDash(deref(p.LastGateStatus)), deref(p.LastGateRepositoryPath), shortTime(deref(p.LastGateAt)))
			var grades []string
			for _, k := range kpiOrder {
				if v, ok := p.KPIs[k]; ok {
					grades = append(grades, k+" "+orDash(deref(v.Grade)))
				}
			}
			fmt.Fprintf(w, "Grades:    %s\n", orDash(strings.Join(grades, " · ")))
			if len(repos) > 0 {
				fmt.Fprintln(w, "\nRepositories:")
				tw := newTable(w)
				fmt.Fprintln(tw, "  ID\tPATH\tPROVIDER\tDEFAULT\tLAST SCAN")
				for _, r := range repos {
					last := "-"
					if r.LastScan != nil {
						last = shortTime(r.LastScan.CreatedAt) + " gate " + r.LastScan.GateStatus
					}
					fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", showID(r.ID, fullIDs), r.Path, r.Provider, r.DefaultBranch, last)
				}
				_ = tw.Flush()
			}
			return nil
		},
	}
	addIDFlag(cmd, &fullIDs)
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func newProjectCreateCmd(g *globalOpts) *cobra.Command {
	var (
		in       api.ProjectIn
		services []string
		asJSON   bool
	)
	cmd := &cobra.Command{
		Use:     "create <name>",
		Short:   "Create a project",
		Example: `  leuchtfeuer project create shop --owner team-web --services shop/web,shop/api`,
		Args:    exactArgs("a project name", ""),
		RunE: func(cmd *cobra.Command, args []string) error {
			in.Name = strings.TrimSpace(args[0])
			if in.Name == "" {
				return exitWith(ExitError, errors.New("the name is empty"))
			}
			in.Services = splitList(services)
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			p, err := c.CreateProject(cmd.Context(), &in)
			if err != nil {
				return apiErr("create project", err)
			}
			if asJSON {
				return printJSON(g.stdout, p)
			}
			fmt.Fprintf(g.stdout, "Created project %s (%s)\n", p.Name, p.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&in.Owner, "owner", "", "owning team or person")
	cmd.Flags().StringVar(&in.Description, "description", "", "what it is")
	cmd.Flags().StringSliceVar(&services, "services", nil, "OpenTelemetry service.name values of its running applications (comma-separated; <prefix>/* matches every service of a compose project)")
	addJSONFlag(cmd, &asJSON)
	return cmd
}

func newProjectServicesCmd(g *globalOpts) *cobra.Command {
	var (
		set, add, remove []string
		clear, asJSON    bool
	)
	cmd := &cobra.Command{
		Use:   "services <project>",
		Short: "Show or change the log service names that map OTLP logs to the project",
		Long: `services shows the OpenTelemetry service.name values whose error logs belong to the project
(exact, or <prefix>/* for every service of a compose project, as leuchtfeuer logs arcane sends
<compose project>/<service>). --set replaces them, --add and --remove change them, --clear removes
all.`,
		Example: `  leuchtfeuer project services shop
  leuchtfeuer project services shop --add 'shop/*'`,
		Args:              exactArgs("a project (name or id)", "leuchtfeuer project list lists them"),
		ValidArgsFunction: completeProjectArg(g),
		RunE: func(cmd *cobra.Command, args []string) error {
			if clear && cmd.Flags().Changed("set") {
				return usageErrorf("--set and --clear exclude each other: give one of them")
			}
			c, _, err := g.apiClient()
			if err != nil {
				return err
			}
			p, err := c.ResolveProject(cmd.Context(), args[0])
			if err != nil {
				return apiErr("project", err)
			}
			change := cmd.Flags().Changed("set") || len(add) > 0 || len(remove) > 0 || clear
			if change {
				next := slices.Clone(p.Services)
				if cmd.Flags().Changed("set") {
					next = splitList(set)
				}
				if clear {
					next = []string{}
				}
				for _, s := range splitList(add) {
					if !contains(next, s) {
						next = append(next, s)
					}
				}
				next = slices.DeleteFunc(next, func(s string) bool { return contains(splitList(remove), s) })
				if next == nil {
					next = []string{}
				}
				if p, err = c.UpdateProject(cmd.Context(), p.ID, &api.ProjectUpdate{Services: &next}); err != nil {
					return apiErr("update project", err)
				}
			}
			if asJSON {
				return printJSON(g.stdout, map[string]any{"project": p.Name, "id": p.ID, "services": p.Services})
			}
			if len(p.Services) == 0 {
				fmt.Fprintf(g.stdout, "%s: no services\n", p.Name)
				return nil
			}
			fmt.Fprintf(g.stdout, "%s: %s\n", p.Name, strings.Join(p.Services, ", "))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&set, "set", nil, "replace the services (comma-separated)")
	cmd.Flags().StringSliceVar(&add, "add", nil, "add services")
	cmd.Flags().StringSliceVar(&remove, "remove", nil, "remove services")
	cmd.Flags().BoolVar(&clear, "clear", false, "remove every service")
	addJSONFlag(cmd, &asJSON)
	return cmd
}
