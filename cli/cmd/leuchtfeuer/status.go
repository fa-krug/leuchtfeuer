package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
)

// kpiOrder is the order KPIs are shown in.
var kpiOrder = []string{"security", "reliability", "maintainability", "coverage", "supply_chain"}

// statusConcurrency bounds the requests status sends at the same time (one or two per project).
const statusConcurrency = 8

// projectStatus is one line of `status`. In JSON a missing grade or gate is null.
type projectStatus struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Grades       map[string]*string `json:"grades"`
	LastGate     *string            `json:"last_gate"`
	LastGateAt   *string            `json:"last_gate_at"`
	LastGateRepo *string            `json:"last_gate_repository"`
	OpenProblems int                `json:"open_problems"`
	Repositories int                `json:"repositories"`
	// Waiting are the repositories whose default branch has no scan yet (their grades are missing).
	Waiting []waitingRepo `json:"waiting_repositories,omitempty"`
	// allWaiting: no repository of the project has a default-branch scan.
	allWaiting bool
	// notes are the failed lookups, printed with --verbose.
	notes []string
	// Detail (with --project): the open problems and the latest scans.
	Problems []api.Event       `json:"problems,omitempty"`
	Scans    []api.ScanSummary `json:"recent_scans,omitempty"`
}

// waitingRepo is a repository waiting for the first scan of its default branch.
type waitingRepo struct {
	Path          string `json:"path"`
	DefaultBranch string `json:"default_branch"`
}

func newStatusCmd(g *globalOpts) *cobra.Command {
	var (
		project         string
		asJSON, fullIDs bool
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show every project's grades, last gate and open problems",
		Long: `status lists every project with its KPI grades (security, reliability, maintainability,
coverage, supply chain), the verdict of its last quality gate and how many problems are open.
With --project it shows one project with its open problems (each with the link to its page in
the web UI) and latest scans.

A project whose repositories have no scan of their default branch yet shows "waiting" instead of
grades, and a note names the repositories still waiting: the next pipeline run on the default
branch fills the grades. Ids are shown with their first 8 characters (--full-ids: whole).

--json prints {"total", "items"} like findings and inbox; a grade or gate that does not exist yet
is null.`,
		Example: `  leuchtfeuer status
  leuchtfeuer status --project shop --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return status(cmd.Context(), g, project, asJSON, fullIDs)
		},
	}
	cmd.Flags().StringVarP(&project, "project", "p", "", "one project (name or id)")
	addIDFlag(cmd, &fullIDs)
	addJSONFlag(cmd, &asJSON)
	completeProjectFlag(g, cmd)
	return cmd
}

func status(ctx context.Context, g *globalOpts, project string, asJSON, fullIDs bool) error {
	c, settings, err := g.apiClient()
	if err != nil {
		return err
	}
	var projects []api.Project
	if project != "" {
		p, err := c.ResolveProject(ctx, project)
		if err != nil {
			return apiErr("project", err)
		}
		projects = []api.Project{*p}
	} else if projects, err = c.Projects(ctx); err != nil {
		return apiErr("list projects", err)
	}
	q := api.EventQuery{State: "open"}
	if project != "" {
		q.ProjectID = projects[0].ID
	}
	events, _, err := c.Events(ctx, q, 5000)
	if err != nil {
		return apiErr("list open problems", err)
	}
	open := map[string][]api.Event{}
	for _, e := range events {
		open[e.Project.ID] = append(open[e.Project.ID], e)
	}
	out, err := projectStatuses(ctx, c, projects, open, project != "")
	if err != nil {
		return exitWith(ExitError, err)
	}
	for _, st := range out {
		for _, n := range st.notes {
			g.debugf("%s", n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	if asJSON {
		return printJSON(g.stdout, map[string]any{"total": len(out), "items": out})
	}
	if len(out) == 0 {
		fmt.Fprintln(g.stdout, "No projects yet (leuchtfeuer init registers a repository).")
		return nil
	}
	tw := newTable(g.stdout)
	fmt.Fprintln(tw, "PROJECT\tSEC\tREL\tMAINT\tCOV\tSUPPLY\tLAST GATE\tOPEN")
	var waiting []string
	for _, st := range out {
		grades := make([]string, 0, len(kpiOrder))
		for _, k := range kpiOrder {
			grades = append(grades, orDash(deref(st.Grades[k])))
		}
		if st.allWaiting {
			grades = []string{"waiting", "", "", "", ""}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", st.Name, strings.Join(grades, "\t"), orDash(deref(st.LastGate)), st.OpenProblems)
		for _, w := range st.Waiting {
			line := fmt.Sprintf("  %s: %s@%s", st.Name, w.Path, w.DefaultBranch)
			if !st.allWaiting {
				line += " (the grades cover the other repositories)"
			}
			waiting = append(waiting, line)
		}
	}
	_ = tw.Flush()
	if len(waiting) > 0 {
		fmt.Fprintln(g.stdout, "\nWaiting for the first scan of the default branch (the next pipeline run there fills the grades):")
		fmt.Fprintln(g.stdout, strings.Join(waiting, "\n"))
	}
	if project == "" {
		return nil
	}
	st := out[0]
	if len(st.Problems) > 0 {
		fmt.Fprintln(g.stdout, "\nOpen problems:")
		for _, e := range st.Problems {
			fmt.Fprintf(g.stdout, "  %s  %-22s %s\n", showID(e.ID, fullIDs), e.Type, oneLine(e.Summary, 90))
			if u := problemURL(settings.URL, e.URL); u != "" {
				fmt.Fprintf(g.stdout, "            Open: %s\n", u)
			}
		}
		fmt.Fprintln(g.stdout, "  (leuchtfeuer prompt <id> prints the fix prompt)")
	}
	if len(st.Scans) > 0 {
		fmt.Fprintln(g.stdout, "\nRecent scans:")
		for _, s := range st.Scans {
			fmt.Fprintf(g.stdout, "  %s  %-8s %-30s %s  gate %s  +%d/-%d\n", shortTime(s.CreatedAt), short(s.CommitSHA),
				oneLine(deref(s.RepositoryPath)+"@"+s.Branch, 30), s.Status, s.GateStatus, s.NewCount, s.FixedCount)
		}
	}
	return nil
}

// projectStatuses builds every project's line, in the order of projects. The per-project and
// per-repository lookups run concurrently, at most statusConcurrency requests at a time; a failed
// lookup only leaves a note. The error is the context's when it ends first.
func projectStatuses(ctx context.Context, c *api.Client, projects []api.Project, open map[string][]api.Event, detail bool) ([]projectStatus, error) {
	lim := make(limiter, statusConcurrency)
	out := make([]projectStatus, len(projects))
	var wg sync.WaitGroup
	for i := range projects {
		wg.Go(func() { out[i] = oneProjectStatus(ctx, c, lim, &projects[i], open, detail) })
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func oneProjectStatus(ctx context.Context, c *api.Client, lim limiter, p *api.Project, open map[string][]api.Event, detail bool) projectStatus {
	st := projectStatus{
		ID: p.ID, Name: p.Name, Grades: map[string]*string{}, LastGate: p.LastGateStatus,
		LastGateAt: p.LastGateAt, LastGateRepo: p.LastGateRepositoryPath,
		OpenProblems: len(open[p.ID]), Repositories: p.RepositoryCount,
	}
	for _, k := range kpiOrder {
		st.Grades[k] = nil
	}
	for k, v := range p.KPIs {
		st.Grades[k] = v.Grade
	}
	var kpis *api.ProjectKPIs
	if p.RepositoryCount > 0 || detail {
		err := lim.do(ctx, func() error {
			var err error
			kpis, err = c.ProjectKPIs(ctx, p.ID)
			return err
		})
		if err != nil {
			st.notes = append(st.notes, fmt.Sprintf("KPIs of %s: %v", p.Name, err))
			kpis = nil
		}
	}
	var known int
	st.Waiting, known, st.notes = waitingRepos(ctx, c, lim, p, kpis, st.notes)
	st.allWaiting = len(st.Waiting) > 0 && len(st.Waiting) == known
	if detail {
		st.Problems = open[p.ID]
		if kpis != nil {
			st.Scans = kpis.RecentScans
		}
	}
	return st
}

// limiter bounds how many requests run at the same time. A slot is held only for one request,
// never while waiting for another, so nested lookups cannot deadlock.
type limiter chan struct{}

// do runs fn in a slot, or returns the context's error when it ends while waiting for one.
func (l limiter) do(ctx context.Context, fn func() error) error {
	select {
	case l <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-l }()
	return fn()
}

// waitingRepos lists the project's repositories without a scan of their default branch, and how
// many repositories it looked at. The project's KPIs say it per repository
// (default_branch_scanned); from a server without that list it asks each repository's last scan,
// and the latest scan of its default branch when the last scan was on another branch (those
// lookups run concurrently). A failed lookup counts as scanned (status still shows the grades the
// server has) and adds a note.
func waitingRepos(ctx context.Context, c *api.Client, lim limiter, p *api.Project, kpis *api.ProjectKPIs, notes []string) ([]waitingRepo, int, []string) {
	var out []waitingRepo
	if kpis != nil && kpis.Repositories != nil {
		for _, r := range *kpis.Repositories {
			if !r.DefaultBranchScanned {
				out = append(out, waitingRepo{Path: r.Path, DefaultBranch: r.DefaultBranch})
			}
		}
		return out, len(*kpis.Repositories), notes
	}
	if p.RepositoryCount == 0 {
		return nil, 0, notes
	}
	var repos []api.Repository
	err := lim.do(ctx, func() error {
		var err error
		repos, err = c.Repositories(ctx, p.ID)
		return err
	})
	if err != nil {
		return nil, 0, append(notes, fmt.Sprintf("repositories of %s: %v", p.Name, err))
	}
	waiting := make([]bool, len(repos))
	repoNotes := make([]string, len(repos))
	var wg sync.WaitGroup
	for i := range repos {
		r := &repos[i]
		switch {
		case r.LastScan != nil && r.LastScan.IsDefault:
			continue
		case r.LastScan == nil:
			waiting[i] = true
			continue
		}
		wg.Go(func() {
			var scan *api.ScanSummary
			err := lim.do(ctx, func() error {
				var err error
				scan, err = c.LatestScan(ctx, r.ID, r.DefaultBranch)
				return err
			})
			if err != nil {
				repoNotes[i] = fmt.Sprintf("latest scan of %s@%s: %v", r.Path, r.DefaultBranch, err)
				return
			}
			waiting[i] = scan == nil
		})
	}
	wg.Wait()
	for i, r := range repos {
		if repoNotes[i] != "" {
			notes = append(notes, repoNotes[i])
		}
		if waiting[i] {
			out = append(out, waitingRepo{Path: r.Path, DefaultBranch: r.DefaultBranch})
		}
	}
	return out, len(repos), notes
}

// shortTime cuts an RFC 3339 time to minutes.
func shortTime(t string) string {
	if len(t) >= 16 {
		return strings.Replace(t[:16], "T", " ", 1)
	}
	return t
}
