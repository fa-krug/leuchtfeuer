package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
)

type findingsOpts struct {
	project, repo, branch string
	newOnly               bool
	states, severities    []string
	kpis, tools           []string
	limit                 int
	asJSON, fullIDs       bool
}

func newFindingsCmd(g *globalOpts) *cobra.Command {
	o := &findingsOpts{}
	cmd := &cobra.Command{
		Use:   "findings",
		Short: "List findings (open ones by default)",
		Long: `findings lists the findings of every project, one project (--project) or one repository
(--repo, a path or id). --branch shows the findings of the latest scan of that branch (needs a
repository). --new shows only findings new in their latest scan. --state filters by state (open,
confirmed, false_positive, accepted_risk, wont_fix, fixed, branch_closed); default open,confirmed.
--severity, --kpi and --tool filter further; unknown values are refused (a tool outside the tool
catalog only warns: imported SARIF keeps its own tool names).

Ids are shown with their first 8 characters (--full-ids: whole); triage accepts them, or any unique
prefix of at least 6 characters. --json always has the full ids.`,
		Example: `  leuchtfeuer findings --project shop --severity critical,high
  leuchtfeuer findings --repo group/shop-api --branch feature/login --new --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := o.validate(g); err != nil {
				return err
			}
			return findings(cmd.Context(), g, o)
		},
	}
	f := cmd.Flags()
	f.StringVarP(&o.project, "project", "p", "", "project (name or id)")
	f.StringVarP(&o.repo, "repo", "r", "", "repository (path or id)")
	f.StringVarP(&o.branch, "branch", "b", "", "findings of the latest scan of this branch (needs --repo, or a project with one repository)")
	f.BoolVar(&o.newOnly, "new", false, "only findings new in their latest scan")
	f.StringSliceVar(&o.states, "state", []string{"open", "confirmed"}, "states (comma-separated): "+strings.Join(findingStates, ","))
	f.StringSliceVar(&o.severities, "severity", nil, "severities: "+strings.Join(severities, ","))
	f.StringSliceVar(&o.kpis, "kpi", nil, "KPIs: "+strings.Join(kpiOrder, ","))
	f.StringSliceVar(&o.tools, "tool", nil, "tools (catalog ids)")
	f.IntVar(&o.limit, "limit", 100, "at most this many findings (up to 1000)")
	addIDFlag(cmd, &o.fullIDs)
	addJSONFlag(cmd, &o.asJSON)
	completeProjectFlag(g, cmd)
	completeListFlag(cmd, "state", findingStates)
	completeListFlag(cmd, "severity", severities)
	completeListFlag(cmd, "kpi", kpiOrder)
	completeListFlag(cmd, "tool", catalog.Default().IDs())
	return cmd
}

// validate checks the filters before anything is asked (lower-casing them); a typo would
// otherwise just list nothing.
func (o *findingsOpts) validate(g *globalOpts) error {
	var err error
	if o.states, err = checkEnum("state", splitList(o.states), findingStates); err != nil {
		return err
	}
	if o.severities, err = checkEnum("severity", splitList(o.severities), severities); err != nil {
		return err
	}
	if o.kpis, err = checkEnum("KPI", splitList(o.kpis), kpiOrder); err != nil {
		return err
	}
	o.tools = checkTools(splitList(o.tools), g.logf)
	return nil
}

func findings(ctx context.Context, g *globalOpts, o *findingsOpts) error {
	c, _, err := g.apiClient()
	if err != nil {
		return err
	}
	q := api.FindingQuery{Status: o.states, Severity: o.severities, KPI: o.kpis, Tool: o.tools, NewOnly: o.newOnly}
	var project *api.Project
	if o.project != "" {
		if project, err = c.ResolveProject(ctx, o.project); err != nil {
			return apiErr("project", err)
		}
		q.ProjectID = project.ID
	}
	var repo *api.Repository
	if o.repo != "" {
		if repo, err = c.ResolveRepository(ctx, project, o.repo); err != nil {
			return apiErr("repository", err)
		}
		q.RepositoryID = repo.ID
	}
	if o.branch != "" {
		if repo == nil && project != nil {
			repos, err := c.Repositories(ctx, project.ID)
			if err != nil {
				return apiErr("list repositories", err)
			}
			if len(repos) == 1 {
				repo = &repos[0]
				q.RepositoryID = repo.ID
			}
		}
		if repo == nil {
			return exitWith(ExitError, errors.New("--branch needs --repo (or a project with exactly one repository)"))
		}
		scan, err := c.LatestScan(ctx, repo.ID, o.branch)
		if err != nil {
			return apiErr("latest scan", err)
		}
		if scan == nil {
			return exitWith(ExitError, fmt.Errorf("no scan of %s on branch %s yet", repo.Path, o.branch))
		}
		q.ScanID = scan.ID
	}
	limit := min(max(o.limit, 1), 1000)
	var items []api.Finding
	total := 0
	for page := 1; len(items) < limit; page++ {
		q.Page, q.PageSize = page, min(200, limit)
		p, err := c.Findings(ctx, q)
		if err != nil {
			return apiErr("list findings", err)
		}
		total = p.Total
		items = append(items, p.Items...)
		if len(p.Items) == 0 || len(items) >= p.Total {
			break
		}
	}
	if len(items) > limit {
		items = items[:limit]
	}
	if o.asJSON {
		return printJSON(g.stdout, map[string]any{"total": total, "items": items})
	}
	if len(items) == 0 {
		fmt.Fprintln(g.stdout, "No findings.")
		return nil
	}
	tw := newTable(g.stdout)
	fmt.Fprintln(tw, "ID\tSEVERITY\tSTATE\tTOOL:RULE\tLOCATION\tMESSAGE")
	for _, f := range items {
		loc := f.File
		if f.StartLine != nil {
			loc += ":" + strconv.Itoa(*f.StartLine)
		}
		if f.Route != nil && *f.Route != "" {
			loc = *f.Route
		}
		if f.RepositoryPath != nil && o.repo == "" {
			loc = *f.RepositoryPath + " " + loc
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", showID(f.ID, o.fullIDs), f.Severity, findingState(f), oneLine(f.Tool+":"+f.RuleID, 40), oneLine(loc, 60), oneLine(f.Message, 80))
	}
	_ = tw.Flush()
	if total > len(items) {
		fmt.Fprintf(g.stdout, "%d of %d shown (--limit)\n", len(items), total)
	}
	return nil
}

// findingState is the STATE column: a finding closed because its scanner no longer runs says so,
// so that switching a scanner off never reads as a fix.
func findingState(f api.Finding) string {
	if f.Status == "fixed" && f.FixedReason != nil && *f.FixedReason != "" {
		return "fixed (" + strings.ReplaceAll(*f.FixedReason, "_", " ") + ")"
	}
	return f.Status
}

type triageOpts struct {
	falsePositive, wontFix, acceptRisk, reopen bool
	until, reason, project, repo               string
	asJSON                                     bool
	// decision is the flag of the decision (false-positive, wont-fix, accept-risk or reopen).
	decision string
}

func newTriageCmd(g *globalOpts) *cobra.Command {
	o := &triageOpts{}
	cmd := &cobra.Command{
		Use:   "triage <finding-id>...",
		Short: "Mark findings as false positive, won't fix or accepted risk (or reopen them)",
		Long: `triage records a decision about findings on the server, with the token's name (and --actor)
and a reason. An accepted risk needs --until: after that date the finding counts again and
raises accepted_risk_expired. --reopen takes a decision back.

A finding id may be shortened to a unique prefix of at least 6 characters, as findings shows it;
--project or --repo narrow the search when a prefix matches several findings.`,
		Example: `  leuchtfeuer triage 3f0c19ab --false-positive --reason "test fixture, not a real key"
  leuchtfeuer triage 3f0c19 8a7e55 --accept-risk --until 2027-03-31 --reason "fixed with the next major"
  leuchtfeuer triage 3f0c19 --repo group/shop-api --reopen`,
		Args: minArgs("finding ids", "leuchtfeuer findings lists them"),
		RunE: func(cmd *cobra.Command, args []string) error {
			decision, err := flagChoice(cmd, "a decision", "false-positive", "wont-fix", "accept-risk", "reopen")
			if err != nil {
				return err
			}
			o.decision = decision
			return triage(cmd.Context(), g, o, args)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.falsePositive, "false-positive", false, "the finding is wrong")
	f.BoolVar(&o.wontFix, "wont-fix", false, "the finding is right but will not be fixed")
	f.BoolVar(&o.acceptRisk, "accept-risk", false, "accept the risk until --until")
	f.BoolVar(&o.reopen, "reopen", false, "take the decision back (open again)")
	f.StringVar(&o.until, "until", "", "accepted risk: last day (YYYY-MM-DD)")
	f.StringVar(&o.reason, "reason", "", "why (required, except with --reopen)")
	f.StringVarP(&o.project, "project", "p", "", "look up shortened ids in this project (name or id)")
	f.StringVarP(&o.repo, "repo", "r", "", "look up shortened ids in this repository (path or id)")
	addJSONFlag(cmd, &o.asJSON)
	completeProjectFlag(g, cmd)
	return cmd
}

func triage(ctx context.Context, g *globalOpts, o *triageOpts, ids []string) error {
	var status string
	switch {
	case o.falsePositive:
		status = "false_positive"
	case o.wontFix:
		status = "wont_fix"
	case o.acceptRisk:
		status = "accepted_risk"
	case o.reopen:
		status = "open"
	default:
		return usageErrorf("triage needs a decision: --false-positive, --wont-fix, --accept-risk or --reopen")
	}
	for _, id := range ids {
		if _, err := api.NormalizeIDPrefix("finding", id); err != nil {
			return exitWith(ExitError, fmt.Errorf("%w (leuchtfeuer findings lists them)", err))
		}
	}
	in := &api.TriageIn{Status: &status}
	if o.reason != "" {
		in.Justification = &o.reason
	} else if !o.reopen {
		return exitWith(ExitError, errors.New("--reason is required: say why"))
	}
	switch {
	case o.acceptRisk && o.until == "":
		return exitWith(ExitError, errors.New("--accept-risk needs --until YYYY-MM-DD"))
	case o.until != "" && !o.acceptRisk:
		return exitWith(ExitError, errors.New("--until goes with --accept-risk"))
	case o.until != "":
		// The risk is accepted through the whole last day.
		end, err := parseUntil(o.until)
		if err != nil {
			return err
		}
		in.ExpiresAt = &end
	}
	c, _, err := g.apiClient()
	if err != nil {
		return err
	}
	var scope api.FindingScope
	var project *api.Project
	if o.project != "" {
		if project, err = c.ResolveProject(ctx, o.project); err != nil {
			return apiErr("project", err)
		}
		scope.ProjectID = project.ID
	}
	if o.repo != "" {
		repo, err := c.ResolveRepository(ctx, project, o.repo)
		if err != nil {
			return apiErr("repository", err)
		}
		scope.RepositoryID = repo.ID
	}
	if in.FindingIDs, err = resolveFindingIDs(ctx, c, ids, scope); err != nil {
		return err
	}
	n, err := c.Triage(ctx, in)
	if err != nil {
		return apiErr("triage", err)
	}
	if o.asJSON {
		return printJSON(g.stdout, map[string]any{"updated": n, "status": status})
	}
	fmt.Fprintf(g.stdout, "%d finding(s) now %s\n", n, status)
	return nil
}

// parseUntil reads an --until day (YYYY-MM-DD, today or later) as the end of that day in UTC
// (RFC 3339): a decision with an end date lasts through its whole last day.
func parseUntil(until string) (string, error) {
	day, err := time.Parse(time.DateOnly, until)
	if err != nil {
		return "", exitWith(ExitError, fmt.Errorf("--until %q: want YYYY-MM-DD", until))
	}
	if !day.After(time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)) {
		return "", exitWith(ExitError, fmt.Errorf("--until %s is in the past", until))
	}
	return day.Add(24*time.Hour - time.Second).Format(time.RFC3339), nil
}
