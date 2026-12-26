package main

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
)

// completionTimeout bounds the API calls of shell completion: a slow or unreachable server must
// not hang the shell.
const completionTimeout = 2 * time.Second

// completeListFlag completes the values of an enum flag. Comma-separated lists ("high,cr") are
// completed after the last comma.
func completeListFlag(cmd *cobra.Command, flag string, values []string) {
	_ = cmd.RegisterFlagCompletionFunc(flag, func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return completeList(values, toComplete), cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	})
}

// completeList offers the values that start with the last item of toComplete, each with the
// items before it.
func completeList(values []string, toComplete string) []string {
	done, last := "", toComplete
	if i := strings.LastIndex(toComplete, ","); i >= 0 {
		done, last = toComplete[:i+1], toComplete[i+1:]
	}
	given := map[string]bool{}
	for p := range strings.SplitSeq(done, ",") {
		given[p] = true
	}
	var out []string
	for _, v := range values {
		if !given[v] && strings.HasPrefix(v, strings.ToLower(last)) {
			out = append(out, done+v)
		}
	}
	return out
}

// completionClient is the API client of shell completion: quiet, with no retries, nil when no
// server or token is configured. Like every people command it takes the URL from the environment
// or the config file only, never from .leuchtfeuer.yml; and since nobody would see a warning, a
// token that would only go out with one (the config file's token to a URL it was not saved
// with) is not sent at all.
func completionClient(g *globalOpts) *api.Client {
	quiet := *g
	quiet.quiet, quiet.stderr = true, io.Discard
	c, s, err := quiet.apiClient()
	if err != nil {
		return nil
	}
	if warning, _ := s.CheckToken(); warning != "" {
		return nil
	}
	c.C.MaxRetries = 0
	return c
}

// projectNames lists the names of the projects (nothing when the server cannot be asked).
func projectNames(cmd *cobra.Command, g *globalOpts, toComplete string) []string {
	c := completionClient(g)
	if c == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(completionContext(cmd), completionTimeout)
	defer cancel()
	ps, err := c.Projects(ctx)
	if err != nil {
		return nil
	}
	var out []string
	for _, p := range ps {
		if strings.HasPrefix(strings.ToLower(p.Name), strings.ToLower(toComplete)) {
			out = append(out, p.Name)
		}
	}
	return out
}

// completeProjectFlag completes --project with the project names.
func completeProjectFlag(g *globalOpts, cmd *cobra.Command) {
	_ = cmd.RegisterFlagCompletionFunc("project", func(c *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return projectNames(c, g, toComplete), cobra.ShellCompDirectiveNoFileComp
	})
}

// completeProjectArg completes a command's one project argument with the project names.
func completeProjectArg(g *globalOpts) cobra.CompletionFunc {
	return func(c *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return projectNames(c, g, toComplete), cobra.ShellCompDirectiveNoFileComp
	}
}

// completeEventIDs completes a command's one event argument with the short ids of the open
// problems' events, described by type and summary.
func completeEventIDs(g *globalOpts) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		c := completionClient(g)
		if c == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		ctx, cancel := context.WithTimeout(completionContext(cmd), completionTimeout)
		defer cancel()
		events, _, err := c.Events(ctx, api.EventQuery{State: "open"}, 200)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var out []string
		for _, e := range events {
			id := api.ShortID(e.ID)
			if strings.HasPrefix(id, strings.ToLower(toComplete)) {
				out = append(out, id+"\t"+e.Type+": "+oneLine(e.Summary, 60))
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completionContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}
