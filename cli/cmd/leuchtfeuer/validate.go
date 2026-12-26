package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/report"
)

// Known values of the enum flags, as the API contract (contracts/openapi.json) names them.
var (
	// findingStates are the states of a finding (TriageIn.status).
	findingStates = []string{"open", "confirmed", "false_positive", "accepted_risk", "wont_fix", "fixed", "branch_closed"}
	// severities are the severity scale, highest first.
	severities = report.Severities
	// webhookFormats are the body formats of a webhook subscription (SubscriptionIn.format).
	webhookFormats = []string{"json", "github-dispatch", "gitlab-trigger"}
	// tokenKinds are the kinds of tokens; tokenScopes the scopes of a personal token.
	tokenKinds  = []string{"personal", "ingest", "ci"}
	tokenScopes = []string{"read", "write", "admin"}
)

// checkEnum lower-cases values and checks each against known; noun names the kind of value in
// the error ("state", "severity"). The error names the known values and the closest one.
func checkEnum(noun string, values, known []string) ([]string, error) {
	if values == nil {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if !slices.Contains(known, v) {
			return nil, usageErrorf("unknown %s %q%s (known: %s)", noun, v, didYouMean(v, known), strings.Join(known, ", "))
		}
		out = append(out, v)
	}
	return out, nil
}

// checkTools matches tool ids case-insensitively against the tool catalog and returns them with
// the catalog's spelling. An id the catalog does not know is kept: imported SARIF and the dynamic
// tests bring their own tool names. warn is told about it with the closest catalog id.
func checkTools(values []string, warn func(format string, args ...any)) []string {
	ids := catalog.Default().IDs()
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if i := slices.IndexFunc(ids, func(id string) bool { return strings.EqualFold(id, v) }); i >= 0 {
			out = append(out, ids[i])
			continue
		}
		warn("! tool %q is not in the tool catalog%s; filtering by it anyway (imported SARIF keeps its own tool names)", v, didYouMean(strings.ToLower(v), ids))
		out = append(out, v)
	}
	return out
}

// didYouMean suggests the known value closest to v (", did you mean …?"), or nothing.
func didYouMean(v string, known []string) string {
	best, bestDist := "", 3 // at most two edits away
	for _, k := range known {
		d := levenshtein(v, k)
		if v != "" && strings.HasPrefix(k, v) {
			d = min(d, 1) // a prefix is close too
		}
		if d < bestDist {
			best, bestDist = k, d
		}
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf(", did you mean %q?", best)
}

// levenshtein is the edit distance of a and b.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// groupCommand makes cmd a parent that only holds subcommands: without arguments it prints its
// help; an unknown subcommand is a usage error with suggestions (cobra itself would print the
// help and exit 0, and a mistyped "event close" would look like success).
func groupCommand(cmd *cobra.Command) *cobra.Command {
	cmd.Args = func(c *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		if c.SuggestionsMinimumDistance <= 0 {
			c.SuggestionsMinimumDistance = 2
		}
		msg := fmt.Sprintf("unknown command %q for %q", args[0], c.CommandPath())
		if s := c.SuggestionsFor(args[0]); len(s) > 0 {
			msg += "; did you mean " + strings.Join(s, " or ") + "?"
		}
		return usageError(errors.New(msg), seeHelp(c))
	}
	cmd.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	return cmd
}

// useLine is the command's usage line without cobra's " [flags]".
func useLine(c *cobra.Command) string {
	return strings.TrimSuffix(c.UseLine(), " [flags]")
}

// exactArgs wants exactly one argument: what it is ("an event id") and where to find one (a
// hint such as "leuchtfeuer inbox lists them"; may be empty).
func exactArgs(what, hint string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		switch {
		case len(args) == 0:
			return usageErrorf("%s needs %s: %s%s", c.Name(), what, useLine(c), hintSuffix(hint))
		case len(args) > 1:
			return usageErrorf("%s takes one argument, %s, got %d: %s", c.Name(), what, len(args), useLine(c))
		}
		return nil
	}
}

// minArgs wants at least one argument (what: "finding ids").
func minArgs(what, hint string) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) == 0 {
			return usageErrorf("%s needs %s: %s%s", c.Name(), what, useLine(c), hintSuffix(hint))
		}
		return nil
	}
}

func hintSuffix(hint string) string {
	if hint == "" {
		return ""
	}
	return " (" + hint + ")"
}

// flagChoice returns the one flag of names that is set: none is an error naming them all, more
// than one an error naming the clash (cobra's flag group messages name them without "--").
func flagChoice(c *cobra.Command, what string, names ...string) (string, error) {
	var set []string
	for _, n := range names {
		if c.Flags().Changed(n) {
			if v, err := c.Flags().GetBool(n); err != nil || v {
				set = append(set, "--"+n)
			}
		}
	}
	all := make([]string, len(names))
	for i, n := range names {
		all[i] = "--" + n
	}
	switch len(set) {
	case 0:
		return "", usageErrorf("%s needs %s: %s or %s", c.Name(), what, strings.Join(all[:len(all)-1], ", "), all[len(all)-1])
	case 1:
		return strings.TrimPrefix(set[0], "--"), nil
	}
	return "", usageErrorf("%s exclude each other: give one of them", strings.Join(set, " and "))
}

// flagAlias lets cmd accept alias as another spelling of the flag name (pflag normalizes it, so
// both spellings fill the same value); the alias is not listed in the help.
func flagAlias(cmd *cobra.Command, aliases map[string]string) {
	cmd.Flags().SetNormalizeFunc(aliasNormalizer(cmd.Flags().GetNormalizeFunc(), aliases))
}

// aliasNormalizer wraps pflag's normalize function (generic over its types, so this package
// needs no direct pflag import).
func aliasNormalizer[F any, N ~string](prev func(F, string) N, aliases map[string]string) func(F, string) N {
	return func(f F, name string) N {
		if to, ok := aliases[name]; ok {
			name = to
		}
		return prev(f, name)
	}
}

// toolTimeoutFlag adds --tool-timeout, the time limit of the external tool a command runs (Grype,
// syft, a package manager). The command's old spelling --timeout stays as a hidden, deprecated
// alias of it; on these commands it shadows the global --timeout (the server request limit).
func toolTimeoutFlag(cmd *cobra.Command, p *time.Duration, def time.Duration, usage string) {
	cmd.Flags().DurationVar(p, "tool-timeout", def, usage)
	cmd.Flags().DurationVar(p, "timeout", def, usage)
	_ = cmd.Flags().MarkDeprecated("timeout", "use --tool-timeout (on "+cmd.Name()+" --timeout is the tool's time limit, not the server request limit)")
}
