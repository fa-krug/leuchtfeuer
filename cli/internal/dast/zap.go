package dast

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
)

// placeholderPattern matches a route template's placeholders ("{id}").
var placeholderPattern = regexp.MustCompile(`\{[^/{}]*\}`)

// zapThreads is the active scan's threadPerHost; the delay between a thread's requests keeps the total at the
// run's rate.
const zapThreads = 2

// zapPlanInput is everything a ZAP Automation Framework plan is generated from.
type zapPlanInput struct {
	Target      string            // the base URL
	Include     []string          // context include regexes
	Exclude     []string          // context exclude regexes
	Headers     map[string]string // the identity's session headers (replacer rules)
	OriginRegex string            // the target's origin as a regex (the replacer rules' URL)
	OpenAPIFile string            // the OpenAPI document ("" spiders instead)
	Requests    []string          // concrete URLs to request first (focused routes without placeholders)
	Active      bool
	Rate        float64
	Seconds     int64
	ReportDir   string
}

type zapPlan struct {
	Env  zapEnv   `yaml:"env"`
	Jobs []zapJob `yaml:"jobs"`
}

type zapEnv struct {
	Contexts   []zapContext   `yaml:"contexts"`
	Parameters map[string]any `yaml:"parameters"`
}

type zapContext struct {
	Name         string   `yaml:"name"`
	URLs         []string `yaml:"urls"`
	IncludePaths []string `yaml:"includePaths"`
	ExcludePaths []string `yaml:"excludePaths"`
}

type zapJob struct {
	Type             string           `yaml:"type"`
	Name             string           `yaml:"name,omitempty"`
	Parameters       map[string]any   `yaml:"parameters"`
	Rules            []map[string]any `yaml:"rules,omitempty"`
	Requests         []map[string]any `yaml:"requests,omitempty"`
	PolicyDefinition map[string]any   `yaml:"policyDefinition,omitempty"`
}

// buildZAPPlan generates the plan: one context, the identity's headers through the replacer, an OpenAPI import
// or the spider, the passive scan, the active scan when asked, and the traditional-json report (it names the
// parameter of each alert instance).
func buildZAPPlan(in zapPlanInput) ([]byte, error) {
	minutes := max(int(in.Seconds/60), 1)
	part := func(share float64) int { return max(int(float64(minutes)*share), 1) }
	plan := zapPlan{
		Env: zapEnv{
			Contexts: []zapContext{{Name: "target", URLs: []string{in.Target}, IncludePaths: in.Include, ExcludePaths: in.Exclude}},
			Parameters: map[string]any{
				"failOnError": false, "failOnWarning": false, "continueOnFailure": true, "progressToStdout": true,
			},
		},
	}
	if len(in.Headers) > 0 {
		names := make([]string, 0, len(in.Headers))
		for n := range in.Headers {
			names = append(names, n)
		}
		slices.Sort(names)
		job := zapJob{Type: "replacer", Parameters: map[string]any{"deleteAllRules": true}}
		for _, n := range names {
			job.Rules = append(job.Rules, map[string]any{
				"description":       "leuchtfeuer session " + n,
				"url":               in.OriginRegex,
				"matchType":         "req_header",
				"matchString":       n,
				"matchRegex":        false,
				"replacementString": in.Headers[n],
				"tokenProcessing":   false,
			})
		}
		plan.Jobs = append(plan.Jobs, job)
	}
	if len(in.Requests) > 0 {
		job := zapJob{Type: "requestor", Parameters: map[string]any{}}
		for _, u := range in.Requests {
			job.Requests = append(job.Requests, map[string]any{"url": u, "method": "GET"})
		}
		plan.Jobs = append(plan.Jobs, job)
	}
	if in.OpenAPIFile != "" {
		plan.Jobs = append(plan.Jobs, zapJob{Type: "openapi", Parameters: map[string]any{
			"apiFile": in.OpenAPIFile, "context": "target", "targetUrl": in.Target,
		}})
	} else {
		plan.Jobs = append(plan.Jobs, zapJob{Type: "spider", Parameters: map[string]any{
			"context": "target", "url": in.Target, "maxDuration": part(0.25), "threadCount": zapThreads,
		}})
	}
	plan.Jobs = append(plan.Jobs, zapJob{Type: "passiveScan-wait", Parameters: map[string]any{"maxDuration": part(0.1)}})
	if in.Active {
		delay := 0
		if in.Rate > 0 {
			delay = int(float64(zapThreads) * 1000 / in.Rate)
		}
		plan.Jobs = append(plan.Jobs, zapJob{
			Type: "activeScan",
			Parameters: map[string]any{
				"context": "target", "maxScanDurationInMins": part(0.5), "threadPerHost": zapThreads, "delayInMs": delay,
			},
			PolicyDefinition: map[string]any{"defaultStrength": "medium", "defaultThreshold": "medium"},
		})
	}
	plan.Jobs = append(plan.Jobs, zapJob{Type: "report", Parameters: map[string]any{
		"template": "traditional-json", "reportDir": in.ReportDir, "reportFile": "zap-report",
	}})
	return yaml.Marshal(plan)
}

// zapArgs is ZAP's command line: the plan, a home of its own, no unsolicited requests, and every connection
// through the run's local proxy.
func zapArgs(home, plan string, proxyPort int) []string {
	port := strconv.Itoa(proxyPort)
	return []string{
		"-cmd", "-silent", "-dir", home, "-autorun", plan,
		"-config", "network.connection.httpProxy.enabled=true",
		"-config", "network.connection.httpProxy.host=127.0.0.1",
		"-config", "network.connection.httpProxy.port=" + port,
	}
}

// pathRegex is the ZAP regex of a scope pattern (a prefix or a glob relative to the base path) under base (the
// quoted origin and base path).
func pathRegex(base, pattern string) string {
	if !strings.Contains(pattern, "*") {
		return base + regexp.QuoteMeta(strings.TrimSuffix(pattern, "/")) + `(?:[/?#].*)?$`
	}
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "/**"):
			b.WriteString(`(?:/.*)?`)
			i += 2
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(`.*`)
			i++
		case pattern[i] == '*':
			b.WriteString(`[^/?#]*`)
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	return base + b.String() + `(?:[?#].*)?$`
}

// routeRegex is the ZAP regex of a focused route's path (placeholders match one segment).
func routeRegex(base, path string) string {
	var b strings.Builder
	last := 0
	for _, loc := range placeholderPattern.FindAllStringIndex(path, -1) {
		b.WriteString(regexp.QuoteMeta(path[last:loc[0]]))
		b.WriteString(`[^/?#]+`)
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(path[last:]))
	return base + b.String() + `(?:[?#].*)?$`
}

// zapScope returns the context's include and exclude regexes: the focused routes, else the run's includes,
// else the whole base URL; the excludes ignore case, as the scope rules do.
func zapScope(t *Run, routes []route) (include, exclude []string) {
	base := "^" + regexp.QuoteMeta(t.origin+t.target.EscapedPath())
	switch {
	case len(routes) > 0:
		for _, r := range routes {
			include = append(include, routeRegex(base, r.path))
		}
	case len(t.scope.include) > 0:
		for _, p := range t.scope.include {
			include = append(include, pathRegex(base, p))
		}
	default:
		include = []string{base + `(?:[/?#].*)?$`}
	}
	for _, p := range t.scope.exclude {
		exclude = append(exclude, "(?i)"+pathRegex(base, p))
	}
	return slices.Compact(include), exclude
}

// sessionHeaders are the identity's session headers for a scanner (nil: anonymous).
func sessionHeaders(id *identity) map[string]string {
	if id == nil {
		return nil
	}
	out := map[string]string{}
	for k, vs := range id.header {
		if len(vs) > 0 {
			out[k] = strings.Join(vs, ", ")
		}
	}
	return out
}

// runZAP generates the plan in a private temporary directory (removed afterwards: it holds the session),
// runs ZAP through the run's local proxy and imports its report.
func (s *Engine) runZAP(ctx context.Context, t *Run, sc *scan, proxy *localProxy) ([]dynamic.Result, error) {
	dir, err := os.MkdirTemp("", "leuchtfeuer-zap-")
	if err != nil {
		return nil, fmt.Errorf("zap: %w", err)
	}
	defer os.RemoveAll(dir)
	home, reports := filepath.Join(dir, "home"), filepath.Join(dir, "report")
	for _, d := range []string{home, reports} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, fmt.Errorf("zap: %w", err)
		}
	}
	in := zapPlanInput{
		Target:      t.target.String(),
		Headers:     sessionHeaders(sc.identity),
		OriginRegex: "^" + regexp.QuoteMeta(t.origin) + "/.*",
		Active:      sc.active,
		Rate:        t.rate,
		Seconds:     sc.seconds,
		ReportDir:   reports,
	}
	in.Include, in.Exclude = zapScope(t, sc.routes)
	for _, r := range sc.routes {
		if r.method == "GET" && !placeholderPattern.MatchString(r.path) {
			in.Requests = append(in.Requests, t.origin+t.target.EscapedPath()+r.path)
		}
	}
	if len(t.openapi) > 0 {
		in.OpenAPIFile = filepath.Join(dir, "openapi"+openAPIExt(t.openapi))
		if err := os.WriteFile(in.OpenAPIFile, t.openapi, 0o600); err != nil {
			return nil, fmt.Errorf("zap: %w", err)
		}
	}
	plan, err := buildZAPPlan(in)
	if err != nil {
		return nil, fmt.Errorf("zap plan: %w", err)
	}
	planFile := filepath.Join(dir, "plan.yaml")
	if err := os.WriteFile(planFile, plan, 0o600); err != nil {
		return nil, fmt.Errorf("zap: %w", err)
	}
	out := newTailBuffer(maxToolOutputTail)
	runErr := s.cfg.Exec(ctx, Command{
		Path: s.cfg.ZAP, Args: zapArgs(home, planFile, proxy.port()), Dir: dir,
		Env: toolEnv(home, proxy.url()), Stdout: out, Stderr: out,
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// ZAP exits 0 on success, 2 with warnings and 1 with errors; the report is written in every case.
	report, readErr := readReport(reports, "zap-report")
	var results []dynamic.Result
	if readErr == nil {
		if results, err = s.cfg.ImportZAP(report); err != nil {
			return nil, fmt.Errorf("read ZAP's report: %w", err)
		}
	}
	switch {
	case runErr != nil && !exitedWith(runErr, 2):
		return results, fmt.Errorf("zap failed (%v): %s", runErr, tail(out.String()))
	case readErr != nil:
		return nil, fmt.Errorf("zap wrote no report: %s", tail(out.String()))
	}
	return results, nil
}

// readReport reads the first file in dir whose name starts with prefix.
func readReport(dir, prefix string) ([]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasPrefix(e.Name(), prefix) {
			return os.ReadFile(filepath.Join(dir, e.Name()))
		}
	}
	return nil, errors.New("no report")
}

// openAPIExt guesses the extension of an OpenAPI document ZAP reads.
func openAPIExt(doc []byte) string {
	if trimmed := strings.TrimSpace(string(doc[:min(len(doc), 64)])); strings.HasPrefix(trimmed, "{") {
		return ".json"
	}
	return ".yaml"
}

// tail is the end of a tool's output for an error message (masked by the caller).
func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		s = "…" + strings.ToValidUTF8(s[len(s)-600:], "")
	}
	return s
}
