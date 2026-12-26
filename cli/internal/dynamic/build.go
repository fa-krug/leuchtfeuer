package dynamic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// MaxBody is the most of a recorded request or response body Build keeps (bytes).
const MaxBody = 64 << 10

// truncatedMark ends a body Build clipped.
const truncatedMark = "\n[truncated]"

// TargetPlaceholder replaces the target's host name where it appears outside a URL (a body, a message).
const TargetPlaceholder = "[target]"

// Severities from lowest to highest.
var severities = []string{"info", "low", "medium", "high", "critical"}

// securitySeverity is the CVSS-like score a rule gets for its highest severity (GitHub's convention,
// read by Leuchtfeuer's severity mapping when a result states no severity of its own).
var securitySeverity = map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}

// Build turns results into one normalized SARIF run of opts.Tool (fingerprints set, results sorted).
//
// Every result gets a logical location {kind "resource", name "<METHOD> <route>"} and no physical location;
// the handler, when known, is relatedLocations[0]. Results with the same rule, route and parameter are one
// finding (their fingerprint is the same): Build keeps one of them, the one with the highest severity, then
// the smallest canonical JSON, so the output does not depend on the input order. The target's scheme, host
// and port never appear in the output: URLs on the target become paths relative to its base path, and the
// bare host name elsewhere becomes TargetPlaceholder.
func Build(results []Result, opts Options) (*sarif.Log, error) {
	if strings.TrimSpace(opts.Tool) == "" {
		return nil, errors.New("dynamic: build: no tool")
	}
	if opts.Category == "" {
		opts.Category = CategoryDAST
	}
	if !normalize.RouteCategories[opts.Category] {
		return nil, fmt.Errorf("dynamic: build: category %q is not a dynamic category", opts.Category)
	}
	sc, err := newScrubber(opts.BaseURL)
	if err != nil {
		return nil, err
	}
	name := opts.ToolName
	if name == "" {
		name = opts.Tool
	}
	run := sarif.NewRun(name, opts.ToolVersion, opts.InfoURI)
	if opts.Failed != "" {
		run.MarkFailed(sc.text(opts.Failed))
	}
	rules := map[string]*ruleAcc{}
	kept := map[string]built{}
	for i := range results {
		b, err := buildResult(&results[i], opts, sc)
		if err != nil {
			return nil, fmt.Errorf("dynamic: build: result %d (%s): %w", i, results[i].RuleID, err)
		}
		acc := rules[b.res.RuleID]
		if acc == nil {
			acc = &ruleAcc{id: b.res.RuleID, tags: map[string]bool{}}
			rules[b.res.RuleID] = acc
		}
		acc.add(&results[i], b.severity, sc)
		if old, ok := kept[b.key]; !ok || b.better(old) {
			kept[b.key] = b
		}
	}
	for _, id := range sortedKeys(rules) {
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rules[id].descriptor())
	}
	for _, k := range sortedKeys(kept) {
		run.Results = append(run.Results, kept[k].res)
	}
	normalize.Run(run, normalize.Options{Tool: opts.Tool, Category: opts.Category})
	if len(opts.RunProperties) > 0 {
		props, err := sc.props(opts.RunProperties)
		if err != nil {
			return nil, fmt.Errorf("dynamic: build: run properties: %w", err)
		}
		run.Properties = props
	}
	return sarif.NewLog(run), nil
}

// built is one SARIF result before deduplication.
type built struct {
	res      *sarif.Result
	key      string // rule \0 route \0 place \0 name: the fingerprint's identity
	severity string
	canon    string
}

// better reports whether b should be kept instead of o (same key).
func (b built) better(o built) bool {
	if sb, so := severityRank(b.severity), severityRank(o.severity); sb != so {
		return sb > so
	}
	return b.canon < o.canon
}

func buildResult(r *Result, opts Options, sc *scrubber) (built, error) {
	ruleID := strings.TrimSpace(r.RuleID)
	if ruleID == "" {
		return built{}, errors.New("no rule id")
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	route := Route(method, r.URL, opts.BaseURL, opts.Templates)
	place := strings.ToLower(strings.TrimSpace(r.ParameterIn))
	if !slices.Contains(ParameterPlaces, place) {
		place = ""
	}
	param := strings.TrimSpace(r.Parameter)
	if param == "" {
		place = ""
	}
	sev, level := severityAndLevel(r.Severity, r.Level)
	msg := sc.text(strings.TrimSpace(r.Message))
	if msg == "" {
		msg = sc.text(strings.TrimSpace(r.RuleName))
	}
	if msg == "" {
		msg = ruleID
	}
	props, err := sc.props(r.Properties)
	if err != nil {
		return built{}, err
	}
	if props == nil {
		props = map[string]any{}
	}
	props[RouteKey] = route
	props[ParameterKey] = param
	props[ParameterInKey] = place
	props[SeverityKey] = sev
	if ev := sc.text(r.Evidence); ev != "" {
		props[EvidenceKey] = clip(ev)
	}
	res := &sarif.Result{
		RuleID:  ruleID,
		Level:   level,
		Message: sarif.Message{Text: msg},
		Locations: []*sarif.Location{{
			LogicalLocations: []*sarif.LogicalLocation{{Name: route, Kind: ResourceKind}},
		}},
		Properties: props,
	}
	if h := handlerLocation(r.Handler, route); h != nil {
		res.RelatedLocations = []*sarif.Location{h}
	}
	if r.Request != nil {
		res.WebRequest = sc.request(r.Request, method)
	}
	if r.Response != nil {
		res.WebResponse = sc.response(r.Response)
	}
	canon, err := normalize.Canonical(res)
	if err != nil {
		return built{}, err
	}
	return built{
		res:      res,
		key:      ruleID + "\x00" + route + "\x00" + place + "\x00" + param,
		severity: sev,
		canon:    string(canon),
	}, nil
}

// severityAndLevel completes a result's severity and SARIF level from each other.
func severityAndLevel(severity, level string) (string, string) {
	sev := strings.ToLower(strings.TrimSpace(severity))
	lvl := strings.ToLower(strings.TrimSpace(level))
	switch lvl {
	case sarif.LevelError, sarif.LevelWarning, sarif.LevelNote, sarif.LevelNone:
	default:
		lvl = ""
	}
	if !slices.Contains(severities, sev) {
		switch lvl {
		case sarif.LevelError:
			sev = "high"
		case sarif.LevelNote:
			sev = "low"
		case sarif.LevelNone:
			sev = "info"
		default:
			sev = "medium"
		}
	}
	if lvl == "" {
		lvl = levelOf(sev)
	}
	return sev, lvl
}

func levelOf(sev string) string {
	switch sev {
	case "critical", "high":
		return sarif.LevelError
	case "medium":
		return sarif.LevelWarning
	}
	return sarif.LevelNote
}

func severityRank(sev string) int { return slices.Index(severities, sev) }

// handlerLocation is the related location of a route's handler, or nil when the file is not a relative
// path inside the repository.
func handlerLocation(h *Handler, route string) *sarif.Location {
	if h == nil {
		return nil
	}
	f := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(h.File), "\\", "/"), "/")
	f = path.Clean(f)
	if f == "." || f == ".." || strings.HasPrefix(f, "../") {
		return nil
	}
	loc := sarif.NewLocation(f, max(h.Line, 0), 0, 0, 0)
	loc.PhysicalLocation.ArtifactLocation.URIBaseID = sarif.SrcRoot
	loc.Message = &sarif.Message{Text: "Handler of " + route}
	return loc
}

// ---------------------------------------------------------------- rules

// ruleAcc collects a rule's metadata over all its results, independent of their order.
type ruleAcc struct {
	id                  string
	names, helps, hrefs []string
	tags                map[string]bool
	severity            string
}

func (a *ruleAcc) add(r *Result, sev string, sc *scrubber) {
	a.names = appendNonEmpty(a.names, sc.text(r.RuleName))
	a.helps = appendNonEmpty(a.helps, sc.text(r.RuleHelp))
	a.hrefs = appendNonEmpty(a.hrefs, r.HelpURI)
	for _, c := range r.CWE {
		if t := CWETag(c); t != "" {
			a.tags[t] = true
		}
	}
	for _, t := range r.Tags {
		if t = strings.TrimSpace(t); t != "" {
			a.tags[t] = true
		}
	}
	if a.severity == "" || severityRank(sev) > severityRank(a.severity) {
		a.severity = sev
	}
}

func (a *ruleAcc) descriptor() *sarif.ReportingDescriptor {
	d := &sarif.ReportingDescriptor{ID: a.id, Name: pick(a.names), HelpURI: pick(a.hrefs)}
	if d.Name != "" {
		d.ShortDescription = &sarif.MultiformatMessage{Text: d.Name}
	}
	if h := pick(a.helps); h != "" {
		d.Help = &sarif.MultiformatMessage{Text: h}
	}
	d.DefaultConfiguration = &sarif.ReportingConfiguration{Level: levelOf(a.severity)}
	a.tags["security"] = true
	tags := sortedKeys(a.tags)
	d.Properties = map[string]any{"tags": tags}
	if s, ok := securitySeverity[a.severity]; ok {
		d.Properties["security-severity"] = s
	}
	return d
}

// pick chooses one of several values independent of their order: the longest, then the smallest.
func pick(values []string) string {
	best := ""
	for _, v := range values {
		if len(v) > len(best) || len(v) == len(best) && v < best {
			best = v
		}
	}
	return best
}

func appendNonEmpty(list []string, v string) []string {
	if v = strings.TrimSpace(v); v != "" {
		return append(list, v)
	}
	return list
}

var cweDigits = regexp.MustCompile(`\d+`)

// CWETag returns "CWE-<n>" for "CWE-79", "cwe-79" or "79", or "" for no CWE ("", "0", "-1").
func CWETag(c string) string {
	n := cweDigits.FindString(c)
	if n == "" || strings.HasPrefix(strings.TrimSpace(c), "-") {
		return ""
	}
	v, err := strconv.Atoi(n)
	if err != nil || v <= 0 {
		return ""
	}
	return "CWE-" + strconv.Itoa(v)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ---------------------------------------------------------------- host scrubbing

// scrubber removes the target's scheme, host and port from everything Build writes.
type scrubber struct {
	base   string         // the base path without a trailing slash
	origin *regexp.Regexp // URLs on the target host (any scheme and port)
	host   *regexp.Regexp // the bare host name (only names with a dot or a colon: words stay)
}

func newScrubber(baseURL string) (*scrubber, error) {
	sc := &scrubber{base: basePath(baseURL)}
	if strings.TrimSpace(baseURL) == "" {
		return sc, nil
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("dynamic: base URL: %w", err)
	}
	h := u.Hostname()
	if h == "" {
		return sc, nil
	}
	hostPat := regexp.QuoteMeta(h)
	if strings.Contains(h, ":") {
		hostPat = `\[` + hostPat + `\]`
	}
	// The host must end there: "https://host.other.example" is another host.
	sc.origin = regexp.MustCompile(`(?i)\b(?:https?|wss?)://(?:[^/@\s"'<>]*@)?` + hostPat +
		`(?::\d+)?([/?#][^\s"'<>]*)?([^A-Za-z0-9.:-]|$)`)
	if strings.ContainsAny(h, ".:") || net.ParseIP(h) != nil {
		sc.host = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9.-])` + regexp.QuoteMeta(h) + `(?::\d+)?($|[^A-Za-z0-9-])`)
	}
	return sc, nil
}

// text scrubs one string.
func (sc *scrubber) text(s string) string {
	if s == "" || sc.origin == nil {
		return s
	}
	s = sc.origin.ReplaceAllStringFunc(s, func(m string) string {
		g := sc.origin.FindStringSubmatch(m)
		rest, end := g[1], g[2]
		if rest == "" || rest[0] != '/' {
			rest = "/" + rest
		}
		return relativeTarget(rest, sc.base) + end
	})
	if sc.host != nil {
		// Twice: a separator character belongs to one match only, so adjacent names need a second pass.
		for range 2 {
			s = sc.host.ReplaceAllString(s, "${1}"+TargetPlaceholder+"${2}")
		}
	}
	return s
}

// props scrubs a property bag; values are brought into their JSON form first (structs become maps).
func (sc *scrubber) props(p map[string]any) (map[string]any, error) {
	if len(p) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("properties: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic map[string]any
	if err := dec.Decode(&generic); err != nil {
		return nil, fmt.Errorf("properties: %w", err)
	}
	out, _ := sc.value(generic).(map[string]any)
	return out, nil
}

func (sc *scrubber) value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			out[k] = sc.value(vv)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = sc.value(t[i])
		}
		return out
	case string:
		return sc.text(t)
	default:
		return v
	}
}

func (sc *scrubber) headers(hs []Header, skipHost bool) map[string]string {
	out := map[string]string{}
	names := map[string]string{} // lower-case name → first spelling
	for _, h := range hs {
		n := strings.TrimSpace(h.Name)
		if n == "" || skipHost && strings.EqualFold(n, "Host") {
			continue
		}
		key, ok := names[strings.ToLower(n)]
		if !ok {
			key = n
			names[strings.ToLower(n)] = n
		}
		v := sc.text(h.Value)
		if prev, dup := out[key]; dup {
			v = prev + ", " + v
		}
		out[key] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (sc *scrubber) request(r *Request, method string) *sarif.WebRequest {
	m := strings.ToUpper(strings.TrimSpace(r.Method))
	if m == "" {
		m = method
	}
	wr := &sarif.WebRequest{
		Protocol: "HTTP",
		Version:  r.Version,
		Target:   sc.text(relativeTarget(r.Target, sc.base)),
		Method:   m,
		Headers:  sc.headers(r.Headers, true),
	}
	if b := sc.text(r.Body); b != "" {
		wr.Body = &sarif.ArtifactContent{Text: clip(b)}
	}
	return wr
}

func (sc *scrubber) response(r *Response) *sarif.WebResponse {
	reason := strings.TrimSpace(r.ReasonPhrase)
	if reason == "" {
		reason = http.StatusText(r.StatusCode)
	}
	wr := &sarif.WebResponse{
		Protocol:     "HTTP",
		Version:      r.Version,
		StatusCode:   r.StatusCode,
		ReasonPhrase: reason,
		Headers:      sc.headers(r.Headers, false),
	}
	if b := sc.text(r.Body); b != "" {
		wr.Body = &sarif.ArtifactContent{Text: clip(b)}
	}
	return wr
}

// clip cuts s to MaxBody bytes on a rune boundary.
func clip(s string) string {
	if len(s) <= MaxBody {
		return s
	}
	cut := MaxBody - len(truncatedMark)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncatedMark
}
