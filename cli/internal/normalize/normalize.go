// Package normalize turns raw tool SARIF into the reproducible form Leuchtfeuer uploads.
//
// Rules (see cli/README.md, "Normalization"):
//   - volatile data is removed: timestamps, GUIDs, machine/account/process data, absolute paths,
//     run properties, artifacts, ruleIndex;
//   - every artifactLocation.uri is relative to the repository root with uriBaseId %SRCROOT%;
//   - results are sorted by (ruleId, uri, startLine, startColumn, message), rules by id, and the
//     output is canonical JSON (sorted keys, no insignificant whitespace);
//   - every result gets partialFingerprints["leuchtfeuer/v1"] (results of dynamic tests: the route
//     variant, sorted by route after the location keys);
//   - secrets are masked; suppressions are applied; excluded paths are dropped, and so are the
//     results of TestFileRules in test files.
package normalize

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// Property and fingerprint keys written by the CLI.
const (
	FingerprintKey = "leuchtfeuer/v1"
	// MovedKey identifies a result by its flagged code alone, without its file: the backend takes a new
	// result as the same finding when a result with this key disappeared from another file in the same
	// change (the code moved). Set only when the region is code read from the file.
	MovedKey = "leuchtfeuer/moved"
	// ScopeKey identifies a result by the function it is about (its logical location), not by its code:
	// a function-level result (lizard's complexity) stays the same finding when the function's body is
	// edited.
	ScopeKey         = "leuchtfeuer/scope"
	SecretHashKey    = "leuchtfeuer/secretHash"
	MaskedSnippet    = "****"
	maxRegionLines   = 20
	maxFileSize      = 8 << 20
	SuppressInSource = "inSource"
	SuppressExternal = "external"
)

// Properties of a result of a dynamic test (package dynamic). For the categories in
// RouteCategories, a result with RouteKey uses the route variant of the fingerprint.
const (
	RouteKey       = "leuchtfeuer/route"       // "<METHOD> <route template>"
	ParameterKey   = "leuchtfeuer/parameter"   // the parameter's name ("" when none)
	ParameterInKey = "leuchtfeuer/parameterIn" // query | body | header | cookie | path | ""
)

// RouteCategories are the categories whose results are identified by route and parameter instead of
// a file region: dynamic tests of a running application (DAST).
var RouteCategories = map[string]bool{"dast": true}

// BuiltinExcludes are always excluded from results.
var BuiltinExcludes = []string{".git/**", ".leuchtfeuer/**", "**/node_modules/**"}

// SecretLookup returns the raw secret of a result if the runner knows it (e.g. from an
// in-memory, unredacted gitleaks pass). The value is only hashed, never stored.
type SecretLookup func(res *sarif.Result) string

// Options configure the normalization of one run.
type Options struct {
	// Root is the absolute repository root.
	Root string
	// Tool is the catalog tool id (or the sarif_import tool name).
	Tool string
	// Category is the catalog category (secrets enables masking for any tool).
	Category string
	// Exclude are doublestar globs relative to Root (paths.exclude).
	Exclude []string
	// Generated drops results in generated files (see Generated) unless the category keeps
	// them (ExcludesGenerated); nil keeps every result.
	Generated *Generated
	// Ignores are the repository-level suppressions from .leuchtfeuer.yml.
	Ignores []config.Ignore
	// Secret returns raw secrets for hashing (optional).
	Secret SecretLookup
	// ScrubPaths are additional absolute paths (e.g. temp dirs) removed from strings.
	ScrubPaths []string
	// Files caches file contents across runs (optional).
	Files *Files
}

// Files is a concurrency-safe cache of repository file lines.
type Files struct {
	root  string
	mu    sync.Mutex
	cache map[string][]string
}

// NewFiles returns a cache rooted at root.
func NewFiles(root string) *Files { return &Files{root: root, cache: map[string][]string{}} }

// Lines returns the lines of a repository-relative file, or false when it cannot be read.
func (f *Files) Lines(rel string) ([]string, bool) {
	if rel == "" || strings.HasPrefix(rel, "../") || path.IsAbs(rel) {
		return nil, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.cache[rel]; ok {
		return l, l != nil
	}
	p := filepath.Join(f.root, filepath.FromSlash(rel))
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxFileSize {
		f.cache[rel] = nil
		return nil, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		f.cache[rel] = nil
		return nil, false
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	f.cache[rel] = lines
	return lines, true
}

// Run normalizes a run in place and returns human-readable warnings (sorted, unique).
func Run(run *sarif.Run, opts Options) []string {
	n := newNormalizer(opts)
	n.run(run)
	return n.sortedWarnings()
}

type normalizer struct {
	opts     Options
	roots    []string // slash paths without trailing slash
	bases    map[string]string
	files    *Files
	warnings map[string]bool
}

func newNormalizer(opts Options) *normalizer {
	n := &normalizer{opts: opts, warnings: map[string]bool{}, files: opts.Files}
	if n.files == nil {
		n.files = NewFiles(opts.Root)
	}
	add := func(p string) {
		if p == "" {
			return
		}
		p = strings.TrimSuffix(filepath.ToSlash(filepath.Clean(p)), "/")
		for _, r := range n.roots {
			if r == p {
				return
			}
		}
		n.roots = append(n.roots, p)
	}
	add(opts.Root)
	if real, err := filepath.EvalSymlinks(opts.Root); err == nil {
		add(real)
	}
	// Longest first so nested paths are replaced before their parents.
	sort.Slice(n.roots, func(i, j int) bool { return len(n.roots[i]) > len(n.roots[j]) })
	return n
}

func (n *normalizer) warn(format string, args ...any) {
	n.warnings[fmt.Sprintf(format, args...)] = true
}

func (n *normalizer) sortedWarnings() []string {
	out := make([]string, 0, len(n.warnings))
	for w := range n.warnings {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

func (n *normalizer) run(run *sarif.Run) {
	// Remember uriBaseId mappings before they are replaced.
	n.bases = map[string]string{}
	for k, v := range run.OriginalURIBaseIDs {
		if v != nil && v.URI != "" {
			n.bases[k] = v.URI
		}
	}
	run.OriginalURIBaseIDs = map[string]*sarif.ArtifactLocation{
		sarif.SrcRoot: {Description: &sarif.Message{Text: "The repository root."}},
	}
	run.Properties = nil
	if run.AutomationDetails != nil && run.AutomationDetails.ID == "" {
		run.AutomationDetails = nil
	}
	n.cleanTool(&run.Tool)
	run.Invocations = n.cleanInvocations(run.Invocations)

	secrets := n.opts.Tool == "gitleaks" || n.opts.Category == "secrets"
	kept := make([]*sarif.Result, 0, len(run.Results))
	for _, res := range run.Results {
		if res == nil {
			continue
		}
		n.cleanResult(run, res)
		if n.excluded(res.URI()) || n.testOnly(res.RuleID, res.URI()) {
			continue
		}
		if secrets {
			n.maskSecret(res)
		}
		n.suppress(res)
		kept = append(kept, res)
	}
	run.Results = kept
	n.pruneRules(run)
	n.sortAndFingerprint(run)
}

// ---------------------------------------------------------------- cleaning

var volatileKeys = map[string]bool{
	"guid": true, "runguid": true, "correlationguid": true, "machine": true, "account": true,
	"processid": true, "starttime": true, "endtime": true, "timestamp": true, "workingdirectory": true,
	"environmentvariables": true, "commandline": true, "executablelocation": true,
}

func isVolatileKey(k string) bool {
	lk := strings.ToLower(k)
	return volatileKeys[lk] || strings.HasSuffix(lk, "timeutc")
}

func (n *normalizer) scrub(s string) string {
	if s == "" {
		return s
	}
	for _, r := range n.roots {
		s = strings.ReplaceAll(s, "file://"+r+"/", "")
		s = replacePath(s, r)
	}
	for _, p := range n.opts.ScrubPaths {
		if p == "" {
			continue
		}
		s = replacePath(s, strings.TrimSuffix(filepath.ToSlash(p), "/"))
	}
	return s
}

// replacePath removes the absolute directory p from s: "p/x" becomes "x" and a bare "p" becomes
// ".". Longer paths that merely start with p (p + "suffix") are left alone.
func replacePath(s, p string) string {
	if p == "" || p == "/" || !strings.Contains(s, p) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, p)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		rest := s[i+len(p):]
		switch {
		case strings.HasPrefix(rest, "/"):
			s = rest[1:]
		case rest == "" || !isPathChar(rest[0]):
			b.WriteString(".")
			s = rest
		default:
			b.WriteString(p)
			s = rest
		}
	}
}

func isPathChar(c byte) bool {
	return c == '-' || c == '_' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (n *normalizer) cleanValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			if isVolatileKey(k) {
				continue
			}
			out[n.scrub(k)] = n.cleanValue(vv)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = n.cleanValue(t[i])
		}
		return out
	case string:
		return n.scrub(t)
	default:
		return v
	}
}

func (n *normalizer) cleanProps(p map[string]any) map[string]any {
	if len(p) == 0 {
		return nil
	}
	out, _ := n.cleanValue(p).(map[string]any)
	if len(out) == 0 {
		return nil
	}
	return out
}

func (n *normalizer) cleanTool(t *sarif.Tool) {
	clean := func(c *sarif.ToolComponent) {
		c.Properties = n.cleanProps(c.Properties)
		for _, r := range c.Rules {
			r.Properties = n.cleanProps(r.Properties)
		}
	}
	clean(&t.Driver)
	for _, e := range t.Extensions {
		clean(e)
	}
}

func (n *normalizer) cleanInvocations(invs []*sarif.Invocation) []*sarif.Invocation {
	if len(invs) == 0 {
		return []*sarif.Invocation{{ExecutionSuccessful: true}}
	}
	ok := true
	var notes []*sarif.Notification
	for _, inv := range invs {
		if inv == nil {
			continue
		}
		ok = ok && inv.ExecutionSuccessful
		for _, no := range inv.ToolExecutionNotifications {
			if no == nil {
				continue
			}
			text := n.scrub(no.Message.Text)
			if text == "" {
				text = no.Message.ID
			}
			notes = append(notes, &sarif.Notification{Level: no.Level, Message: sarif.Message{Text: text}})
		}
	}
	sort.SliceStable(notes, func(i, j int) bool {
		if notes[i].Message.Text != notes[j].Message.Text {
			return notes[i].Message.Text < notes[j].Message.Text
		}
		return notes[i].Level < notes[j].Level
	})
	return []*sarif.Invocation{{ExecutionSuccessful: ok, ToolExecutionNotifications: notes}}
}

func (n *normalizer) cleanResult(run *sarif.Run, res *sarif.Result) {
	res.RuleIndex = nil
	res.Fingerprints = nil
	res.Properties = n.cleanProps(res.Properties)
	rule := run.Rule(res.RuleID)
	if res.Message.Text == "" {
		res.Message.Text = resolveMessage(res, rule)
	}
	res.Message.ID, res.Message.Arguments = "", nil
	res.Message.Text = n.scrub(res.Message.Text)
	res.Message.Markdown = n.scrub(res.Message.Markdown)
	if res.Level == "" {
		res.Level = sarif.LevelWarning
		if res.Kind != "" && res.Kind != "fail" {
			res.Level = sarif.LevelNone
		} else if rule != nil && rule.DefaultConfiguration != nil && rule.DefaultConfiguration.Level != "" {
			res.Level = rule.DefaultConfiguration.Level
		}
	}
	for _, l := range res.Locations {
		n.cleanLocation(l)
	}
	for _, l := range res.RelatedLocations {
		n.cleanLocation(l)
	}
	if len(res.PartialFingerprints) > 0 {
		pf := map[string]string{}
		for k, v := range res.PartialFingerprints {
			if v != "" && k != FingerprintKey {
				pf[k] = v
			}
		}
		res.PartialFingerprints = pf
	}
	for _, s := range res.Suppressions {
		if s != nil {
			s.Justification = n.scrub(s.Justification)
		}
	}
}

func resolveMessage(res *sarif.Result, rule *sarif.ReportingDescriptor) string {
	if rule != nil && res.Message.ID != "" {
		if ms, ok := rule.MessageStrings[res.Message.ID]; ok && ms != nil {
			text := ms.Text
			for i, a := range res.Message.Arguments {
				text = strings.ReplaceAll(text, "{"+strconv.Itoa(i)+"}", a)
			}
			return text
		}
	}
	if rule != nil && rule.ShortDescription != nil && rule.ShortDescription.Text != "" {
		return rule.ShortDescription.Text
	}
	if rule != nil && rule.FullDescription != nil {
		return rule.FullDescription.Text
	}
	return res.RuleID
}

func (n *normalizer) cleanLocation(l *sarif.Location) {
	if l == nil {
		return
	}
	l.ID = nil
	if l.Message != nil {
		l.Message.Text = n.scrub(l.Message.Text)
	}
	pl := l.PhysicalLocation
	if pl == nil || pl.ArtifactLocation == nil {
		return
	}
	al := pl.ArtifactLocation
	al.URI = n.relURI(al.URI, al.URIBaseID)
	al.URIBaseID = sarif.SrcRoot
	al.Index = nil
	al.Description = nil
	if al.URI == "" {
		al.URIBaseID = ""
	}
}

// relURI turns any tool path into a slash-separated path relative to the repository root.
func (n *normalizer) relURI(u, base string) string {
	if u == "" {
		return ""
	}
	if base != "" && base != sarif.SrcRoot {
		if b, ok := n.bases[base]; ok {
			u = strings.TrimSuffix(b, "/") + "/" + strings.TrimPrefix(u, "/")
		}
	}
	if strings.HasPrefix(u, "file:") {
		if parsed, err := url.Parse(u); err == nil {
			u = parsed.Path
		} else {
			u = strings.TrimPrefix(strings.TrimPrefix(u, "file://"), "file:")
		}
	} else if strings.Contains(u, "%") {
		if dec, err := url.PathUnescape(u); err == nil {
			u = dec
		}
	}
	u = strings.ReplaceAll(u, "\\", "/")
	if path.IsAbs(u) {
		rel := ""
		found := false
		for _, r := range n.roots {
			if u == r {
				rel, found = "", true
				break
			}
			if strings.HasPrefix(u, r+"/") {
				rel, found = strings.TrimPrefix(u, r+"/"), true
				break
			}
		}
		if !found {
			// Some tools (e.g. grype on dir:.) report root-relative paths with a leading slash.
			// Absolute paths outside the repository are never uploaded as such.
			rel = strings.TrimLeft(u, "/")
		}
		u = rel
	}
	u = path.Clean(u)
	u = strings.TrimPrefix(u, "./")
	if u == "." || u == "/" {
		return ""
	}
	return u
}

// ---------------------------------------------------------------- exclusion

// Excluded reports whether a repository-relative path matches one of the globs. Patterns without
// glob characters also match everything below them (a directory prefix).
func Excluded(uri string, patterns []string) bool {
	if uri == "" {
		return false
	}
	for _, p := range patterns {
		p = strings.TrimPrefix(strings.TrimSpace(p), "./")
		if p == "" {
			continue
		}
		if ok, _ := doublestar.Match(p, uri); ok {
			return true
		}
		if !strings.ContainsAny(p, "*?[{") {
			p = strings.TrimSuffix(p, "/")
			if uri == p || strings.HasPrefix(uri, p+"/") {
				return true
			}
		}
	}
	return false
}

func (n *normalizer) excluded(uri string) bool {
	return Excluded(uri, BuiltinExcludes) || Excluded(uri, n.opts.Exclude) ||
		(ExcludesGenerated(n.opts.Category) && n.opts.Generated.Is(uri))
}

// ---------------------------------------------------------------- secrets

// SHA256Hex returns the hex SHA-256 of s.
func SHA256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (n *normalizer) maskSecret(res *sarif.Result) {
	raw := ""
	if n.opts.Secret != nil {
		raw = n.opts.Secret(res)
	}
	var match string
	for k, v := range res.Properties {
		s, ok := v.(string)
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "secret":
			if raw == "" {
				raw = s
			}
		case "match":
			match = s
		}
	}
	if raw == "" {
		if pl := res.PrimaryLocation(); pl != nil && pl.Region != nil && pl.Region.Snippet != nil {
			if t := pl.Region.Snippet.Text; t != "" && t != MaskedSnippet && !strings.Contains(t, "REDACTED") {
				raw = t
			}
		}
	}
	for k := range res.Properties {
		switch strings.ToLower(k) {
		case "secret", "match", "line", "fragment":
			delete(res.Properties, k)
		}
	}
	mask := func(s string) string {
		for _, v := range []string{raw, match} {
			if len(v) >= 4 {
				s = strings.ReplaceAll(s, v, MaskedSnippet)
			}
		}
		return s
	}
	res.Message.Text = mask(res.Message.Text)
	res.Message.Markdown = mask(res.Message.Markdown)
	maskLoc := func(locs []*sarif.Location) {
		for _, l := range locs {
			if l == nil || l.PhysicalLocation == nil {
				continue
			}
			for _, r := range []*sarif.Region{l.PhysicalLocation.Region, l.PhysicalLocation.ContextRegion} {
				if r != nil && r.Snippet != nil {
					r.Snippet.Text = MaskedSnippet
				}
			}
			if l.Message != nil {
				l.Message.Text = mask(l.Message.Text)
			}
		}
	}
	maskLoc(res.Locations)
	maskLoc(res.RelatedLocations)
	// Gitleaks puts author, e-mail, date and commit message into partialFingerprints; only the
	// commit is useful.
	if len(res.PartialFingerprints) > 0 {
		pf := map[string]string{}
		if c := res.PartialFingerprints["commitSha"]; c != "" {
			pf["commitSha"] = c
		}
		res.PartialFingerprints = pf
	}
	if raw != "" {
		if res.Properties == nil {
			res.Properties = map[string]any{}
		}
		res.Properties[SecretHashKey] = SHA256Hex(raw)
	}
	if len(res.Properties) == 0 {
		res.Properties = nil
	}
}

// ---------------------------------------------------------------- suppressions

var directiveRe = regexp.MustCompile(`(?:#|//|/\*|--|<!--)\s*leuchtfeuer:ignore\b(.*)$`)

// Directive is a parsed inline suppression comment.
type Directive struct {
	Rule, Reason string
}

// ParseDirective extracts a `leuchtfeuer:ignore <rule> <reason>` comment from a source line.
func ParseDirective(line string) (Directive, bool) {
	m := directiveRe.FindStringSubmatch(line)
	if m == nil {
		return Directive{}, false
	}
	rest := strings.TrimSpace(m[1])
	for _, suffix := range []string{"*/", "-->"} {
		rest = strings.TrimSpace(strings.TrimSuffix(rest, suffix))
	}
	fields := strings.Fields(rest)
	d := Directive{}
	if len(fields) > 0 {
		d.Rule = fields[0]
		d.Reason = strings.Join(fields[1:], " ")
	}
	return d, true
}

// RuleMatches matches a pattern (`tool:rule` or `rule`, `*` wildcard) against a result.
func RuleMatches(pattern, tool, ruleID string) bool {
	if pattern == "" {
		return false
	}
	return wildcard(pattern, tool+":"+ruleID) || wildcard(pattern, ruleID)
}

// wildcard matches s against p where '*' matches any (possibly empty) sequence.
func wildcard(p, s string) bool {
	parts := strings.Split(p, "*")
	if len(parts) == 1 {
		return p == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, last)
}

func (n *normalizer) suppress(res *sarif.Result) {
	uri := res.URI()
	start, _ := res.Lines()
	tool := n.opts.Tool
	var sups []*sarif.Suppression
	for _, s := range res.Suppressions {
		if s != nil && s.Kind != "" {
			sups = append(sups, s)
		}
	}
	if start > 0 {
		if lines, ok := n.files.Lines(uri); ok {
			for _, ln := range []int{start, start - 1} {
				if ln < 1 || ln > len(lines) {
					continue
				}
				d, ok := ParseDirective(lines[ln-1])
				if !ok {
					continue
				}
				if d.Rule == "" {
					n.warn("%s:%d: leuchtfeuer:ignore without a rule is ignored", uri, ln)
					continue
				}
				if !RuleMatches(d.Rule, tool, res.RuleID) {
					continue
				}
				if d.Reason == "" {
					n.warn("%s:%d: leuchtfeuer:ignore %s has no reason and does not suppress anything (a reason is mandatory)", uri, ln, d.Rule)
					continue
				}
				sups = append(sups, &sarif.Suppression{Kind: SuppressInSource, Justification: d.Reason})
				break
			}
		}
	}
	for _, ig := range n.opts.Ignores {
		if !RuleMatches(ig.Rule, tool, res.RuleID) {
			continue
		}
		if len(ig.Paths) > 0 {
			hit := false
			for _, p := range ig.Paths {
				if Excluded(uri, []string{p}) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		sups = append(sups, &sarif.Suppression{Kind: SuppressExternal, Justification: ig.Reason})
		break
	}
	sort.SliceStable(sups, func(i, j int) bool {
		if sups[i].Kind != sups[j].Kind {
			return sups[i].Kind < sups[j].Kind
		}
		if sups[i].Justification != sups[j].Justification {
			return sups[i].Justification < sups[j].Justification
		}
		return sups[i].Status < sups[j].Status
	})
	uniq := sups[:0]
	for i, s := range sups {
		if i > 0 && *s == *sups[i-1] {
			continue
		}
		uniq = append(uniq, s)
	}
	if len(uniq) == 0 {
		uniq = nil
	}
	res.Suppressions = uniq
}

// ---------------------------------------------------------------- rules, sorting, fingerprints

func (n *normalizer) pruneRules(run *sarif.Run) {
	used := map[string]bool{}
	for _, r := range run.Results {
		used[r.RuleID] = true
	}
	filter := func(rules []*sarif.ReportingDescriptor) []*sarif.ReportingDescriptor {
		var out []*sarif.ReportingDescriptor
		for _, r := range rules {
			if r != nil && used[r.ID] {
				out = append(out, r)
			}
		}
		return out
	}
	run.Tool.Driver.Rules = filter(run.Tool.Driver.Rules)
	exts := run.Tool.Extensions[:0]
	for _, e := range run.Tool.Extensions {
		e.Rules = filter(e.Rules)
		exts = append(exts, e)
	}
	run.Tool.Extensions = exts
	if len(run.Tool.Extensions) == 0 {
		run.Tool.Extensions = nil
	}
	run.SortRules()
}

type keyed struct {
	res      *sarif.Result
	uri      string
	line     int
	col      int
	route    string  // the route of a dynamic result ("" for every other result)
	tiebreak *string // canonical JSON of res, computed only when every other key ties
}

// tie returns the canonical JSON of the result. It costs three JSON passes, so it is computed only
// for results that tie on every other sort key, and once per result.
func (k *keyed) tie() string {
	if k.tiebreak == nil {
		tb, _ := Canonical(k.res)
		s := string(tb)
		k.tiebreak = &s
	}
	return *k.tiebreak
}

func (n *normalizer) sortAndFingerprint(run *sarif.Run) {
	items := make([]keyed, len(run.Results))
	for i, r := range run.Results {
		start, _ := r.Lines()
		items[i] = keyed{res: r, uri: r.URI(), line: start, col: r.Column(), route: n.route(r)}
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := &items[i], &items[j]
		switch {
		case a.res.RuleID != b.res.RuleID:
			return a.res.RuleID < b.res.RuleID
		case a.uri != b.uri:
			return a.uri < b.uri
		case a.line != b.line:
			return a.line < b.line
		case a.col != b.col:
			return a.col < b.col
		case a.route != b.route:
			return a.route < b.route
		case a.res.Message.Text != b.res.Message.Text:
			return a.res.Message.Text < b.res.Message.Text
		}
		return a.tie() < b.tie()
	})
	seen := map[string]int{}
	for i, it := range items {
		pre := n.fingerprintPreimage(it.res)
		base := SHA256Hex(pre)
		fp := base
		if k := seen[base]; k > 0 {
			fp = SHA256Hex(pre + "\x00" + strconv.Itoa(k))
		}
		seen[base]++
		if it.res.PartialFingerprints == nil {
			it.res.PartialFingerprints = map[string]string{}
		}
		it.res.PartialFingerprints[FingerprintKey] = fp
		if _, secret := it.res.Properties[SecretHashKey]; !secret {
			for k, v := range n.continuityKeys(it.res) {
				it.res.PartialFingerprints[k] = v
			}
		}
		run.Results[i] = it.res
	}
}

// RegionText returns the normalized code region of a result: lines startLine..endLine (at most
// 20) with every whitespace run collapsed to one space and trimmed. ok is false when the file
// cannot be read or the region is unknown.
func RegionText(files *Files, res *sarif.Result) (string, bool) {
	start, end := res.Lines()
	if start < 1 {
		return "", false
	}
	lines, ok := files.Lines(res.URI())
	if !ok || start > len(lines) {
		return "", false
	}
	if end > start+maxRegionLines-1 {
		end = start + maxRegionLines - 1
	}
	if end > len(lines) {
		end = len(lines)
	}
	return CollapseWhitespace(strings.Join(lines[start-1:end], "\n")), true
}

// CollapseWhitespace collapses whitespace runs to one space and trims.
func CollapseWhitespace(s string) string { return strings.Join(strings.Fields(s), " ") }

// wholeFileRegion stands in for the region of a result that covers its whole file (e.g. a Checkov
// check on an OpenAPI document's root): such a finding is about the file, so its identity must not
// change whenever any line of the file does.
const wholeFileRegion = "\x00whole-file"

// wholeFile reports whether a result's region starts at the first line and reaches the file's last
// non-empty line (files of a single line are not treated as whole-file results).
func (n *normalizer) wholeFile(res *sarif.Result) bool {
	start, end := res.Lines()
	if start != 1 {
		return false
	}
	lines, ok := n.files.Lines(res.URI())
	if !ok {
		return false
	}
	last := len(lines)
	for last > 0 && strings.TrimSpace(lines[last-1]) == "" {
		last--
	}
	return last > 1 && end >= last
}

// route returns the route of a result of a dynamic test (RouteKey) when the run's category is one of
// RouteCategories, else "".
func (n *normalizer) route(res *sarif.Result) string {
	if !RouteCategories[n.opts.Category] {
		return ""
	}
	r, _ := res.Properties[RouteKey].(string)
	return r
}

// fingerprintPreimage is tool \0 ruleId \0 uri \0 hex(sha256(region)).
// For secrets with a known secret hash the secret hash is the region, so a secret keeps its
// identity when the surrounding line changes or the finding comes from Git history.
// For a result of a dynamic test (RouteCategories, with RouteKey) the uri is empty and the region is
// route \0 parameter place \0 parameter name: host, port, payload, evidence and the handler
// location are not part of it, so the finding survives redeploys, a new hostname and a better route
// mapping.
func (n *normalizer) fingerprintPreimage(res *sarif.Result) string {
	if route := n.route(res); route != "" {
		place, _ := res.Properties[ParameterInKey].(string)
		name, _ := res.Properties[ParameterKey].(string)
		return n.opts.Tool + "\x00" + res.RuleID + "\x00\x00" + SHA256Hex(route+"\x00"+place+"\x00"+name)
	}
	region, _ := n.region(res)
	return n.opts.Tool + "\x00" + res.RuleID + "\x00" + res.URI() + "\x00" + SHA256Hex(region)
}

// region is the text a result's fingerprint hashes, and whether it is code read from the file (not
// a secret hash, the whole-file constant or the message).
func (n *normalizer) region(res *sarif.Result) (string, bool) {
	if h, isStr := res.Properties[SecretHashKey].(string); isStr && h != "" {
		return h, false
	}
	if n.wholeFile(res) {
		return wholeFileRegion, false
	}
	if text, ok := RegionText(n.files, res); ok {
		return text, true
	}
	return CollapseWhitespace(res.Message.Text), false
}

// continuityKeys are the keys besides the fingerprint by which the backend recognizes a result as
// one it knew under another fingerprint: MovedKey (tool \0 ruleId \0 hex(sha256(region)),
// for a code region) and ScopeKey (tool \0 ruleId \0 uri \0 function, for a result about a
// function). Secrets get neither: a secret in another file is a new finding.
func (n *normalizer) continuityKeys(res *sarif.Result) map[string]string {
	keys := map[string]string{}
	if n.route(res) != "" { // a dynamic test's finding is keyed by its route already
		return keys
	}
	if region, code := n.region(res); code {
		keys[MovedKey] = SHA256Hex(n.opts.Tool + "\x00" + res.RuleID + "\x00" + SHA256Hex(region))
	}
	if fn := functionName(res); fn != "" {
		keys[ScopeKey] = SHA256Hex(n.opts.Tool + "\x00" + res.RuleID + "\x00" + res.URI() + "\x00" + fn)
	}
	return keys
}

// functionName is the function or method a result's first location names (its logical location).
func functionName(res *sarif.Result) string {
	if len(res.Locations) == 0 || res.Locations[0] == nil {
		return ""
	}
	for _, l := range res.Locations[0].LogicalLocations {
		if l == nil || (l.Kind != "function" && l.Kind != "member" && l.Kind != "method") {
			continue
		}
		if l.FullyQualifiedName != "" {
			return l.FullyQualifiedName
		}
		return l.Name
	}
	return ""
}

// ---------------------------------------------------------------- canonical JSON

// Canonical encodes v as canonical JSON: object keys sorted, no insignificant whitespace,
// UTF-8 without HTML escaping, numbers kept as written.
func Canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Hash returns the canonical JSON of v and its hex SHA-256.
func Hash(v any) (string, []byte, error) {
	b, err := Canonical(v)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), b, nil
}

// SetHash hashes a normalized SARIF set: one log containing the runs in the given order (the CLI
// orders runs by tool id).
func SetHash(runs []*sarif.Run) (string, []byte, error) {
	return Hash(sarif.NewLog(runs...))
}
