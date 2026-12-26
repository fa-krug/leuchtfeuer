package dynamic

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// IDSegment replaces a path segment that identifies a record (Route).
const IDSegment = "{id}"

// minOpaqueLen is the length from which a base64url-like segment counts as an opaque token.
const minOpaqueLen = 20

// minHexLen is the length from which a hex segment counts as a hash or id.
const minHexLen = 16

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Route returns "<METHOD> <route template>" for a request: the URL's path without baseURL's path, matched
// against templates, else with numeric, UUID and hash segments collapsed to "{id}". The query is dropped.
//
// Matching: a template matches when it has as many segments as the path and each literal segment is equal
// ("{param}" matches any segment, "file.{ext}" a segment of that shape); of several matching templates the
// one with the most literal segments wins (then the lexically smallest, so the result is stable). Without a
// match, a segment is collapsed when it is numeric, a UUID, hex of at least 16 characters or a base64url-like
// opaque token of at least 20 characters (mixed character classes, see opaque). The route has no trailing
// slash; the root is "/". The method is upper case, "GET" when empty.
func Route(method, rawURL, baseURL string, templates []string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	segs := splitPath(relativePath(rawURL, basePath(baseURL)))
	if t, ok := matchTemplate(segs, templates); ok {
		return m + " " + t
	}
	for i, s := range segs {
		if isID(s) {
			segs[i] = IDSegment
		}
	}
	return m + " " + joinPath(segs)
}

// basePath returns the path of a base URL without a trailing slash ("" for the root).
func basePath(baseURL string) string {
	if baseURL == "" {
		return ""
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.EscapedPath(), "/")
}

// splitURL returns the escaped path and the raw query of a URL or path. Scheme, host, port and fragment
// are dropped.
func splitURL(raw string) (p, query string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", ""
	}
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		raw = raw[:i]
	}
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "" || u.Host != "" || u.Opaque == "") {
		p, query = u.EscapedPath(), u.RawQuery
	} else {
		// Not a URL (e.g. "host:port" of a network check): only its path part counts.
		p, query, _ = strings.Cut(raw, "?")
		if i := strings.Index(p, "://"); i >= 0 {
			p = p[i+3:]
		}
		if i := strings.IndexByte(p, '/'); i >= 0 {
			p = p[i:]
		} else {
			p = "/"
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p, query
}

// relativePath returns the escaped path of rawURL without the base path (when the path starts with it at
// a segment boundary).
func relativePath(rawURL, base string) string {
	p, _ := splitURL(rawURL)
	return stripBase(p, base)
}

func stripBase(p, base string) string {
	if base == "" || base == "/" {
		return p
	}
	if p == base {
		return "/"
	}
	if strings.HasPrefix(p, base+"/") {
		return p[len(base):]
	}
	return p
}

// relativeTarget returns path and query of rawURL relative to the base path, never scheme, host or port.
func relativeTarget(rawURL, base string) string {
	if strings.TrimSpace(rawURL) == "" {
		return ""
	}
	p, q := splitURL(rawURL)
	p = stripBase(p, base)
	if q != "" {
		return p + "?" + q
	}
	return p
}

// splitPath splits an escaped path into its non-empty segments.
func splitPath(p string) []string {
	out := []string{}
	for s := range strings.SplitSeq(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

func joinPath(segs []string) string { return "/" + strings.Join(segs, "/") }

// normTemplate brings a template into the form routes have: leading slash, no trailing slash, no empty
// segments.
func normTemplate(t string) string { return joinPath(splitPath(strings.TrimSpace(t))) }

func matchTemplate(segs, templates []string) (string, bool) {
	best, bestLiterals, found := "", -1, false
	for _, raw := range templates {
		t := normTemplate(raw)
		tsegs := splitPath(t)
		if len(tsegs) != len(segs) {
			continue
		}
		literals, ok := 0, true
		for i, ts := range tsegs {
			if !strings.Contains(ts, "{") {
				if !segmentEqual(ts, segs[i]) {
					ok = false
					break
				}
				literals++
				continue
			}
			if !segmentMatches(ts, segs[i]) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if !found || literals > bestLiterals || literals == bestLiterals && t < best {
			best, bestLiterals, found = t, literals, true
		}
	}
	return best, found
}

func segmentEqual(literal, seg string) bool {
	if literal == seg {
		return true
	}
	a, errA := url.PathUnescape(literal)
	b, errB := url.PathUnescape(seg)
	return errA == nil && errB == nil && a == b
}

// templateParam matches one "{name}" of a template segment.
var templateParam = regexp.MustCompile(`\{[^{}/]*\}`)

// segmentMatches matches a template segment with parameters ("{id}", "{name}.{ext}") against a segment.
func segmentMatches(tmpl, seg string) bool {
	if seg == "" {
		return false
	}
	if templateParam.FindString(tmpl) == tmpl {
		return true
	}
	var b strings.Builder
	b.WriteString("^")
	last := 0
	for _, loc := range templateParam.FindAllStringIndex(tmpl, -1) {
		b.WriteString(regexp.QuoteMeta(tmpl[last:loc[0]]))
		b.WriteString("[^/]+")
		last = loc[1]
	}
	b.WriteString(regexp.QuoteMeta(tmpl[last:]))
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	if re.MatchString(seg) {
		return true
	}
	dec, err := url.PathUnescape(seg)
	return err == nil && re.MatchString(dec)
}

// isID reports whether a path segment identifies a record: numeric, a UUID, a hash or an opaque token.
func isID(s string) bool {
	if s == "" {
		return false
	}
	switch {
	case allChars(s, isDigit):
		return true
	case uuidRe.MatchString(s):
		return true
	case len(s) >= minHexLen && allChars(s, isHex):
		return true
	}
	return opaque(s)
}

// opaque reports whether s looks like a base64url-encoded token (session ids, signed ids, short links):
// at least 20 characters of [A-Za-z0-9_-] (with optional "=" padding) whose character class changes
// (lower/upper case, letter/digit) at least four times between neighbouring letters and digits. Words and
// slugs ("account-settings-overview", "oauth2-authorization-callback") change class rarely and stay.
func opaque(s string) bool {
	t := strings.TrimRight(s, "=")
	if len(t) < minOpaqueLen || !allChars(t, isBase64URL) {
		return false
	}
	changes, prev := 0, byte(0)
	for i := 0; i < len(t); i++ {
		c := charClass(t[i])
		if c == 0 {
			prev = 0
			continue
		}
		if prev != 0 && c != prev {
			changes++
		}
		prev = c
	}
	return changes >= 4
}

func charClass(c byte) byte {
	switch {
	case c >= 'a' && c <= 'z':
		return 'a'
	case c >= 'A' && c <= 'Z':
		return 'A'
	case c >= '0' && c <= '9':
		return '0'
	}
	return 0
}

func allChars(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return s != ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isHex(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func isBase64URL(c byte) bool { return charClass(c) != 0 || c == '-' || c == '_' }

// openAPIDoc is the part of an OpenAPI 3 or Swagger 2 document the templates come from.
type openAPIDoc struct {
	OpenAPI  string `yaml:"openapi"`
	Swagger  string `yaml:"swagger"`
	BasePath string `yaml:"basePath"`
	Servers  []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Paths map[string]any `yaml:"paths"`
}

// ErrNotOpenAPI is returned for a document that is neither OpenAPI 3 nor Swagger 2.
var ErrNotOpenAPI = errors.New("not an OpenAPI 3 or Swagger 2 document")

// OpenAPITemplates returns the path templates of an OpenAPI 2 or 3 document (JSON or YAML), sorted, with the
// servers' base path removed when it equals basePath.
//
// A path's full path is the document's base path (Swagger 2 basePath, the path of an OpenAPI 3 server URL)
// followed by the path. When the full path starts with basePath (the target's base path), the template is
// the rest, so it is relative to the target like the routes are; otherwise the path is taken as it is.
func OpenAPITemplates(spec []byte, basePath string) ([]string, error) {
	var doc openAPIDoc
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return nil, fmt.Errorf("parse OpenAPI document: %w", err)
	}
	if doc.OpenAPI == "" && doc.Swagger == "" {
		return nil, ErrNotOpenAPI
	}
	base := normBase(basePath)
	var docBases []string
	if doc.Swagger != "" {
		docBases = append(docBases, normBase(doc.BasePath))
	}
	for _, s := range doc.Servers {
		p, _ := splitURL(s.URL)
		docBases = append(docBases, normBase(p))
	}
	out := []string{}
	for p := range doc.Paths {
		if !strings.HasPrefix(p, "/") {
			continue // extensions (x-…)
		}
		t := normTemplate(p)
		for _, db := range docBases {
			full := normTemplate(db + t)
			if base == "" {
				t = full
				break
			}
			if full == base || strings.HasPrefix(full, base+"/") {
				t = normTemplate(stripBase(full, base))
				break
			}
		}
		out = append(out, t)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// normBase returns a base path without a trailing slash ("" for the root).
func normBase(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}
