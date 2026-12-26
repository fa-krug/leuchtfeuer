package dast

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// masked replaces every secret value that would leave a run.
const masked = "****"

// minSecret is the shortest credential or session value masked wherever it appears: shorter values would
// mask ordinary text, and no real credential is that short.
const minSecret = 4

// sensitiveWords mark a header name whose value is masked.
var sensitiveHeaderWords = []string{"token", "secret", "session", "auth", "key"}

// alwaysMaskedHeaders are masked whatever their value.
var alwaysMaskedHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "set-cookie": true, "x-api-key": true,
}

const paramWords = `token|password|passwd|secret|code|session|auth|key|otp`

var (
	// jwtPattern matches JWT-shaped strings (header and payload base64url JSON, the signature possibly empty).
	jwtPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*`)
	// paramPattern matches name=value pairs of URLs, forms and text whose name holds a sensitive word.
	paramPattern = regexp.MustCompile(`(?im)((?:^|[?&;\s"'])[\w.\-\[\]]*(?:` + paramWords + `)[\w.\-\[\]]*=)[^&#\s"'<>;]+`)
	// jsonPattern matches JSON members whose name holds a sensitive word and whose value is a string or number.
	jsonPattern = regexp.MustCompile(`(?i)("[^"\\]*(?:` + paramWords + `)[^"\\]*"\s*:\s*)(?:"(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*)`)
	// headerLinePattern matches header lines of raw HTTP text (evidence, recorded requests) whose name is
	// sensitive.
	headerLinePattern = regexp.MustCompile(`(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|[\w-]*(?:token|secret|session|auth|key)[\w-]*)[ \t]*:[ \t]*)[^\r\n]+`)
)

// masker masks a run's outgoing data: credential headers, sensitive parameters, JWTs and every literal
// credential or session value of the run's identities.
type masker struct {
	mu       sync.RWMutex
	secrets  map[string]bool
	headers  map[string]bool // further header names to mask (the identities' custom headers)
	replacer *strings.Replacer
}

func newMasker() *masker {
	return &masker{secrets: map[string]bool{}, headers: map[string]bool{}}
}

// addSecret adds credential or session values, with their URL, JSON and base64 encodings.
func (m *masker) addSecret(values ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for _, v := range values {
		if len(v) < minSecret {
			continue
		}
		quoted, _ := json.Marshal(v)
		for _, form := range []string{
			v, url.QueryEscape(v), url.PathEscape(v), string(quoted[1 : len(quoted)-1]),
			base64.StdEncoding.EncodeToString([]byte(v)), base64.RawURLEncoding.EncodeToString([]byte(v)),
		} {
			if len(form) >= minSecret && !m.secrets[form] {
				m.secrets[form] = true
				changed = true
			}
		}
	}
	if !changed {
		return
	}
	list := make([]string, 0, len(m.secrets))
	for s := range m.secrets {
		list = append(list, s)
	}
	// Longest first: the replacer tries its pairs in order at each position, so a longer secret that contains
	// a shorter one is masked whole.
	slices.SortFunc(list, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	pairs := make([]string, 0, 2*len(list))
	for _, s := range list {
		pairs = append(pairs, s, masked)
	}
	m.replacer = strings.NewReplacer(pairs...)
}

// addHeader marks a header name whose values are masked.
func (m *masker) addHeader(name string) {
	m.mu.Lock()
	m.headers[strings.ToLower(name)] = true
	m.mu.Unlock()
}

// String masks text: literal secrets, JWTs, sensitive parameters, JSON members and header lines.
func (m *masker) String(s string) string {
	if s == "" {
		return s
	}
	m.mu.RLock()
	r := m.replacer
	m.mu.RUnlock()
	if r != nil {
		s = r.Replace(s)
	}
	s = jwtPattern.ReplaceAllString(s, masked)
	s = headerLinePattern.ReplaceAllString(s, "${1}"+masked)
	s = jsonPattern.ReplaceAllString(s, `${1}"`+masked+`"`)
	return paramPattern.ReplaceAllString(s, "${1}"+masked)
}

// sensitiveHeader reports whether a header's values are masked whole.
func (m *masker) sensitiveHeader(name string) bool {
	n := strings.ToLower(name)
	if alwaysMaskedHeaders[n] {
		return true
	}
	m.mu.RLock()
	custom := m.headers[n]
	m.mu.RUnlock()
	if custom {
		return true
	}
	for _, w := range sensitiveHeaderWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// HeaderValue masks one header value.
func (m *masker) HeaderValue(name, value string) string {
	if m.sensitiveHeader(name) {
		return masked
	}
	return m.String(value)
}

// Header returns the header with lower-case names, multiple values joined by ", ", masked.
func (m *masker) Header(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for name, values := range h {
		masked := make([]string, len(values))
		for i, v := range values {
			masked[i] = m.HeaderValue(name, v)
		}
		out[strings.ToLower(name)] = strings.Join(masked, ", ")
	}
	return out
}

// Any masks every string inside a JSON-like value (maps, slices, strings), returning a masked copy.
func (m *masker) Any(v any) any {
	switch x := v.(type) {
	case string:
		return m.String(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if m.sensitiveHeader(k) && isString(val) {
				out[k] = masked
				continue
			}
			out[k] = m.Any(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = m.Any(val)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, val := range x {
			out[i] = m.String(val)
		}
		return out
	default:
		return v
	}
}

func isString(v any) bool {
	_, ok := v.(string)
	return ok
}
