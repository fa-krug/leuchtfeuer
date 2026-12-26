// Package dynamic brings every result of a dynamic test (ZAP, Nuclei, the authentication checks) into one
// SARIF shape:
//
//   - a logical location of kind "resource" named "<METHOD> <route template>", e.g. "GET /users/{id}";
//   - the route template from OpenAPI, or by collapsing numeric, UUID and hash path segments;
//   - the parameter (name and place) as properties;
//   - webRequest / webResponse carrying the masked traffic;
//   - no physical location: the target URL is never stored as if it were a file. The handler in the code,
//     where known, is a related location.
//
// Build normalizes the run like any other (normalize.Run with the run's category), so its fingerprints use
// the route variant of leuchtfeuer/v1: tool \0 ruleId \0 "" \0 sha256(<METHOD route> \0 place \0 name).
package dynamic

import "github.com/fa-krug/leuchtfeuer/cli/internal/normalize"

// CategoryDAST is the catalog category of dynamic results.
const CategoryDAST = "dast"

// Property keys of a dynamic result (SARIF result properties).
const (
	RouteKey       = normalize.RouteKey       // "<METHOD> <route template>"
	ParameterKey   = normalize.ParameterKey   // the parameter's name ("" when none)
	ParameterInKey = normalize.ParameterInKey // query | body | header | cookie | path | ""
	SeverityKey    = "leuchtfeuer/severity"   // critical | high | medium | low | info (optional)
	EvidenceKey    = "leuchtfeuer/evidence"   // what the tool observed (masked by the caller)
)

// ResourceKind is the logical location kind of a route.
const ResourceKind = "resource"

// ParameterPlaces are the places a parameter can be in.
var ParameterPlaces = []string{"query", "body", "header", "cookie", "path"}

// Header is one HTTP header of recorded traffic (already masked).
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Request is a recorded (masked) HTTP request.
type Request struct {
	Method string `json:"method"`
	// Target is the path and query relative to the target's base URL. An absolute URL is accepted too (the
	// importers keep the one the tool wrote): Build drops its scheme, host, port and the base path.
	Target  string   `json:"target"`
	Headers []Header `json:"headers,omitempty"`
	Body    string   `json:"body,omitempty"`
	Version string   `json:"version,omitempty"` // HTTP version, e.g. "1.1" (optional)
}

// Response is a recorded (masked) HTTP response.
type Response struct {
	StatusCode   int      `json:"statusCode"`
	Headers      []Header `json:"headers,omitempty"`
	Body         string   `json:"body,omitempty"`
	Version      string   `json:"version,omitempty"`      // HTTP version, e.g. "1.1" (optional)
	ReasonPhrase string   `json:"reasonPhrase,omitempty"` // optional; default: the status code's text
}

// Handler is the place in the code that serves a route (a related location of the result).
type Handler struct {
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
}

// Result is one dynamic result before it becomes SARIF. Callers mask Request, Response and Evidence before.
type Result struct {
	RuleID      string
	RuleName    string
	RuleHelp    string // the rule's description and solution (Markdown allowed)
	HelpURI     string
	Message     string
	Level       string // error | warning | note
	Severity    string // critical | high | medium | low | info; empty: derived from Level
	CWE         []string
	Tags        []string // e.g. "WSTG-SESS-10", "OWASP-A01"
	Method      string   // HTTP method, upper case
	URL         string   // full URL or path (with query) of the request
	Parameter   string
	ParameterIn string // one of ParameterPlaces or ""
	Evidence    string
	Request     *Request
	Response    *Response
	Handler     *Handler
	Properties  map[string]any // further properties
}

// Options of one run.
type Options struct {
	Tool        string // catalog tool id: zap, nuclei, leuchtfeuer-authcheck
	ToolName    string // the driver's display name
	ToolVersion string
	InfoURI     string
	Category    string // CategoryDAST
	// BaseURL is the target's base URL: its scheme, host and port are dropped from every URL and its path is a
	// prefix that routes do not include.
	BaseURL string
	// Templates are the target's OpenAPI path templates ("/users/{id}", relative to BaseURL's path).
	Templates []string
	// Failed marks the run as not successful (executionSuccessful false) with this reason: a tool that failed,
	// a target that could not be reached or a cancelled run. Ingest then fixes nothing for the tool.
	Failed string
	// RunProperties are set as the run's properties after normalization (which drops tool-provided run
	// properties), e.g. "leuchtfeuer/outcomes" of the authentication checks. Strings are scrubbed of the
	// target's host like every other value.
	RunProperties map[string]any
}
