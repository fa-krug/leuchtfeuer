package dynamic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ZAPAlertsURI is the documentation of ZAP's alerts; a rule's helpUri is ZAPAlertsURI + alertRef + "/".
const ZAPAlertsURI = "https://www.zaproxy.org/docs/alerts/"

// zapString is a value ZAP writes as a string or a number.
type zapString string

func (z *zapString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		*z = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*z = zapString(s)
		return nil
	}
	*z = zapString(string(b))
	return nil
}

type zapReport struct {
	Site []struct {
		Name   string     `json:"@name"`
		Alerts []zapAlert `json:"alerts"`
	} `json:"site"`
}

type zapAlert struct {
	PluginID   zapString     `json:"pluginid"`
	AlertRef   zapString     `json:"alertRef"`
	Alert      string        `json:"alert"`
	Name       string        `json:"name"`
	RiskCode   zapString     `json:"riskcode"`
	Confidence zapString     `json:"confidence"`
	RiskDesc   string        `json:"riskdesc"`
	Desc       string        `json:"desc"`
	Solution   string        `json:"solution"`
	OtherInfo  string        `json:"otherinfo"`
	Reference  string        `json:"reference"`
	CWEID      zapString     `json:"cweid"`
	WASCID     zapString     `json:"wascid"`
	Instances  []zapInstance `json:"instances"`
}

type zapInstance struct {
	URI       string `json:"uri"`
	Method    string `json:"method"`
	Param     string `json:"param"`
	Attack    string `json:"attack"`
	Evidence  string `json:"evidence"`
	OtherInfo string `json:"otherinfo"`
	// The traditional-json-plus template also records the messages.
	RequestHeader  string `json:"request-header"`
	RequestBody    string `json:"request-body"`
	ResponseHeader string `json:"response-header"`
	ResponseBody   string `json:"response-body"`
}

// zapConfidence names ZAP's confidence levels (0 is "false positive", which is never reported).
var zapConfidence = map[string]string{"1": "low", "2": "medium", "3": "high", "4": "confirmed"}

// ImportZAP reads a ZAP report in the traditional-json format (it names the parameter of each instance,
// which ZAP's SARIF report does not).
//
// Every instance of an alert is one result. Rule id: "zap/<alertRef>" (ZAP's stable id of an alert, the
// plugin id with a "-n" suffix for plugins that raise several alerts, e.g. "zap/10202-1"), "zap/<pluginid>"
// when the report has no alertRef. Severity from riskcode (3 high, 2 medium, 1 low, 0 info); alerts ZAP
// marked as false positives (confidence 0) are dropped. The parameter's place: query when the URL's query
// has it, cookie or header when the alert or its other info says so, else body for POST, PUT and PATCH,
// else query. The rule's help is ZAP's description, solution and references without their HTML.
func ImportZAP(report []byte) ([]Result, error) {
	var rep zapReport
	if err := json.Unmarshal(bytes.TrimSpace(report), &rep); err != nil {
		return nil, fmt.Errorf("zap traditional-json: %w", err)
	}
	out := []Result{}
	for _, site := range rep.Site {
		for _, a := range site.Alerts {
			if strings.TrimSpace(string(a.Confidence)) == "0" {
				continue
			}
			out = append(out, zapResults(a, site.Name)...)
		}
	}
	return out, nil
}

func zapResults(a zapAlert, site string) []Result {
	ref := strings.TrimSpace(string(a.AlertRef))
	if ref == "" {
		ref = strings.TrimSpace(string(a.PluginID))
	}
	if ref == "" {
		ref = "unknown"
	}
	name := strings.TrimSpace(a.Alert)
	if name == "" {
		name = strings.TrimSpace(a.Name)
	}
	if name == "" {
		name = "ZAP alert " + ref
	}
	sev := zapSeverity(string(a.RiskCode))
	help := zapHelp(a)
	var cwe []string
	if c := CWETag(string(a.CWEID)); c != "" {
		cwe = []string{c}
	}
	var tags []string
	if w := zapWASC(string(a.WASCID)); w != "" {
		tags = []string{w}
	}
	conf := zapConfidence[strings.TrimSpace(string(a.Confidence))]
	out := make([]Result, 0, len(a.Instances))
	for _, in := range a.Instances {
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		if method == "" {
			method = http.MethodGet
		}
		uri := in.URI
		if uri == "" {
			uri = site
		}
		param := strings.TrimSpace(in.Param)
		place := ""
		if param != "" {
			place = zapPlace(param, uri, method, name+" "+a.OtherInfo+" "+in.OtherInfo)
		}
		msg := name
		if param != "" {
			msg += " (" + place + " parameter " + param + ")"
		}
		props := map[string]any{}
		if in.Attack != "" {
			props["attack"] = in.Attack
		}
		if oi := stripHTML(in.OtherInfo); oi != "" {
			props["otherInfo"] = oi
		}
		if conf != "" {
			props["confidence"] = conf
		}
		res := Result{
			RuleID:      "zap/" + ref,
			RuleName:    name,
			RuleHelp:    help,
			HelpURI:     ZAPAlertsURI + url.PathEscape(ref) + "/",
			Message:     msg,
			Severity:    sev,
			CWE:         cwe,
			Tags:        tags,
			Method:      method,
			URL:         uri,
			Parameter:   param,
			ParameterIn: place,
			Evidence:    in.Evidence,
			Properties:  props,
		}
		if in.RequestHeader != "" {
			res.Request = parseRawRequest(in.RequestHeader, in.RequestBody, uri)
		}
		if in.ResponseHeader != "" {
			res.Response = parseRawResponse(in.ResponseHeader, in.ResponseBody)
		}
		out = append(out, res)
	}
	return out
}

func zapSeverity(code string) string {
	switch strings.TrimSpace(code) {
	case "3":
		return "high"
	case "2":
		return "medium"
	case "1":
		return "low"
	}
	return "info"
}

func zapWASC(id string) string {
	n, err := strconv.Atoi(strings.TrimSpace(id))
	if err != nil || n <= 0 {
		return ""
	}
	return "WASC-" + strconv.Itoa(n)
}

// zapPlace decides where a parameter of a ZAP instance is.
func zapPlace(param, uri, method, context string) string {
	if u, err := url.Parse(uri); err == nil && u.Query().Has(param) {
		return "query"
	}
	ctx := strings.ToLower(context)
	switch {
	case strings.Contains(ctx, "cookie"):
		return "cookie"
	case strings.Contains(ctx, "header"):
		return "header"
	}
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return "body"
	}
	return "query"
}

func zapHelp(a zapAlert) string {
	var parts []string
	if d := stripHTML(a.Desc); d != "" {
		parts = append(parts, d)
	}
	if s := stripHTML(a.Solution); s != "" {
		parts = append(parts, "Solution:\n"+s)
	}
	if refs := zapReferences(a.Reference); len(refs) > 0 {
		parts = append(parts, "References:\n- "+strings.Join(refs, "\n- "))
	}
	return strings.Join(parts, "\n\n")
}

func zapReferences(ref string) []string {
	var out []string
	for line := range strings.SplitSeq(stripHTML(ref), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

var (
	htmlBreak = regexp.MustCompile(`(?i)<\s*(?:br\s*/?|/p|/li|/div|/h[1-6]|/tr)\s*>`)
	htmlItem  = regexp.MustCompile(`(?i)<\s*li[^>]*>`)
	htmlTag   = regexp.MustCompile(`<[^>]*>`)
	blankRun  = regexp.MustCompile(`\n{3,}`)
)

// stripHTML turns ZAP's HTML snippets into plain text: block ends become line breaks, list items "- ",
// other tags are removed and entities decoded.
func stripHTML(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	s = htmlBreak.ReplaceAllString(s, "\n")
	s = htmlItem.ReplaceAllString(s, "- ")
	s = htmlTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	s = blankRun.ReplaceAllString(strings.Join(lines, "\n"), "\n\n")
	return strings.TrimSpace(s)
}

// parseRawRequest parses a raw request head ("GET /x HTTP/1.1\r\nHeader: v…") and its body. The target is
// made absolute with the origin of fallbackURL when the request line has a path only, so Build can make it
// relative to the target's base path.
func parseRawRequest(head, body, fallbackURL string) *Request {
	lines := splitHeadLines(head)
	if len(lines) == 0 {
		return nil
	}
	req := &Request{Body: body}
	fields := strings.Fields(lines[0])
	if len(fields) >= 2 {
		req.Method = strings.ToUpper(fields[0])
		req.Target = fields[1]
	}
	if len(fields) >= 3 {
		req.Version = httpVersion(fields[2])
	}
	req.Headers = parseHeaderLines(lines[1:])
	if strings.HasPrefix(req.Target, "/") {
		if u, err := url.Parse(fallbackURL); err == nil && u.Scheme != "" && u.Host != "" {
			req.Target = u.Scheme + "://" + u.Host + req.Target
		}
	}
	return req
}

// parseRawResponse parses a raw response head ("HTTP/1.1 200 OK\r\nHeader: v…") and its body.
func parseRawResponse(head, body string) *Response {
	lines := splitHeadLines(head)
	if len(lines) == 0 {
		return nil
	}
	resp := &Response{Body: body}
	proto, rest, _ := strings.Cut(strings.TrimSpace(lines[0]), " ")
	resp.Version = httpVersion(proto)
	code, reason, _ := strings.Cut(strings.TrimSpace(rest), " ")
	resp.StatusCode, _ = strconv.Atoi(code)
	resp.ReasonPhrase = strings.TrimSpace(reason)
	resp.Headers = parseHeaderLines(lines[1:])
	return resp
}

// splitRawMessage splits a raw HTTP message into its head and body.
func splitRawMessage(raw string) (head, body string) {
	raw = strings.TrimLeft(raw, "\r\n")
	if h, b, ok := strings.Cut(raw, "\r\n\r\n"); ok {
		return h, b
	}
	if h, b, ok := strings.Cut(raw, "\n\n"); ok {
		return h, b
	}
	return raw, ""
}

func splitHeadLines(head string) []string {
	head = strings.TrimSpace(strings.ReplaceAll(head, "\r\n", "\n"))
	if head == "" {
		return nil
	}
	return strings.Split(head, "\n")
}

func parseHeaderLines(lines []string) []Header {
	var out []Header
	for _, l := range lines {
		name, value, ok := strings.Cut(l, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		out = append(out, Header{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
	}
	return out
}

// httpVersion returns "1.1" for "HTTP/1.1" ("" when it is not an HTTP version).
func httpVersion(proto string) string {
	v, ok := strings.CutPrefix(strings.ToUpper(strings.TrimSpace(proto)), "HTTP/")
	if !ok {
		return ""
	}
	return v
}
