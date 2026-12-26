package dynamic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// NucleiTemplatesURI is where a template's documentation lives when the template names no reference.
const NucleiTemplatesURI = "https://github.com/projectdiscovery/nuclei-templates"

// maxNucleiLine is the longest line of Nuclei's JSON lines output the importer reads (a record carries
// the raw request and response).
const maxNucleiLine = 32 << 20

// stringList is a value Nuclei writes as a list of strings, one string (sometimes comma separated) or null.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*l = nil
		return nil
	case b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*l = splitList(s)
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	*l = list
	return nil
}

func splitList(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type nucleiRecord struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string     `json:"name"`
		Severity       string     `json:"severity"`
		Description    string     `json:"description"`
		Remediation    string     `json:"remediation"`
		Reference      stringList `json:"reference"`
		Tags           stringList `json:"tags"`
		Classification struct {
			CWEID stringList `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	Type             string     `json:"type"`
	Host             string     `json:"host"`
	URL              string     `json:"url"`
	MatchedAt        string     `json:"matched-at"`
	Request          string     `json:"request"`
	Response         string     `json:"response"`
	MatcherName      string     `json:"matcher-name"`
	ExtractorName    string     `json:"extractor-name"`
	ExtractedResults stringList `json:"extracted-results"`
	FuzzingParameter string     `json:"fuzzing_parameter"`
	FuzzingPosition  string     `json:"fuzzing_position"`
	FuzzingMethod    string     `json:"fuzzing_method"`
}

// ImportNuclei reads Nuclei's JSON lines output (-jsonl).
//
// Every line is one result. Rule id: "nuclei/<template-id>", with ":<matcher-name>" when the match names
// its matcher (a template with several matchers reports each as its own rule). Severity is the template's
// (unknown becomes info). The parameter comes from a DAST template's fuzzing_parameter and
// fuzzing_position. Results of templates that are not HTTP (ssl, dns, network) get the protocol as their
// method ("SSL /"), since they have no HTTP route. The curl command, the IP and the timestamp are dropped.
func ImportNuclei(jsonl []byte) ([]Result, error) {
	out := []Result{}
	sc := bufio.NewScanner(bytes.NewReader(jsonl))
	sc.Buffer(make([]byte, 0, 64<<10), maxNucleiLine)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var rec nucleiRecord
		if err := json.Unmarshal(b, &rec); err != nil {
			return nil, fmt.Errorf("nuclei jsonl line %d: %w", line, err)
		}
		if strings.TrimSpace(rec.TemplateID) == "" {
			return nil, fmt.Errorf("nuclei jsonl line %d: no template-id", line)
		}
		out = append(out, nucleiResult(&rec))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("nuclei jsonl: %w", err)
	}
	return out, nil
}

func nucleiResult(rec *nucleiRecord) Result {
	id := strings.TrimSpace(rec.TemplateID)
	ruleID := "nuclei/" + id
	if m := strings.TrimSpace(rec.MatcherName); m != "" {
		ruleID += ":" + m
	}
	name := strings.TrimSpace(rec.Info.Name)
	if name == "" {
		name = id
	}
	sev := strings.ToLower(strings.TrimSpace(rec.Info.Severity))
	if !slices.Contains(severities, sev) {
		sev = "info"
	}
	target := rec.MatchedAt
	if target == "" {
		target = rec.URL
	}
	if target == "" {
		target = rec.Host
	}
	typ := strings.ToLower(strings.TrimSpace(rec.Type))
	var req *Request
	if rec.Request != "" {
		head, body := splitRawMessage(rec.Request)
		req = parseRawRequest(head, body, target)
	}
	var resp *Response
	if rec.Response != "" {
		head, body := splitRawMessage(rec.Response)
		resp = parseRawResponse(head, body)
	}
	method := ""
	switch {
	case typ != "" && typ != "http":
		method = strings.ToUpper(typ)
	case req != nil && req.Method != "":
		method = req.Method
	case rec.FuzzingMethod != "":
		method = strings.ToUpper(rec.FuzzingMethod)
	default:
		method = http.MethodGet
	}
	if typ != "" && typ != "http" {
		req, resp = nil, nil // raw protocol exchanges are not HTTP messages
	}
	param := strings.TrimSpace(rec.FuzzingParameter)
	place := strings.ToLower(strings.TrimSpace(rec.FuzzingPosition))
	if !slices.Contains(ParameterPlaces, place) {
		place = ""
	}
	msg := name
	if m := strings.TrimSpace(rec.MatcherName); m != "" {
		msg += " [" + m + "]"
	}
	if param != "" {
		msg += " (" + place + " parameter " + param + ")"
	}
	var cwe []string
	for _, c := range rec.Info.Classification.CWEID {
		if t := CWETag(c); t != "" {
			cwe = append(cwe, t)
		}
	}
	tags := make([]string, 0, len(rec.Info.Tags))
	for _, t := range rec.Info.Tags {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	props := map[string]any{"template": id}
	if typ != "" {
		props["protocol"] = typ
	}
	return Result{
		RuleID:      ruleID,
		RuleName:    name,
		RuleHelp:    nucleiHelp(rec),
		HelpURI:     nucleiHelpURI(rec.Info.Reference),
		Message:     msg,
		Severity:    sev,
		CWE:         cwe,
		Tags:        tags,
		Method:      method,
		URL:         target,
		Parameter:   param,
		ParameterIn: place,
		Evidence:    strings.Join(rec.ExtractedResults, "\n"),
		Request:     req,
		Response:    resp,
		Properties:  props,
	}
}

func nucleiHelp(rec *nucleiRecord) string {
	var parts []string
	if d := strings.TrimSpace(rec.Info.Description); d != "" {
		parts = append(parts, d)
	}
	if r := strings.TrimSpace(rec.Info.Remediation); r != "" {
		parts = append(parts, "Remediation:\n"+r)
	}
	var refs []string
	for _, r := range rec.Info.Reference {
		if r = strings.TrimSpace(r); r != "" {
			refs = append(refs, r)
		}
	}
	if len(refs) > 0 {
		parts = append(parts, "References:\n- "+strings.Join(refs, "\n- "))
	}
	return strings.Join(parts, "\n\n")
}

// nucleiHelpURI is the template's first http(s) reference, else the templates repository.
func nucleiHelpURI(refs []string) string {
	for _, r := range refs {
		if u, err := url.Parse(strings.TrimSpace(r)); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			return u.String()
		}
	}
	return NucleiTemplatesURI
}
