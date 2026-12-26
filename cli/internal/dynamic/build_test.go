package dynamic

import (
	"bytes"
	"flag"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

var update = flag.Bool("update", false, "rewrite golden files")

const stagingBase = "https://staging.example.com/app"

func zapOpts(base string) Options {
	return Options{
		Tool:        "zap",
		ToolName:    "ZAP",
		ToolVersion: "2.17.0",
		InfoURI:     "https://www.zaproxy.org",
		Category:    CategoryDAST,
		BaseURL:     base,
		Templates:   []string{"/orders/{orderId}", "/api/users/{userId}"},
	}
}

func importedZAP(t *testing.T, host string) []Result {
	t.Helper()
	report := readTestdata(t, "zap.json")
	if host != "" {
		report = bytes.ReplaceAll(report, []byte("https://staging.example.com:443"), []byte(host))
		report = bytes.ReplaceAll(report, []byte("https://staging.example.com"), []byte(host))
	}
	results, err := ImportZAP(report)
	if err != nil {
		t.Fatal(err)
	}
	return results
}

func canonical(t *testing.T, l *sarif.Log) []byte {
	t.Helper()
	b, err := normalize.Canonical(l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func build(t *testing.T, results []Result, opts Options) *sarif.Log {
	t.Helper()
	l, err := Build(results, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Runs) != 1 {
		t.Fatalf("%d runs, want 1", len(l.Runs))
	}
	return l
}

func fingerprints(l *sarif.Log) []string {
	var out []string
	for _, r := range l.Runs[0].Results {
		out = append(out, r.PartialFingerprints[normalize.FingerprintKey])
	}
	return out
}

func TestBuildZAPGolden(t *testing.T) {
	t.Parallel()
	l := build(t, importedZAP(t, ""), zapOpts(stagingBase))
	out := canonical(t, l)
	golden := filepath.Join("testdata", "zap.golden.sarif.json")
	if *update {
		if err := os.WriteFile(golden, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run `go test ./internal/dynamic -update`)", err)
	}
	if !bytes.Equal(bytes.TrimSuffix(want, []byte("\n")), out) {
		t.Fatalf("output differs from golden file:\n got: %s\nwant: %s", out, want)
	}
}

func TestBuildShape(t *testing.T) {
	t.Parallel()
	l := build(t, importedZAP(t, ""), zapOpts(stagingBase))
	run := l.Runs[0]
	if run.Tool.Driver.Name != "ZAP" || run.Tool.Driver.Version != "2.17.0" || run.Tool.Driver.InformationURI != "https://www.zaproxy.org" {
		t.Fatalf("driver: %+v", run.Tool.Driver)
	}
	if !run.Succeeded() {
		t.Fatal("a run without Failed is successful")
	}
	// The two XSS instances on GET /search with q are one finding; the POST to /orders/42 is another.
	routes := map[string]bool{}
	for _, r := range run.Results {
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation != nil || len(r.Locations[0].LogicalLocations) != 1 {
			t.Fatalf("locations: %+v", r.Locations)
		}
		ll := r.Locations[0].LogicalLocations[0]
		if ll.Kind != ResourceKind || ll.Name != r.Properties[RouteKey] {
			t.Fatalf("logical location %+v, route %v", ll, r.Properties[RouteKey])
		}
		if r.PartialFingerprints[normalize.FingerprintKey] == "" {
			t.Fatal("fingerprint missing")
		}
		routes[r.RuleID+" "+ll.Name+" "+r.Properties[ParameterKey].(string)] = true
	}
	want := []string{
		"zap/10010 GET / prefs",
		"zap/10021 GET /api/users/{userId} x-content-type-options",
		"zap/10096 GET / ",
		"zap/40012 GET /search q",
		"zap/40012 POST /orders/{orderId} note",
	}
	if got := slices.Sorted(func(yield func(string) bool) {
		for k := range routes {
			if !yield(k) {
				return
			}
		}
	}); !slices.Equal(got, want) {
		t.Fatalf("results %q, want %q", got, want)
	}
	xss := run.Rule("zap/40012")
	tags, _ := xss.Properties["tags"].([]string)
	if xss.Name != "Cross Site Scripting (Reflected)" || xss.HelpURI == "" || xss.Help == nil ||
		!slices.Equal(tags, []string{"CWE-79", "WASC-8", "security"}) || xss.Properties["security-severity"] != "8.0" {
		t.Fatalf("rule: %+v %+v", xss, xss.Properties)
	}
	if info := run.Rule("zap/10096"); info.Properties["security-severity"] != nil || info.DefaultConfiguration.Level != sarif.LevelNote {
		t.Fatalf("informational rule: %+v", info)
	}
	for _, r := range run.Results {
		if r.RuleID != "zap/40012" || r.Properties[RouteKey] != "GET /search" {
			continue
		}
		if r.Level != sarif.LevelError || r.Properties[SeverityKey] != "high" || r.Properties[ParameterInKey] != "query" {
			t.Fatalf("xss result: %+v", r)
		}
		if r.WebRequest == nil || r.WebRequest.Target != "/search?q=%3Cscript%3E" || r.WebRequest.Method != "GET" || r.WebRequest.Version != "1.1" {
			t.Fatalf("webRequest: %+v", r.WebRequest)
		}
		if _, ok := r.WebRequest.Headers["Host"]; ok || r.WebRequest.Headers["Cookie"] != "****" {
			t.Fatalf("request headers: %+v", r.WebRequest.Headers)
		}
		if r.WebResponse == nil || r.WebResponse.StatusCode != 200 || r.WebResponse.ReasonPhrase != "OK" ||
			!strings.Contains(r.WebResponse.Body.Text, "on "+TargetPlaceholder+"</html>") {
			t.Fatalf("webResponse: %+v", r.WebResponse)
		}
	}
	out := string(canonical(t, l))
	if strings.Contains(out, "staging.example.com") || strings.Contains(out, ":443") {
		t.Error("the target's host appears in the output")
	}
	if strings.Contains(out, `"physicalLocation"`) {
		t.Error("dynamic results must have no physical location")
	}
}

func TestBuildDeterministic(t *testing.T) {
	t.Parallel()
	results := importedZAP(t, "")
	nuclei, err := ImportNuclei(readTestdata(t, "nuclei.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	opts := zapOpts(stagingBase)
	ref := canonical(t, build(t, append(slices.Clone(results), nuclei...), opts))
	rng := rand.New(rand.NewSource(7))
	for i := range 20 {
		in := append(slices.Clone(results), nuclei...)
		rng.Shuffle(len(in), func(a, b int) { in[a], in[b] = in[b], in[a] })
		if got := canonical(t, build(t, in, opts)); !bytes.Equal(got, ref) {
			t.Fatalf("shuffle %d changed the output:\n%s\n%s", i, got, ref)
		}
	}
	// The built log is normalized: normalizing it again changes nothing.
	l, err := sarif.Parse(ref)
	if err != nil {
		t.Fatal(err)
	}
	normalize.Run(l.Runs[0], normalize.Options{Tool: "zap", Category: CategoryDAST})
	if got := canonical(t, l); !bytes.Equal(got, ref) {
		t.Fatalf("normalizing again changed the output:\n%s\n%s", got, ref)
	}
}

func TestBuildFingerprintsIgnoreHostPortAndPayload(t *testing.T) {
	t.Parallel()
	ref := fingerprints(build(t, importedZAP(t, ""), zapOpts(stagingBase)))
	moved := importedZAP(t, "http://10.20.0.5:8080")
	for i := range moved {
		moved[i].Evidence += " (other evidence)"
		if moved[i].Properties != nil {
			moved[i].Properties["attack"] = "other payload"
		}
	}
	got := build(t, moved, zapOpts("http://10.20.0.5:8080/app"))
	if !slices.Equal(fingerprints(got), ref) {
		t.Fatalf("host, port, payload or evidence changed the fingerprints:\n%v\n%v", fingerprints(got), ref)
	}
	if strings.Contains(string(canonical(t, got)), "10.20.0.5") {
		t.Fatal("the target's address appears in the output")
	}
}

func TestBuildHandler(t *testing.T) {
	t.Parallel()
	base := Result{RuleID: "leuchtfeuer-authcheck/idor", Message: "alice reads bob's order", Severity: "high", CWE: []string{"639"},
		Method: "GET", URL: "/api/orders/2", Handler: &Handler{File: "./src/orders.py", Line: 42}}
	opts := Options{Tool: "leuchtfeuer-authcheck", Category: CategoryDAST, BaseURL: stagingBase}
	l := build(t, []Result{base}, opts)
	res := l.Runs[0].Results[0]
	if len(res.RelatedLocations) != 1 {
		t.Fatalf("related locations: %+v", res.RelatedLocations)
	}
	pl := res.RelatedLocations[0].PhysicalLocation
	if pl.ArtifactLocation.URI != "src/orders.py" || pl.ArtifactLocation.URIBaseID != sarif.SrcRoot || pl.Region.StartLine != 42 {
		t.Fatalf("handler location: %+v %+v", pl.ArtifactLocation, pl.Region)
	}
	if res.Properties[RouteKey] != "GET /api/orders/{id}" || res.Properties[SeverityKey] != "high" || res.Level != sarif.LevelError {
		t.Fatalf("result: %+v", res)
	}
	moved := base
	moved.Handler = &Handler{File: "app/views/orders.py", Line: 7}
	if a, b := fingerprints(l), fingerprints(build(t, []Result{moved}, opts)); !slices.Equal(a, b) {
		t.Fatal("a changed handler changed the fingerprint")
	}
	outside := base
	outside.Handler = &Handler{File: "../../etc/passwd", Line: 1}
	if r := build(t, []Result{outside}, opts).Runs[0].Results[0]; len(r.RelatedLocations) != 0 {
		t.Fatalf("a handler outside the repository must be dropped: %+v", r.RelatedLocations)
	}
}

func TestBuildFailedRun(t *testing.T) {
	t.Parallel()
	opts := zapOpts(stagingBase)
	opts.Failed = "target https://staging.example.com/app unreachable"
	l := build(t, nil, opts)
	run := l.Runs[0]
	if run.Succeeded() || len(run.Invocations) != 1 || len(run.Invocations[0].ToolExecutionNotifications) != 1 {
		t.Fatalf("invocations: %+v", run.Invocations)
	}
	if msg := run.Invocations[0].ToolExecutionNotifications[0].Message.Text; msg != "target / unreachable" {
		t.Fatalf("notification %q", msg)
	}
	if run.Results == nil || len(run.Results) != 0 {
		t.Fatalf("results: %+v", run.Results)
	}
}

func TestBuildRunPropertiesAndScrubbing(t *testing.T) {
	t.Parallel()
	opts := Options{
		Tool: "leuchtfeuer-authcheck", Category: CategoryDAST, BaseURL: "https://staging.example.com:8443/app",
		RunProperties: map[string]any{"leuchtfeuer/outcomes": []map[string]string{{"rule_id": "authcheck/x", "status": "skipped", "reason": "see https://staging.example.com:8443/app/login"}}},
	}
	r := Result{
		RuleID: "authcheck/x", Message: "redirects to https://staging.example.com:8443/app/next?x=1 and http://STAGING.example.com/other",
		Method: "get", URL: "https://staging.example.com:8443/app/login",
		Request:  &Request{Target: "https://user:pw@staging.example.com:8443/app/login?next=https://staging.example.com:8443/app/x", Headers: []Header{{Name: "host", Value: "staging.example.com:8443"}, {Name: "Origin", Value: "https://staging.example.com:8443"}}},
		Response: &Response{StatusCode: 302, Headers: []Header{{Name: "Location", Value: "https://staging.example.com:8443/app/"}, {Name: "Set-Cookie", Value: "a=****"}, {Name: "set-cookie", Value: "b=****"}}, Body: strings.Repeat("x", MaxBody+10)},
		Properties: map[string]any{"note": struct {
			URL string `json:"url"`
		}{URL: "https://staging.example.com:8443/app/a"}},
	}
	l := build(t, []Result{r}, opts)
	res := l.Runs[0].Results[0]
	if res.Message.Text != "redirects to /next?x=1 and /other" {
		t.Fatalf("message %q", res.Message.Text)
	}
	if res.WebRequest.Target != "/login?next=/x" || res.WebRequest.Method != "GET" || res.WebRequest.Headers["Origin"] != "/" || len(res.WebRequest.Headers) != 1 {
		t.Fatalf("webRequest: %+v", res.WebRequest)
	}
	if res.WebResponse.Headers["Location"] != "/" || res.WebResponse.Headers["Set-Cookie"] != "a=****, b=****" || res.WebResponse.ReasonPhrase != "Found" {
		t.Fatalf("webResponse headers: %+v", res.WebResponse)
	}
	if body := res.WebResponse.Body.Text; len(body) > MaxBody || !strings.HasSuffix(body, truncatedMark) {
		t.Fatalf("body of %d bytes not clipped", len(body))
	}
	if res.Properties["note"].(map[string]any)["url"] != "/a" {
		t.Fatalf("properties: %+v", res.Properties)
	}
	out := string(canonical(t, l))
	if strings.Contains(strings.ToLower(out), "staging.example.com") || strings.Contains(out, "pw@") {
		t.Fatalf("the target's host or credentials appear in the output: %s", out)
	}
	if !strings.Contains(out, `"leuchtfeuer/outcomes":[{"reason":"see /login"`) {
		t.Fatalf("run properties: %s", out)
	}
}

func TestBuildSeverityAndLevel(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, severity, level, wantSev, wantLevel string }{
		{name: "severity only", severity: "Critical", wantSev: "critical", wantLevel: "error"},
		{name: "medium", severity: "medium", wantSev: "medium", wantLevel: "warning"},
		{name: "info", severity: "info", wantSev: "info", wantLevel: "note"},
		{name: "level only", level: "note", wantSev: "low", wantLevel: "note"},
		{name: "both", severity: "low", level: "error", wantSev: "low", wantLevel: "error"},
		{name: "neither", wantSev: "medium", wantLevel: "warning"},
		{name: "unknown values", severity: "severe", level: "fatal", wantSev: "medium", wantLevel: "warning"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if s, l := severityAndLevel(tt.severity, tt.level); s != tt.wantSev || l != tt.wantLevel {
				t.Errorf("severityAndLevel(%q, %q) = %q, %q, want %q, %q", tt.severity, tt.level, s, l, tt.wantSev, tt.wantLevel)
			}
		})
	}
}

func TestBuildKeepsHighestSeverityOfDuplicates(t *testing.T) {
	t.Parallel()
	a := Result{RuleID: "r", Severity: "low", Method: "GET", URL: "/orders/1", Parameter: "id", ParameterIn: "path"}
	b := a
	b.URL, b.Severity = "/orders/2", "high"
	for _, in := range [][]Result{{a, b}, {b, a}} {
		l := build(t, in, Options{Tool: "nuclei", Category: CategoryDAST})
		if n := len(l.Runs[0].Results); n != 1 {
			t.Fatalf("%d results, want one finding per rule, route and parameter", n)
		}
		if sev := l.Runs[0].Results[0].Properties[SeverityKey]; sev != "high" {
			t.Fatalf("kept severity %v, want high", sev)
		}
	}
}

func TestBuildRefusesBadOptions(t *testing.T) {
	t.Parallel()
	if _, err := Build(nil, Options{Category: CategoryDAST}); err == nil {
		t.Fatal("a run without tool must fail")
	}
	if _, err := Build(nil, Options{Tool: "zap", Category: "sast"}); err == nil {
		t.Fatal("a static category must fail")
	}
	if _, err := Build([]Result{{Message: "no rule"}}, Options{Tool: "zap"}); err == nil {
		t.Fatal("a result without rule id must fail")
	}
	if _, err := Build([]Result{{RuleID: "r", Properties: map[string]any{"f": func() {}}}}, Options{Tool: "zap"}); err == nil {
		t.Fatal("properties that are not JSON must fail")
	}
	l, err := Build(nil, Options{Tool: "zap"})
	if err != nil || l.Runs[0].Results == nil {
		t.Fatalf("an empty run with the default category: %v %+v", err, l)
	}
}

func TestCWETag(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"79": "CWE-79", "CWE-079": "CWE-79", "cwe-89": "CWE-89", "-1": "", "0": "", "": "", "none": ""} {
		if got := CWETag(in); got != want {
			t.Errorf("CWETag(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScrubber(t *testing.T) {
	t.Parallel()
	sc, err := newScrubber("https://staging.example.com/app")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, in, want string }{
		{name: "url below the base path", in: "see https://staging.example.com/app/x?y=1.", want: "see /x?y=1."},
		{name: "url with port and user", in: "(http://u:p@STAGING.example.com:8443/other)", want: "(/other)"},
		{name: "bare origin", in: `href="https://staging.example.com"`, want: `href="/"`},
		{name: "longer host is another host", in: "https://staging.example.com.evil.example/cb", want: "https://" + TargetPlaceholder + ".evil.example/cb"},
		{name: "other host stays", in: "https://cdn.example.com/x.js", want: "https://cdn.example.com/x.js"},
		{name: "bare host", in: "Domain=staging.example.com; Path=/", want: "Domain=" + TargetPlaceholder + "; Path=/"},
		{name: "subdomain stays", in: "api.staging.example.com", want: "api.staging.example.com"},
		{name: "two bare hosts", in: "staging.example.com,staging.example.com", want: TargetPlaceholder + "," + TargetPlaceholder},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := sc.text(tt.in); got != tt.want {
				t.Errorf("text(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
	// A single-label host (a compose service name) is only removed from URLs, never from words.
	single, err := newScrubber("http://app:8080/")
	if err != nil {
		t.Fatal(err)
	}
	if got := single.text("the app at http://app:8080/login"); got != "the app at /login" {
		t.Errorf("single-label host: %q", got)
	}
}
