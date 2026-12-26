package dynamic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestImportZAP(t *testing.T) {
	t.Parallel()
	results, err := ImportZAP(readTestdata(t, "zap.json"))
	if err != nil {
		t.Fatal(err)
	}
	// 3 XSS instances, 1 cookie, 1 header, 1 informational; the false positive (confidence 0) is dropped.
	if len(results) != 6 {
		t.Fatalf("%d results, want 6: %+v", len(results), results)
	}
	for _, r := range results {
		if r.RuleID == "zap/10202-1" {
			t.Fatal("an alert ZAP marked as false positive must be dropped")
		}
	}
	xss := results[0]
	if xss.RuleID != "zap/40012" || xss.Severity != "high" || xss.Method != "GET" || xss.Parameter != "q" || xss.ParameterIn != "query" {
		t.Fatalf("xss: %+v", xss)
	}
	if xss.HelpURI != "https://www.zaproxy.org/docs/alerts/40012/" || len(xss.CWE) != 1 || xss.CWE[0] != "CWE-79" || xss.Tags[0] != "WASC-8" {
		t.Fatalf("xss rule data: %+v", xss)
	}
	if strings.Contains(xss.RuleHelp, "<p>") || !strings.Contains(xss.RuleHelp, "user's browser") ||
		!strings.Contains(xss.RuleHelp, "Solution:\nPhase: Architecture and Design\nUse a vetted library") ||
		!strings.Contains(xss.RuleHelp, "References:\n- https://owasp.org/www-community/attacks/xss/\n- https://cwe.mitre.org/data/definitions/79.html") {
		t.Fatalf("help without HTML: %q", xss.RuleHelp)
	}
	if xss.Request == nil || xss.Request.Method != "GET" || xss.Request.Version != "1.1" || xss.Response == nil || xss.Response.StatusCode != 200 || xss.Response.ReasonPhrase != "OK" {
		t.Fatalf("traffic of traditional-json-plus: %+v %+v", xss.Request, xss.Response)
	}
	if xss.Properties["attack"] != "<script>alert(1);</script>" || xss.Properties["confidence"] != "medium" {
		t.Fatalf("properties: %+v", xss.Properties)
	}
	if post := results[2]; post.Method != "POST" || post.ParameterIn != "body" {
		t.Fatalf("a POST parameter outside the query is in the body: %+v", post)
	}
	if cookie := results[3]; cookie.RuleID != "zap/10010" || cookie.ParameterIn != "cookie" || cookie.Severity != "low" {
		t.Fatalf("cookie: %+v", cookie)
	}
	if header := results[4]; header.ParameterIn != "header" || header.Severity != "low" {
		t.Fatalf("header (numeric riskcode): %+v", header)
	}
	info := results[5]
	if info.Severity != "info" || len(info.CWE) != 0 || len(info.Tags) != 0 || info.Parameter != "" || info.ParameterIn != "" {
		t.Fatalf("informational alert without CWE and WASC: %+v", info)
	}
	if !strings.Contains(info.RuleHelp, "- one\n- two") {
		t.Fatalf("list items: %q", info.RuleHelp)
	}
}

func TestImportZAPAlertRefFallsBackToPluginID(t *testing.T) {
	t.Parallel()
	report := `{"site":[{"@name":"https://h.example","alerts":[{"pluginid":10038,"alert":"CSP Header Not Set","riskcode":"2","confidence":"3","instances":[{"uri":"","method":"","param":""}]}]}]}`
	results, err := ImportZAP([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].RuleID != "zap/10038" || results[0].URL != "https://h.example" || results[0].Method != "GET" {
		t.Fatalf("%+v", results)
	}
}

func TestImportZAPRefusesBrokenReports(t *testing.T) {
	t.Parallel()
	if _, err := ImportZAP([]byte("<html>")); err == nil {
		t.Fatal("a broken report must fail")
	}
	results, err := ImportZAP([]byte(`{"site":[]}`))
	if err != nil || len(results) != 0 || results == nil {
		t.Fatalf("an empty report gives no results: %v %v", results, err)
	}
}

func TestStripHTML(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, in, want string }{
		{name: "paragraphs", in: "<p>a</p><p>b &amp; c</p>", want: "a\nb & c"},
		{name: "breaks", in: "a<br/>b<BR>c", want: "a\nb\nc"},
		{name: "list", in: "<ul><li>x</li><li>y</li></ul>", want: "- x\n- y"},
		{name: "blank runs", in: "<p>a</p>\n\n\n\n<p>b</p>", want: "a\n\nb"},
		{name: "empty", in: "  ", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := stripHTML(tt.in); got != tt.want {
				t.Errorf("stripHTML(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
