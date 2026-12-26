package dynamic

import (
	"strings"
	"testing"
)

func TestImportNuclei(t *testing.T) {
	t.Parallel()
	results, err := ImportNuclei(readTestdata(t, "nuclei.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 5 {
		t.Fatalf("%d results, want 5", len(results))
	}
	hsts := results[0]
	if hsts.RuleID != "nuclei/http-missing-security-headers:strict-transport-security" || hsts.Severity != "info" ||
		hsts.Method != "GET" || hsts.URL != "https://staging.example.com/app/" || hsts.CWE[0] != "CWE-693" {
		t.Fatalf("hsts: %+v", hsts)
	}
	if hsts.Request == nil || hsts.Request.Target != "https://staging.example.com/app/" || hsts.Response == nil ||
		hsts.Response.StatusCode != 200 || hsts.Response.Body != "<html></html>" {
		t.Fatalf("traffic: %+v %+v", hsts.Request, hsts.Response)
	}
	if hsts.HelpURI != NucleiTemplatesURI || strings.Join(hsts.Tags, ",") != "misconfig,headers,generic" {
		t.Fatalf("rule data: %+v", hsts)
	}
	csp := results[1]
	if csp.RuleID != "nuclei/http-missing-security-headers:content-security-policy" || strings.Join(csp.Tags, ",") != "misconfig,headers" || csp.CWE[0] != "CWE-693" {
		t.Fatalf("string lists: %+v", csp)
	}
	sqli := results[2]
	if sqli.RuleID != "nuclei/sqli-error-based" || sqli.Severity != "critical" || sqli.Parameter != "sort" || sqli.ParameterIn != "query" ||
		sqli.Evidence != "You have an error in your SQL syntax" || sqli.HelpURI != "https://owasp.org/www-community/attacks/SQL_Injection" {
		t.Fatalf("sqli: %+v", sqli)
	}
	if !strings.Contains(sqli.RuleHelp, "Remediation:\nUse parameterized queries.") {
		t.Fatalf("help: %q", sqli.RuleHelp)
	}
	ssl := results[3]
	if ssl.Method != "SSL" || ssl.Request != nil || ssl.Severity != "low" {
		t.Fatalf("ssl: %+v", ssl)
	}
	if r := Route(ssl.Method, ssl.URL, "https://staging.example.com/app", nil); r != "SSL /" {
		t.Fatalf("route of a network check: %q", r)
	}
	if unknown := results[4]; unknown.Severity != "info" {
		t.Fatalf("unknown severity becomes info: %+v", unknown)
	}
	for _, r := range results {
		for k := range r.Properties {
			if k == "curl-command" || k == "ip" || k == "timestamp" {
				t.Fatalf("volatile field %s kept", k)
			}
		}
	}
}

func TestImportNucleiRefusesBrokenLines(t *testing.T) {
	t.Parallel()
	if _, err := ImportNuclei([]byte("{\"template-id\":\"a\"}\nnot json\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error %v, want one naming line 2", err)
	}
	if _, err := ImportNuclei([]byte(`{"info":{}}`)); err == nil {
		t.Fatal("a record without template-id must fail")
	}
	results, err := ImportNuclei(nil)
	if err != nil || len(results) != 0 || results == nil {
		t.Fatalf("empty output gives no results: %v %v", results, err)
	}
}
