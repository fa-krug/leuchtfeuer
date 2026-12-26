package authcheck

import (
	"slices"
	"strings"
	"testing"
)

func TestRules(t *testing.T) {
	t.Parallel()
	ids := RuleIDs()
	if len(ids) != 16 || len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
		t.Fatalf("rule ids %v, want 16 unique", ids)
	}
	for _, r := range rules {
		if !strings.HasPrefix(r.id, "authcheck/") || r.name == "" || r.help == "" || !strings.HasPrefix(r.helpURI, "https://owasp.org/") {
			t.Errorf("rule %+v lacks its id prefix, name, help or WSTG link", r)
		}
		if !slices.ContainsFunc(r.tags, func(s string) bool { return strings.HasPrefix(s, "WSTG-") }) || len(r.cwe) == 0 {
			t.Errorf("rule %s lacks its WSTG tag or CWE", r.id)
		}
		if !slices.Contains([]string{"critical", "high", "medium", "low"}, r.severity) {
			t.Errorf("rule %s: severity %q", r.id, r.severity)
		}
	}
	wstg := map[string]string{
		RuleAlgNone: "WSTG-SESS-10", RuleRedirectURI: "WSTG-ATHZ-05", RuleLogoutRedirect: "WSTG-CLNT-04",
		RuleCookieSecure: "WSTG-SESS-02", RuleLogoutSession: "WSTG-SESS-06", RuleState: "WSTG-ATHN-04",
	}
	for id, tag := range wstg {
		if !slices.Contains(ruleByID(id).tags, tag) {
			t.Errorf("rule %s lacks %s", id, tag)
		}
	}
}
