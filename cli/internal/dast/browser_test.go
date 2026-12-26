package dast

import (
	"strings"
	"testing"
	"time"
)

func TestCheckSteps(t *testing.T) {
	t.Parallel()
	ok := []BrowserStep{
		{Action: "navigate", Value: "/login"}, {Action: "fill", Selector: "#u", Value: "{username}"},
		{Action: "click", Selector: "button"}, {Action: "wait", Selector: "#otp"}, {Action: "sleep", Value: "500"},
		{Action: "wait_url", Value: "https://staging.example.com/app/**"},
	}
	if err := checkSteps(ok); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]BrowserStep{
		"none":             nil,
		"unknown action":   {{Action: "eval", Value: "alert(1)"}},
		"fill no selector": {{Action: "fill", Value: "x"}},
		"click no sel":     {{Action: "click"}},
		"navigate empty":   {{Action: "navigate"}},
		"sleep too long":   {{Action: "sleep", Value: "10001"}},
		"sleep not number": {{Action: "sleep", Value: "1s"}},
		"bad glob":         {{Action: "wait_url", Value: "https://x/[a"}},
		"newline":          {{Action: "click", Selector: "a\nb"}},
		"too many":         make([]BrowserStep, maxBrowserSteps+1),
	} {
		if err := checkSteps(bad); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

func TestFillPlaceholders(t *testing.T) {
	t.Parallel()
	req := BrowserLoginRequest{Username: "erin@example.com", Password: fakePassword, TOTPSeed: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}
	got, err := fillPlaceholders("{username}|{password}|{totp}", req, time.Unix(59, 0))
	if err != nil || got != "erin@example.com|"+fakePassword+"|287082" {
		t.Fatalf("fillPlaceholders = %q, %v", got, err)
	}
	// Placeholders in the credentials themselves are not expanded again.
	req.Password = "{username}"
	if got, _ := fillPlaceholders("{password}", req, time.Now()); got != "{username}" {
		t.Fatalf("password with braces: %q", got)
	}
	req.TOTPSeed = ""
	if _, err := fillPlaceholders("{totp}", req, time.Now()); err == nil || strings.Contains(err.Error(), fakePassword) {
		t.Fatalf("{totp} without a seed: %v", err)
	}
}

func TestSameOrigin(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]bool{
		"https://staging.example.com/app/api": true, "https://staging.example.com:8443/x": false,
		"http://staging.example.com/": false, "https://login.microsoftonline.com/": false, "::bad": false,
	} {
		if got := sameOrigin(raw, "https://staging.example.com"); got != want {
			t.Errorf("sameOrigin(%s) = %v", raw, got)
		}
	}
}
