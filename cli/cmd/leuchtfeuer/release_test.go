package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// releaseCall is one request the fake release endpoint saw.
type releaseCall struct {
	Path, Auth, Actor string
	Body              map[string]any
}

// The fake one-time tokens; built at runtime so no scanner takes them for real ones.
var (
	releaseToken       = "lfo_" + strings.Repeat("Ab3-", 8)
	releaseTokenClosed = "lfo_" + strings.Repeat("Cd5_", 8)
	releaseTokenWrong  = "lfo_" + strings.Repeat("Zz9-", 8)
)

// newReleaseServer answers POST [/lf]/api/v1/problems/{id}/release: 200 fixed for releaseToken,
// 200 dismissed (already closed) for releaseTokenClosed, 404 for an unknown problem, else 401.
func newReleaseServer(t *testing.T, pid string) (*httptest.Server, func() []releaseCall) {
	t.Helper()
	var (
		mu    sync.Mutex
		calls []releaseCall
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &body)
		}
		mu.Lock()
		calls = append(calls, releaseCall{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Actor: r.Header.Get("X-Leuchtfeuer-Actor"), Body: body})
		mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/lf")
		if r.Method != http.MethodPost || !strings.HasPrefix(path, "/api/v1/problems/") || !strings.HasSuffix(path, "/release") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"Not Found","code":"not_found"}`))
			return
		}
		if path != "/api/v1/problems/"+pid+"/release" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"Problem not found.","code":"not_found"}`))
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer " + releaseToken:
			_, _ = w.Write([]byte(`{"problem_id":"` + pid + `","state":"fixed","resolution":"released: ` + strings.ReplaceAll(toString(body["reason"]), `"`, ``) + `"}`))
		case "Bearer " + releaseTokenClosed:
			_, _ = w.Write([]byte(`{"problem_id":"` + pid + `","state":"dismissed","resolution":null}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"The token is unknown, used or expired.","code":"invalid_token"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []releaseCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]releaseCall(nil), calls...)
	}
}

func toString(v any) string {
	s, _ := v.(string)
	return s
}

// TestEventFixedWithReleaseToken: event fixed --token marks a problem fixed with its one-time
// token, without a login: the server comes from the problem's link (or the configured URL for a
// bare id), the request carries only the one-time token, and the token never shows in the output.
func TestEventFixedWithReleaseToken(t *testing.T) {
	const pid = "0b6f9a1e-2c4d-4e8f-9a7b-1c2d3e4f5a6b"
	srv, calls := newReleaseServer(t, pid)
	tests := []struct {
		name   string
		args   []string
		env    map[string]string
		code   int
		stdout string // part of stdout
		stderr string // part of stderr
		path   string // the request's path ("": no request may be sent)
		reason string // the request's reason ("": the body has none)
	}{
		{name: "problem link", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseToken, "--reason", "released 1.4.2"},
			stdout: "problem " + pid + ": fixed (released: released 1.4.2)\n", path: "/api/v1/problems/" + pid + "/release", reason: "released 1.4.2"},
		{name: "link with a path prefix, upper case and a query", args: []string{"event", "fixed", srv.URL + "/lf/problems/" + strings.ToUpper(pid) + "/?tab=prompt", "--token", releaseToken},
			stdout: "problem " + pid + ": fixed", path: "/lf/api/v1/problems/" + pid + "/release"},
		// The configured personal token is not sent, nor checked: the one-time token is enough.
		{name: "bare problem id with the configured server", args: []string{"event", "fixed", pid, "--token", releaseToken, "--reason", "r"},
			env:    map[string]string{"LEUCHTFEUER_URL": srv.URL, "LEUCHTFEUER_TOKEN": "lfp_test", "LEUCHTFEUER_ACTOR": "Agent"},
			stdout: "problem " + pid + ": fixed", path: "/api/v1/problems/" + pid + "/release", reason: "r"},
		{name: "bare problem id without a server", args: []string{"event", "fixed", pid, "--token", releaseToken},
			code: ExitError, stderr: "no server URL for problem " + pid + ": give the problem's link"},
		{name: "bare problem path without a server", args: []string{"event", "fixed", "/problems/" + pid, "--token", releaseToken},
			code: ExitError, stderr: "no server URL"},
		{name: "event id prefix", args: []string{"event", "fixed", "33333333", "--token", releaseToken},
			env: map[string]string{"LEUCHTFEUER_URL": srv.URL}, code: ExitUsage, stderr: "event ids and shortened ids need a login"},
		{name: "personal token", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", "lfp_" + strings.Repeat("q", 20)},
			code: ExitUsage, stderr: "--token takes the one-time token (lfo_…)"},
		{name: "empty token", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", ""},
			code: ExitUsage, stderr: "--token takes the one-time token"},
		{name: "placeholder", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", "<one-time-token>"},
			code: ExitUsage, stderr: "--token holds the prompt's placeholder"},
		{name: "token with a space", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseToken + " x"},
			code: ExitUsage, stderr: "copy it again"},
		{name: "reason too long", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseToken, "--reason", strings.Repeat("ä", 501)},
			code: ExitUsage, stderr: "--reason has 501 characters: at most 500"},
		{name: "wrong, used or expired token", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseTokenWrong, "-v"},
			code: ExitAuth, stderr: "problem " + pid + ": the one-time token is wrong, used or expired (create a new one on the problem page)",
			path: "/api/v1/problems/" + pid + "/release"},
		{name: "unknown problem", args: []string{"event", "fixed", srv.URL + "/problems/12345678-aaaa-4bbb-8ccc-dddddddddddd", "--token", releaseToken},
			code: ExitNotFound, stderr: "the problem may be on another server", path: "/api/v1/problems/12345678-aaaa-4bbb-8ccc-dddddddddddd/release"},
		{name: "already closed", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseTokenClosed},
			stdout: "problem " + pid + ": dismissed\n", stderr: "it stays dismissed (the one-time token is used up)", path: "/api/v1/problems/" + pid + "/release"},
		{name: "json", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseToken, "--reason", "v2", "--json"},
			stdout: `"state": "fixed"`, path: "/api/v1/problems/" + pid + "/release", reason: "v2"},
		{name: "json error", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseTokenWrong, "--json"},
			code: ExitAuth, stderr: `{"error":{"code":"unauthenticated","message":"problem ` + pid + `: the one-time token is wrong`, path: "/api/v1/problems/" + pid + "/release"},
		{name: "verbose", args: []string{"event", "fixed", srv.URL + "/problems/" + pid, "--token", releaseToken, "--verbose"},
			stdout: "fixed", stderr: "POST " + srv.URL + "/api/v1/problems/" + pid + "/release with a one-time token (lfo_…)", path: "/api/v1/problems/" + pid + "/release"},
		{name: "dismiss takes no token", args: []string{"event", "dismiss", srv.URL + "/problems/" + pid, "--token", releaseToken},
			code: ExitUsage, stderr: "unknown flag: --token"},
		{name: "reopen takes no token", args: []string{"event", "reopen", pid, "--token", releaseToken},
			code: ExitUsage, stderr: "unknown flag: --token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearCI(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			before := len(calls())
			stdout, stderr, code := runCLI(t, tt.args...)
			if code != tt.code || !strings.Contains(stdout, tt.stdout) || !strings.Contains(stderr, tt.stderr) {
				t.Fatalf("exit %d (want %d)\nstdout: %s\nstderr: %s", code, tt.code, stdout, stderr)
			}
			for _, tok := range []string{releaseToken, releaseTokenClosed, releaseTokenWrong} {
				if strings.Contains(stdout+stderr, tok) {
					t.Fatalf("the token shows in the output:\n%s\n%s", stdout, stderr)
				}
			}
			got := calls()[before:]
			if tt.path == "" {
				if len(got) != 0 {
					t.Fatalf("no request expected: %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want exactly one request (a one-time token is sent once): %+v", got)
			}
			c := got[0]
			if c.Path != tt.path || !strings.HasPrefix(c.Auth, "Bearer lfo_") {
				t.Fatalf("request %s with %q", c.Path, c.Auth)
			}
			if tt.env["LEUCHTFEUER_ACTOR"] != "" && c.Actor != tt.env["LEUCHTFEUER_ACTOR"] {
				t.Fatalf("actor %q", c.Actor)
			}
			reason, has := c.Body["reason"]
			if tt.reason == "" && has || tt.reason != "" && reason != tt.reason {
				t.Fatalf("body %v", c.Body)
			}
		})
	}
}

// TestEventFixedHelpNamesToken: the help of event and event fixed explain --token.
func TestEventFixedHelpNamesToken(t *testing.T) {
	clearCI(t)
	for _, args := range [][]string{{"event", "--help"}, {"event", "fixed", "--help"}} {
		stdout, _, code := runCLI(t, args...)
		if code != ExitOK || !strings.Contains(stdout, "--token lfo_…") || !strings.Contains(stdout, "one-time token") {
			t.Fatalf("%v: exit %d\n%s", args, code, stdout)
		}
	}
	stdout, _, _ := runCLI(t, "event", "dismiss", "--help")
	if strings.Contains(stdout, "--token") {
		t.Fatalf("dismiss must not offer --token:\n%s", stdout)
	}
}
