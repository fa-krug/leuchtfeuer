package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// execCLIIn runs the CLI with stdin.
func execCLIIn(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	g := &globalOpts{stdout: &out, stderr: &errb}
	cmd := newRootCmd(g)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), errb.String(), err
}

// The fake account's password; built at runtime so no scanner takes it for a real one.
var (
	fakePassword    = strings.Repeat("pw-", 5)
	fakeNewPassword = strings.Repeat("new-", 4)
)

// fakeToken is a personal token the fake auth server issued.
type fakeToken struct {
	ID, Name, Username, Value string
	Revoked                   bool
}

// fakeAuth plays the server's user login: POST /api/v1/auth/token checks the password (lockout
// after 5 failures, a required password change, the policy's minimum length, one active token per
// name), and whoami, GET /api/v1/tokens and DELETE /api/v1/tokens/{id} answer for its tokens.
type fakeAuth struct {
	mu         sync.Mutex
	srv        *httptest.Server
	password   string
	mustChange bool
	failures   int
	tokens     []*fakeToken
	logins     []map[string]any
}

func newFakeAuth(t *testing.T) (*fakeAuth, string) {
	t.Helper()
	clearCI(t)
	f := &fakeAuth{password: fakePassword}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	cfg := filepath.Join(t.TempDir(), "leuchtfeuer", "config.toml")
	t.Setenv("LEUCHTFEUER_CONFIG", cfg)
	t.Setenv("USER", "jane")
	return f, cfg
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"detail": "fake " + code, "code": code})
}

func (f *fakeAuth) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet && r.URL.Path == "/api/health" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": "test"})
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/token" {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.logins = append(f.logins, body)
		f.tokenLogin(w, body)
		return
	}
	var tok *fakeToken
	for _, t := range f.tokens {
		if !t.Revoked && r.Header.Get("Authorization") == "Bearer "+t.Value {
			tok = t
		}
	}
	if tok == nil {
		apiError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/whoami":
		writeJSON(w, http.StatusOK, map[string]any{"name": tok.Name, "kind": "personal", "scopes": []string{"admin", "read", "write"},
			"actor": nil, "expires_at": nil, "user": map[string]any{"id": "u1", "username": tok.Username, "display_name": "Jane Doe",
				"email": nil, "is_admin": true, "must_change_password": false, "memberships": []map[string]string{
					{"project_id": projectID, "project_name": "shop", "role": "maintainer"},
					{"project_id": repoID, "project_name": "api", "role": "viewer"}}}})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tokens":
		out := []map[string]any{}
		for _, t := range f.tokens {
			if !t.Revoked && t.Username == tok.Username {
				out = append(out, map[string]any{"id": t.ID, "kind": "personal", "name": t.Name, "prefix": t.Value[:12],
					"scopes": []string{"read"}, "username": t.Username, "created_at": "x"})
			}
		}
		writeJSON(w, http.StatusOK, out)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/tokens/"):
		for _, t := range f.tokens {
			if t.ID == strings.TrimPrefix(r.URL.Path, "/api/v1/tokens/") && t.Username == tok.Username {
				t.Revoked = true
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		apiError(w, http.StatusNotFound, "not_found")
	default:
		apiError(w, http.StatusNotFound, "not_found")
	}
}

func (f *fakeAuth) tokenLogin(w http.ResponseWriter, body map[string]any) {
	user, _ := body["username"].(string)
	name, _ := body["name"].(string)
	newPassword, _ := body["new_password"].(string)
	switch {
	case f.failures >= 5:
		apiError(w, http.StatusTooManyRequests, "account_locked")
		return
	case user != "jane" || body["password"] != f.password:
		f.failures++
		apiError(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	f.failures = 0
	if f.mustChange {
		if newPassword == "" {
			apiError(w, http.StatusForbidden, "password_change_required")
			return
		}
		if len(newPassword) < 12 {
			apiError(w, http.StatusUnprocessableEntity, "weak_password")
			return
		}
	}
	for _, t := range f.tokens {
		if !t.Revoked && t.Username == user && t.Name == name {
			apiError(w, http.StatusConflict, "exists") // the server rolls the password change back
			return
		}
	}
	if f.mustChange {
		f.password, f.mustChange = newPassword, false
	}
	t := &fakeToken{ID: fmt.Sprintf("tok-%d", len(f.tokens)+1), Name: name, Username: user,
		Value: fmt.Sprintf("lfp_issued%02dabcdefgh", len(f.tokens)+1)}
	f.tokens = append(f.tokens, t)
	writeJSON(w, http.StatusCreated, map[string]any{"id": t.ID, "kind": "personal", "name": name, "prefix": t.Value[:12],
		"scopes": []string{"admin", "read", "write"}, "username": user, "created_at": "x", "token": t.Value})
}

func (f *fakeAuth) lastLogin() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.logins) == 0 {
		return nil
	}
	return f.logins[len(f.logins)-1]
}

func (f *fakeAuth) token(id string) *fakeToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tokens {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLoginWithPassword(t *testing.T) {
	f, cfg := newFakeAuth(t)
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("# mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The URL and the user name ($USER) are offered; the password is read from the prompt.
	stdout, stderr, err := execCLIIn(t, f.srv.URL+"/\n\n"+fakePassword+"\n", "login", "--with-password")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{"Server URL: ", "Username [jane]: ", "Password: ", "is not HTTPS"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("prompts lack %q:\n%s", want, stderr)
		}
	}
	name := machineTokenName()
	for _, want := range []string{"Logged in to " + f.srv.URL + " as jane (admin, member of 2 projects)",
		`Token "` + name + `" (personal, scopes admin, read, write)`, "Saved in " + cfg} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout+stderr, "lfp_issued") || strings.Contains(stdout+stderr, fakePassword) {
		t.Fatal("login must not print the token or the password")
	}
	body := f.lastLogin()
	if body["username"] != "jane" || body["password"] != fakePassword || body["name"] != name || body["new_password"] != nil {
		t.Fatalf("login request %v", body)
	}
	want := "# mine\nurl = \"" + f.srv.URL + "\"\ntoken = \"lfp_issued01abcdefgh\"\nusername = \"jane\"\nactor = \"jane\"\n"
	if got := readFile(t, cfg); got != want {
		t.Fatalf("config file:\n%s\nwant\n%s", got, want)
	}
	if st, _ := os.Stat(cfg); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}

	// whoami uses the saved login.
	stdout, stderr, err = execCLI(t, "whoami")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{"Server    " + f.srv.URL + " (from config)", "User      jane (Jane Doe), admin",
		"Projects  every project (admin); member of shop (maintainer), api (viewer)", `Token     personal "` + name + `"`, "Actor     jane (from config)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("whoami lacks %q:\n%s", want, stdout)
		}
	}
	if stdout, _, err = execCLI(t, "whoami", "--json"); err != nil || !json.Valid([]byte(stdout)) || !strings.Contains(stdout, `"username": "jane"`) {
		t.Fatalf("whoami --json: %v\n%s", err, stdout)
	}

	// For scripts: --username and --password-stdin; the earlier token of this machine (same name) is
	// revoked first, --actor wins over the user name, --json prints no token.
	stdout, stderr, err = execCLIIn(t, fakePassword+"\n", "--actor", "Jane D.", "login", "--username", "jane", "--password-stdin", "--json")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var res loginResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res.Username != "jane" || !res.Admin || res.Projects != 2 || res.Name != name || res.Actor != "Jane D." {
		t.Fatalf("--json: %v %+v\n%s", err, res, stdout)
	}
	if strings.Contains(stdout, "lfp_") || !strings.Contains(stderr, "Revoked the previous token") {
		t.Fatalf("stdout %s\nstderr %s", stdout, stderr)
	}
	if !f.token("tok-1").Revoked || f.token("tok-2") == nil || f.token("tok-2").Name != name {
		t.Fatal("the previous token must be revoked and a new one issued under the same name")
	}
	if got := readFile(t, cfg); !strings.Contains(got, `token = "lfp_issued02abcdefgh"`) || !strings.Contains(got, `actor = "Jane D."`) || strings.Count(got, "token =") != 1 {
		t.Fatalf("config file:\n%s", got)
	}
}

func TestLoginNameTakenElsewhere(t *testing.T) {
	f, cfg := newFakeAuth(t)
	// Another machine (or a lost config file) holds an active token with this machine's name.
	f.tokens = append(f.tokens, &fakeToken{ID: "tok-0", Name: machineTokenName(), Username: "jane", Value: "lfp_elsewhere0000"})
	stdout, stderr, err := execCLIIn(t, fakePassword, "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if f.token("tok-0").Revoked {
		t.Fatal("a token the config file does not hold must stay")
	}
	name, _ := f.lastLogin()["name"].(string)
	if !strings.HasPrefix(name, machineTokenName()+" 20") || !strings.Contains(stdout, `Token "`+name+`"`) {
		t.Fatalf("name %q\n%s", name, stdout)
	}
	if !strings.Contains(readFile(t, cfg), `token = "lfp_issued02abcdefgh"`) {
		t.Fatalf("config file:\n%s", readFile(t, cfg))
	}
}

func TestLoginPasswordChangeRequired(t *testing.T) {
	f, cfg := newFakeAuth(t)
	f.mustChange = true

	// Scripts cannot answer the new password prompts.
	_, _, err := execCLIIn(t, fakePassword, "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin")
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "password_change_required") || !strings.Contains(err.Error(), "in a terminal") {
		t.Fatalf("exit %d, err %v", exitCode(err), err)
	}
	if _, err := os.Stat(cfg); err == nil {
		t.Fatal("a failed login must not write the config file")
	}

	// Interactive: the new password twice; a mismatch and a password the server refuses ask again.
	stdin := strings.Join([]string{fakePassword, "short-1", "short-2", "short-1", "short-1", fakeNewPassword, fakeNewPassword}, "\n") + "\n"
	stdout, stderr, err := execCLIIn(t, stdin, "login", "--url", f.srv.URL, "--username", "jane")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{"must be changed first", "New password (at least 12 characters): ", "Repeat the new password: ", "The passwords differ", "fake weak_password"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if body := f.lastLogin(); body["new_password"] != fakeNewPassword || body["password"] != fakePassword {
		t.Fatalf("last login %v", body)
	}
	if f.password != fakeNewPassword || !strings.Contains(stdout, "Logged in to") || !strings.Contains(readFile(t, cfg), "token = ") {
		t.Fatalf("password %q\n%s", f.password, stdout)
	}
}

func TestLoginPasswordErrors(t *testing.T) {
	tests := []struct {
		name, stdin string
		args        []string
		want        string
	}{
		{name: "wrong password", stdin: "wrong", args: []string{"--username", "jane", "--password-stdin"}, want: "invalid_credentials"},
		{name: "unknown user", stdin: fakePassword, args: []string{"--username", "max", "--password-stdin"}, want: "5 failed logins in a row lock the account"},
		{name: "empty password", stdin: "\n", args: []string{"--username", "jane", "--password-stdin"}, want: "no password given"},
		{name: "password-stdin without username", stdin: fakePassword, args: []string{"--password-stdin"}, want: "--password-stdin needs --username"},
		{name: "token-stdin with username", stdin: "lfp_x", args: []string{"--token-stdin", "--username", "jane"}, want: "none of the others can be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, cfg := newFakeAuth(t)
			_, _, err := execCLIIn(t, tt.stdin, append([]string{"login", "--url", f.srv.URL}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err %v, want %q", err, tt.want)
			}
			if _, err := os.Stat(cfg); err == nil {
				t.Fatal("a failed login must not write the config file")
			}
		})
	}
}

func TestLoginLockout(t *testing.T) {
	f, cfg := newFakeAuth(t)
	for range 5 {
		if _, _, err := execCLIIn(t, "wrong", "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin"); err == nil || !strings.Contains(err.Error(), "invalid_credentials") {
			t.Fatalf("err %v", err)
		}
	}
	_, _, err := execCLIIn(t, fakePassword, "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin")
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "account_locked") || !strings.Contains(err.Error(), "wait 15 minutes") {
		t.Fatalf("exit %d, err %v", exitCode(err), err)
	}
	if len(f.logins) != 6 {
		t.Fatalf("a locked account must not be retried: %d requests", len(f.logins))
	}
	if _, err := os.Stat(cfg); err == nil {
		t.Fatal("a failed login must not write the config file")
	}
}

func TestLogout(t *testing.T) {
	f, cfg := newFakeAuth(t)
	if _, stderr, err := execCLIIn(t, fakePassword, "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	// logout revokes the token on the server and removes it from the file.
	stdout, stderr, err := execCLI(t, "logout")
	if err != nil || !strings.Contains(stdout, "Removed the token from "+cfg+" and revoked it on "+f.srv.URL) {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
	if !f.token("tok-1").Revoked {
		t.Fatal("logout must revoke the token")
	}
	if got := readFile(t, cfg); strings.Contains(got, "token") || !strings.Contains(got, "url = ") || !strings.Contains(got, `username = "jane"`) {
		t.Fatalf("after logout:\n%s", got)
	}
	if stdout, _, err = execCLI(t, "logout"); err != nil || !strings.Contains(stdout, "No token saved") {
		t.Fatalf("%v %s", err, stdout)
	}

	// A token the server no longer accepts is just removed.
	if _, _, err := execCLIIn(t, fakePassword, "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	f.token("tok-2").Revoked = true
	if stdout, _, err = execCLI(t, "logout"); err != nil || !strings.Contains(stdout, "no longer accepted it") || strings.Contains(readFile(t, cfg), "token") {
		t.Fatalf("%v %s", err, stdout)
	}

	// Offline: the token leaves the file with a note that it stays valid.
	if _, _, err := execCLIIn(t, fakePassword, "login", "--url", f.srv.URL, "--username", "jane", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	f.srv.Close()
	stdout, stderr, err = execCLI(t, "logout")
	if err != nil || !strings.Contains(stdout, "Removed the token") || !strings.Contains(stderr, "could not revoke the token") ||
		!strings.Contains(stderr, "profile page in the web UI") || strings.Contains(readFile(t, cfg), "token") {
		t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
	}
}

// loginAPI is the fake API with whoami, and a config file path; URL and token come from nothing
// but the file.
func loginAPI(t *testing.T) (*fakeAPI, string) {
	t.Helper()
	clearCI(t)
	f := newFakeAPI(t)
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		if r.URL.Path != "/api/v1/whoami" {
			return false
		}
		_, _ = w.Write([]byte(`{"name":"claude","kind":"personal","scopes":["read","write"],"actor":null,"expires_at":"2027-06-30T00:00:00Z",
			"user":{"id":"u1","username":"claude","display_name":"Claude","email":null,"is_admin":false,"must_change_password":false,"memberships":[]}}`))
		return true
	}
	// The health check before a login carries no token.
	inner := f.srv.Config.Handler
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			return
		}
		inner.ServeHTTP(w, r)
	})
	t.Setenv("LEUCHTFEUER_URL", "")
	t.Setenv("LEUCHTFEUER_TOKEN", "")
	cfg := filepath.Join(t.TempDir(), "leuchtfeuer", "config.toml")
	t.Setenv("LEUCHTFEUER_CONFIG", cfg)
	return f, cfg
}

func TestLoginWithToken(t *testing.T) {
	f, cfg := loginAPI(t)
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("# mine\nactor = \"Max\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := execCLIIn(t, "lfp_test\n", "--actor", "Max", "login", "--url", f.srv.URL+"/", "--token-stdin")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{"Logged in to " + f.srv.URL + " as claude (no projects yet: an admin adds you to one)",
		`Token "claude" (personal, scopes read, write), expires 2027-06-30`, `recorded for "Max"`, "Saved in " + cfg} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout+stderr, "lfp_test") {
		t.Fatal("login must not print the token")
	}
	want := "# mine\nactor = \"Max\"\nurl = \"" + f.srv.URL + "\"\ntoken = \"lfp_test\"\nusername = \"claude\"\n"
	if got := readFile(t, cfg); got != want {
		t.Fatalf("config file:\n%s\nwant\n%s", got, want)
	}
	// The other commands use the saved login.
	if _, _, err := execCLI(t, "inbox"); err != nil {
		t.Fatalf("inbox with the saved login: %v", err)
	}
}

func TestLoginWithTokenErrors(t *testing.T) {
	tests := []struct {
		name, stdin string
		args        []string
		want        string
		request     bool
	}{
		{name: "wrong token", stdin: "lfp_wrong", args: []string{"--token-stdin"}, want: "invalid_token", request: true},
		{name: "ci token", stdin: "lfci_abc", args: []string{"--token-stdin"}, want: "login needs a personal token"},
		{name: "no token", stdin: "\n", args: []string{"--token-stdin"}, want: "no token given"},
		{name: "token-stdin without url", stdin: "lfp_test", args: []string{"--token-stdin", "--url="}, want: "--token-stdin needs --url"},
		{name: "credentials in the url", stdin: "lfp_test", args: []string{"--token-stdin", "--url", "https://u:p@lf.example"}, want: "credentials"},
		{name: "not http", stdin: "lfp_test", args: []string{"--token-stdin", "--url", "ftp://lf.example"}, want: "http or https"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, cfg := loginAPI(t)
			args := append([]string{"login", "--url", f.srv.URL}, tt.args...)
			_, _, err := execCLIIn(t, tt.stdin, args...)
			if exitCode(err) != ExitError || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d, err %v, want %q", exitCode(err), err, tt.want)
			}
			if _, err := os.Stat(cfg); err == nil {
				t.Fatal("a failed login must not write the config file")
			}
			if got := f.last("GET", "/api/v1/whoami") != nil; got != tt.request {
				t.Fatalf("whoami requested %v, want %v", got, tt.request)
			}
		})
	}
}

func TestProblemURL(t *testing.T) {
	tests := []struct{ name, server, url, want string }{
		{"absolute", "https://lf.example", "https://public.example/problems/p1", "https://public.example/problems/p1"},
		{"path joined to the server", "https://lf.example/", "/problems/p1", "https://lf.example/problems/p1"},
		{"none", "https://lf.example", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := problemURL(tt.server, tt.url); got != tt.want {
				t.Fatalf("%q, want %q", got, tt.want)
			}
		})
	}
}
