package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// loopbackGrant is a code the fake server's /cli/login page handed out.
type loopbackGrant struct {
	challenge, redirectURI, name string
	used                         bool
}

// fakeCLI is fakeAuth plus the server side of the browser and device logins.
type fakeCLI struct {
	*fakeAuth
	grants    map[string]*loopbackGrant
	exchanges []map[string]any
	// deviceScript answers the device polls in turn ("ok" issues the token); the last one repeats.
	deviceScript []string
	deviceStarts []map[string]any
	devicePolls  int
	deviceStart  string // an error code for POST /auth/cli/device
}

func newFakeCLI(t *testing.T) (*fakeCLI, string) {
	t.Helper()
	clearCI(t)
	c := &fakeCLI{fakeAuth: &fakeAuth{password: fakePassword}, grants: map[string]*loopbackGrant{}}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	cfg := filepath.Join(t.TempDir(), "leuchtfeuer", "config.toml")
	t.Setenv("LEUCHTFEUER_CONFIG", cfg)
	t.Setenv("USER", "jane")
	return c, cfg
}

func (c *fakeCLI) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/api/v1/auth/cli/") {
		c.fakeAuth.serve(w, r)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch r.URL.Path {
	case "/api/v1/auth/cli/token":
		c.exchanges = append(c.exchanges, body)
		code, _ := body["code"].(string)
		verifier, _ := body["code_verifier"].(string)
		redirect, _ := body["redirect_uri"].(string)
		g := c.grants[code]
		if g == nil || g.used {
			apiError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		g.used = true
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge || redirect != g.redirectURI {
			apiError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		c.issue(w, g.name)
	case "/api/v1/auth/cli/device":
		c.deviceStarts = append(c.deviceStarts, body)
		if c.deviceStart != "" {
			apiError(w, http.StatusTooManyRequests, c.deviceStart)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"device_code": "dev-secret-1", "user_code": "WXYZ-2345",
			"verification_uri": c.srv.URL + "/cli/device", "verification_uri_complete": c.srv.URL + "/cli/device?code=WXYZ-2345",
			"expires_in": 600, "interval": 5})
	case "/api/v1/auth/cli/device/token":
		if body["device_code"] != "dev-secret-1" {
			apiError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		answer := c.deviceScript[min(c.devicePolls, len(c.deviceScript)-1)]
		c.devicePolls++
		switch answer {
		case "ok":
			c.deviceScript = []string{"invalid_grant"} // used
			name, _ := c.deviceStarts[len(c.deviceStarts)-1]["name"].(string)
			c.issue(w, name)
		case "rate_limited":
			w.Header().Set("Retry-After", "30")
			apiError(w, http.StatusTooManyRequests, answer)
		default:
			apiError(w, http.StatusBadRequest, answer)
		}
	default:
		apiError(w, http.StatusNotFound, "not_found")
	}
}

// issue answers with a new personal token of jane named name (c.mu held).
func (c *fakeCLI) issue(w http.ResponseWriter, name string) {
	t := &fakeToken{ID: fmt.Sprintf("tok-%d", len(c.tokens)+1), Name: name, Username: "jane",
		Value: fmt.Sprintf("lfp_browser%02dabcdefgh", len(c.tokens)+1)}
	c.tokens = append(c.tokens, t)
	writeJSON(w, http.StatusCreated, map[string]any{"id": t.ID, "kind": "personal", "name": name, "prefix": t.Value[:12],
		"scopes": []string{"admin", "read", "write"}, "username": "jane", "created_at": "x", "token": t.Value})
}

// allow plays the /cli/login page's Allow: a one-time code for the request in loginURL.
func (c *fakeCLI) allow(t *testing.T, loginURL string) (redirectURI, state, code string) {
	t.Helper()
	u, err := url.Parse(loginURL)
	if err != nil || u.Path != "/cli/login" || !strings.HasPrefix(loginURL, c.srv.URL+"/") {
		t.Errorf("login URL %q", loginURL)
		return "", "", ""
	}
	q := u.Query()
	c.mu.Lock()
	defer c.mu.Unlock()
	code = fmt.Sprintf("code-%d", len(c.grants)+1)
	c.grants[code] = &loopbackGrant{challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri"), name: q.Get("name")}
	return q.Get("redirect_uri"), q.Get("state"), code
}

// fakeBrowser opens the CLI's loopback address like the browser after the login page.
type fakeBrowser struct {
	opened []string
	pages  []string
	status []int
}

func (b *fakeBrowser) get(t *testing.T, u string) {
	t.Helper()
	resp, err := http.Get(u) //nolint:noctx // test
	if err != nil {
		t.Errorf("browser: %v", err)
		return
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	b.pages = append(b.pages, string(page))
	b.status = append(b.status, resp.StatusCode)
	if csp := resp.Header.Get("Content-Security-Policy"); resp.StatusCode != http.StatusNotFound && !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP %q", csp)
	}
}

// useLoginSystem replaces the machine of the logins for one test: open plays the browser, env is
// the environment (a macOS desktop by default), sleeps are recorded and return at once.
func useLoginSystem(t *testing.T, open func(ctx context.Context, u string) error, env map[string]string) *[]time.Duration {
	t.Helper()
	old := loginSys
	t.Cleanup(func() { loginSys = old })
	var slept []time.Duration
	goos := "darwin"
	if env["GOOS"] != "" {
		goos = env["GOOS"]
	}
	loginSys = loginSystem{
		openBrowser:    open,
		getenv:         func(k string) string { return env[k] },
		goos:           goos,
		browserTimeout: 5 * time.Second,
		sleep: func(ctx context.Context, d time.Duration) error {
			slept = append(slept, d)
			return ctx.Err()
		},
	}
	return &slept
}

func TestBrowserUnavailable(t *testing.T) {
	tests := []struct {
		name string
		goos string
		env  map[string]string
		want string
	}{
		{name: "macOS desktop", goos: "darwin", want: ""},
		{name: "windows", goos: "windows", want: ""},
		{name: "linux with X11", goos: "linux", env: map[string]string{"DISPLAY": ":0"}, want: ""},
		{name: "linux with wayland", goos: "linux", env: map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, want: ""},
		{name: "linux without display", goos: "linux", want: "no display"},
		{name: "ssh session", goos: "darwin", env: map[string]string{"SSH_CONNECTION": "10.0.0.1 22 10.0.0.2 51000"}, want: "SSH session"},
		{name: "ssh with forwarded display", goos: "linux", env: map[string]string{"DISPLAY": "localhost:10", "SSH_TTY": "/dev/pts/1"}, want: "SSH session"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := browserUnavailable(func(k string) string { return tt.env[k] }, tt.goos)
			if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
				t.Fatalf("%q, want %q", got, tt.want)
			}
		})
	}
}

func TestOpenerCommand(t *testing.T) {
	const u = "https://lf.example/cli/login?a=1&b=2"
	tests := []struct {
		goos, name string
		args       []string
	}{
		{goos: "darwin", name: "open", args: []string{u}},
		{goos: "linux", name: "xdg-open", args: []string{u}},
		{goos: "freebsd", name: "xdg-open", args: []string{u}},
		{goos: "windows", name: "rundll32", args: []string{"url.dll,FileProtocolHandler", u}},
	}
	for _, tt := range tests {
		t.Run(tt.goos, func(t *testing.T) {
			name, args := openerCommand(tt.goos, u)
			if name != tt.name || !slices.Equal(args, tt.args) {
				t.Fatalf("%s %q", name, args)
			}
		})
	}
}

func TestLoginBrowser(t *testing.T) {
	f, cfg := newFakeCLI(t)
	b := &fakeBrowser{}
	useLoginSystem(t, func(_ context.Context, u string) error {
		b.opened = append(b.opened, u)
		redirect, state, code := f.allow(t, u)
		b.get(t, strings.TrimSuffix(redirect, "/callback")+"/favicon.ico") // not the callback: ignored
		b.get(t, redirect+"?"+url.Values{"code": {code}, "state": {state}}.Encode())
		return nil
	}, nil)

	stdout, stderr, err := execCLIIn(t, "", "login", "--url", f.srv.URL)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if len(b.opened) != 1 {
		t.Fatalf("opened %q", b.opened)
	}
	q, _ := url.Parse(b.opened[0])
	params := q.Query()
	redirect := params.Get("redirect_uri")
	if !strings.HasPrefix(redirect, "http://127.0.0.1:") && !strings.HasPrefix(redirect, "http://[::1]:") || !strings.HasSuffix(redirect, "/callback") {
		t.Errorf("redirect_uri %q", redirect)
	}
	if params.Get("code_challenge_method") != "S256" || len(params.Get("code_challenge")) != 43 || len(params.Get("state")) < 16 ||
		params.Get("name") != machineTokenName() {
		t.Errorf("login URL parameters %v", params)
	}
	if len(b.status) != 2 || b.status[0] != http.StatusNotFound || b.status[1] != http.StatusOK || !strings.Contains(b.pages[1], "Logged in") {
		t.Errorf("browser saw %v %q", b.status, b.pages)
	}
	for _, want := range []string{"is not HTTPS: the token travels unencrypted", "Opened the login page of " + f.srv.URL,
		"If the browser didn't open, visit: " + b.opened[0]} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	for _, want := range []string{"Logged in to " + f.srv.URL + " as jane (admin, member of 2 projects)",
		`Token "` + machineTokenName() + `" (personal, scopes admin, read, write)`, "Saved in " + cfg} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout+stderr, "lfp_browser") {
		t.Fatal("login must not print the token")
	}
	ex := f.exchanges[0]
	if verifier, _ := ex["code_verifier"].(string); len(verifier) < 43 || ex["redirect_uri"] != redirect || ex["code"] != "code-1" {
		t.Errorf("exchange %v", ex)
	}
	want := "url = \"" + f.srv.URL + "\"\ntoken = \"lfp_browser01abcdefgh\"\nusername = \"jane\"\nactor = \"jane\"\n"
	if got := readFile(t, cfg); got != want {
		t.Fatalf("config file:\n%s\nwant\n%s", got, want)
	}
}

func TestLoginBrowserFailures(t *testing.T) {
	tests := []struct {
		name string
		// browse answers the login page like the browser; nil: the browser never comes back.
		browse func(t *testing.T, f *fakeCLI, b *fakeBrowser, redirect, state, code string)
		want   string
		page   string
	}{
		{
			name: "state mismatch",
			browse: func(t *testing.T, _ *fakeCLI, b *fakeBrowser, redirect, _, code string) {
				b.get(t, redirect+"?"+url.Values{"code": {code}, "state": {"forged"}}.Encode())
			},
			want: "state mismatch", page: "Login failed",
		},
		{
			name: "denied",
			browse: func(t *testing.T, _ *fakeCLI, b *fakeBrowser, redirect, state, _ string) {
				b.get(t, redirect+"?"+url.Values{"error": {"access_denied"}, "state": {state}}.Encode())
			},
			want: "denied in the browser", page: "Login denied",
		},
		{
			name: "invalid grant",
			browse: func(t *testing.T, f *fakeCLI, b *fakeBrowser, redirect, state, code string) {
				f.mu.Lock()
				f.grants[code].used = true // e.g. older than 2 minutes, or used
				f.mu.Unlock()
				b.get(t, redirect+"?"+url.Values{"code": {code}, "state": {state}}.Encode())
			},
			want: "invalid_grant", page: "Logged in",
		},
		{name: "timeout", want: "no answer from the browser within 0s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, cfg := newFakeCLI(t)
			b := &fakeBrowser{}
			useLoginSystem(t, func(_ context.Context, u string) error {
				redirect, state, code := f.allow(t, u)
				if tt.browse != nil {
					tt.browse(t, f, b, redirect, state, code)
				}
				return nil
			}, nil)
			if tt.browse == nil {
				loginSys.browserTimeout = 50 * time.Millisecond
			}
			_, stderr, err := execCLIIn(t, "", "login", "--url", f.srv.URL)
			if exitCode(err) != ExitError || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d, err %v, want %q\n%s", exitCode(err), err, tt.want, stderr)
			}
			if tt.page != "" && (len(b.pages) != 1 || !strings.Contains(b.pages[0], tt.page)) {
				t.Errorf("browser saw %q, want %q", b.pages, tt.page)
			}
			if _, err := os.Stat(cfg); err == nil {
				t.Fatal("a failed login must not write the config file")
			}
			if f.devicePolls != 0 || len(f.deviceStarts) != 0 {
				t.Fatal("a failed browser login must not fall back to a device code")
			}
		})
	}
}

func TestLoginBrowserCancel(t *testing.T) {
	f, _ := newFakeCLI(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	useLoginSystem(t, func(context.Context, string) error {
		cancel() // Ctrl-C while the browser is open
		return nil
	}, nil)
	g := &globalOpts{stdout: io.Discard, stderr: io.Discard}
	_, err := loginWithBrowser(ctx, g, f.srv.URL, "cli@test")
	if !errors.Is(err, errLoginCancelled) || exitCode(err) != ExitError {
		t.Fatalf("err %v", err)
	}
	if len(f.exchanges) != 0 {
		t.Fatal("a cancelled login must not exchange a code")
	}
}

func TestLoginBrowserFallsBackToDevice(t *testing.T) {
	tests := []struct {
		name   string
		env    map[string]string
		openFn func(context.Context, string) error
		want   string
		opened bool
	}{
		{name: "no opener", openFn: func(context.Context, string) error {
			return fmt.Errorf("%w: xdg-open not found", errNoBrowser)
		}, want: "xdg-open not found: logging in with a device code instead", opened: true},
		{name: "opener fails", openFn: func(context.Context, string) error { return errors.New("exit status 3") },
			want: "exit status 3: logging in with a device code instead", opened: true},
		{name: "ssh", env: map[string]string{"SSH_CONNECTION": "x"}, want: "No browser here (this is an SSH session)"},
		{name: "linux without display", env: map[string]string{"GOOS": "linux"}, want: "No browser here (no display"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, cfg := newFakeCLI(t)
			f.deviceScript = []string{"ok"}
			opened := false
			useLoginSystem(t, func(ctx context.Context, u string) error {
				opened = true
				if tt.openFn != nil {
					return tt.openFn(ctx, u)
				}
				return nil
			}, tt.env)
			stdout, stderr, err := execCLIIn(t, "", "login", "--url", f.srv.URL)
			if err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			if opened != tt.opened || !strings.Contains(stderr, tt.want) || !strings.Contains(stderr, "WXYZ-2345") {
				t.Fatalf("opened %v\n%s", opened, stderr)
			}
			if !strings.Contains(stdout, "Logged in to") || !strings.Contains(readFile(t, cfg), `token = "lfp_browser01abcdefgh"`) {
				t.Fatalf("%s\n%s", stdout, readFile(t, cfg))
			}
		})
	}
}

func TestLoginDevice(t *testing.T) {
	f, cfg := newFakeCLI(t)
	f.deviceScript = []string{"authorization_pending", "slow_down", "authorization_pending", "ok"}
	opened := false
	slept := useLoginSystem(t, func(context.Context, string) error { opened = true; return nil }, nil)

	stdout, stderr, err := execCLIIn(t, "", "-q", "login", "--url", f.srv.URL, "--device", "--json")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if opened {
		t.Fatal("--device must not open a browser")
	}
	// Shown even with --quiet.
	for _, want := range []string{f.srv.URL + "/cli/device?code=WXYZ-2345", "shows the code   WXYZ-2345",
		"(or enter the code at " + f.srv.URL + "/cli/device)", "expires in 10m0s"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stdout+stderr, "dev-secret-1") || strings.Contains(stdout+stderr, "lfp_browser") {
		t.Fatal("login must not print the device code or the token")
	}
	if f.deviceStarts[0]["name"] != machineTokenName() || f.devicePolls != 4 {
		t.Fatalf("starts %v, polls %d", f.deviceStarts, f.devicePolls)
	}
	// slow_down adds 5 seconds for good.
	if want := []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}; !slices.Equal(*slept, want) {
		t.Fatalf("waited %v, want %v", *slept, want)
	}
	var res loginResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res.Username != "jane" || res.Name != machineTokenName() {
		t.Fatalf("--json: %v %+v\n%s", err, res, stdout)
	}
	if !strings.Contains(readFile(t, cfg), `token = "lfp_browser01abcdefgh"`) {
		t.Fatalf("config file:\n%s", readFile(t, cfg))
	}
}

func TestLoginDeviceFailures(t *testing.T) {
	tests := []struct {
		name   string
		script []string
		start  string
		want   string
		slept  []time.Duration
	}{
		{name: "denied", script: []string{"authorization_pending", "access_denied"}, want: "denied in the browser"},
		{name: "expired", script: []string{"authorization_pending", "expired_token"}, want: "device code expired"},
		{name: "used", script: []string{"invalid_grant"}, want: "invalid_grant"},
		{name: "rate limited start", start: "rate_limited", want: "wait a minute"},
		{name: "rate limited poll", script: []string{"rate_limited", "access_denied"}, want: "denied",
			slept: []time.Duration{5 * time.Second, 30 * time.Second}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, cfg := newFakeCLI(t)
			f.deviceScript, f.deviceStart = tt.script, tt.start
			slept := useLoginSystem(t, nil, nil)
			_, stderr, err := execCLIIn(t, "", "login", "--url", f.srv.URL, "--device")
			if exitCode(err) != ExitError || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d, err %v, want %q\n%s", exitCode(err), err, tt.want, stderr)
			}
			if tt.slept != nil && !slices.Equal(*slept, tt.slept) {
				t.Errorf("waited %v, want %v", *slept, tt.slept)
			}
			if _, err := os.Stat(cfg); err == nil {
				t.Fatal("a failed login must not write the config file")
			}
		})
	}
}

func TestLoginDeviceCancel(t *testing.T) {
	f, _ := newFakeCLI(t)
	f.deviceScript = []string{"authorization_pending"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	useLoginSystem(t, nil, nil)
	polls := 0
	loginSys.sleep = func(ctx context.Context, _ time.Duration) error {
		if polls++; polls == 3 {
			cancel() // Ctrl-C while waiting
		}
		return ctx.Err()
	}
	g := &globalOpts{stdout: io.Discard, stderr: io.Discard}
	_, err := loginWithDevice(ctx, g, f.srv.URL, "cli@test")
	if !errors.Is(err, errLoginCancelled) || f.devicePolls != 2 {
		t.Fatalf("err %v, polls %d", err, f.devicePolls)
	}
}

func TestLoginFlagLayout(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "device with password", args: []string{"--device", "--with-password"}, want: "none of the others can be"},
		{name: "device with username", args: []string{"--device", "--username", "jane"}, want: "none of the others can be"},
		{name: "with-password and password-stdin", args: []string{"--with-password", "--password-stdin"}, want: "none of the others can be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, _ := newFakeCLI(t)
			useLoginSystem(t, func(context.Context, string) error {
				t.Error("no browser expected")
				return nil
			}, nil)
			_, _, err := execCLIIn(t, "", append([]string{"login", "--url", f.srv.URL}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err %v, want %q", err, tt.want)
			}
		})
	}
}
