package dast

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/authcheck"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// Fake credentials and session values. They are no secrets, but each of them must never leave a run: tests
// look for them in every result, the request log and the engine's own log.
const (
	fakeToken    = "fake-bearer-value-for-tests-7f3a"
	fakeAPIKey   = "fake-header-value-for-tests-91c2"
	fakePassword = "fake-password-for-tests-55d1"
	fakeSession  = "fake-session-cookie-for-tests-a8e0"
	fakeSeed     = "JBSWY3DPEHPK3PXP"
)

// fakeJWT builds a JWT-shaped string at runtime (no token literal in the source).
func fakeJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"sub":"test"}`)) + "." + enc([]byte("sig"))
}

// syncBuffer is a log sink tests read while the engine writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeResolver answers from a table; a host with a sequence answers its entries in turn (the last repeats).
type fakeResolver struct {
	mu    sync.Mutex
	hosts map[string][][]netip.Addr
	calls map[string]int
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{hosts: map[string][][]netip.Addr{}, calls: map[string]int{}}
}

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, len(list))
	for i, a := range list {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

func (f *fakeResolver) set(host string, list ...string) { f.sequence(host, list) }

func (f *fakeResolver) sequence(host string, answers ...[]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts[host] = nil
	for _, a := range answers {
		f.hosts[host] = append(f.hosts[host], addrs(a...))
	}
	f.calls[host] = 0
}

func (f *fakeResolver) resolve(_ context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answers := f.hosts[host]
	if len(answers) == 0 {
		return nil, fmt.Errorf("lookup %s: no such host", host)
	}
	i := min(f.calls[host], len(answers)-1)
	f.calls[host]++
	return answers[i], nil
}

// fakeTarget is the web application under test.
type fakeTarget struct {
	srv *httptest.Server
	mu  sync.Mutex
	hdr []http.Header
}

func (ft *fakeTarget) headers() []http.Header {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]http.Header(nil), ft.hdr...)
}

func authorized(r *http.Request) bool {
	if r.Header.Get("Authorization") == "Bearer "+fakeToken || r.Header.Get("X-Test-Key") == fakeAPIKey {
		return true
	}
	if c, err := r.Cookie("session"); err == nil && c.Value == fakeSession {
		return true
	}
	u, p, ok := r.BasicAuth()
	return ok && u == "carol" && p == fakePassword
}

func newFakeTarget(t *testing.T) *fakeTarget {
	t.Helper()
	ft := &fakeTarget{}
	ft.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ft.mu.Lock()
		ft.hdr = append(ft.hdr, r.Header.Clone())
		ft.mu.Unlock()
		switch r.URL.Path {
		case "/app/api/me":
			if !authorized(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"user":"me"}`)
		case "/app/login":
			_ = r.ParseForm()
			if r.Method != http.MethodPost || r.PostForm.Get("user") != "dave" || r.PostForm.Get("pass") != fakePassword {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: fakeSession, Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/app/home", http.StatusFound)
		case "/app/home":
			_, _ = io.WriteString(w, "home")
		case "/app/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "session="+fakeSession+"; Path=/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"method": r.Method, "headers": r.Header, "body": string(body), "query": r.URL.RawQuery,
			})
		case "/app/leak":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<a href=\"/x?access_token=abcdef123456\">%s</a> %s {\"password\": \"hunter2-x\"}", fakeToken, fakeJWT())
		case "/app/redirect":
			http.Redirect(w, r, "/app/home", http.StatusFound)
		case "/app/redirect-out":
			http.Redirect(w, r, "http://evil.example/x", http.StatusFound)
		case "/app/redirect-excluded":
			http.Redirect(w, r, "/app/admin/x", http.StatusFound)
		case "/app/redirect-loop":
			http.Redirect(w, r, "/app/redirect-loop", http.StatusFound)
		case "/app/see-other":
			http.Redirect(w, r, "/app/echo", http.StatusSeeOther)
		case "/app/binary":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(make([]byte, 1000))
		case "/app/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(bytes.Repeat([]byte("a"), 100<<10))
		case "/app/openapi.json":
			_, _ = io.WriteString(w, `{"openapi":"3.0.0","paths":{"/api/orders/{id}":{}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ft.srv.Close)
	return ft
}

type fixture struct {
	srv       *Engine
	res       *fakeResolver
	logs      *syncBuffer
	target    *fakeTarget
	targetURL string // http://app.staging.test:<port>/app
	port      string
}

var errNoTools = errors.New("no tools in tests")

// fakeBuild stands in for dynamic.Build: one run with each result's fields as properties.
func fakeBuild(results []dynamic.Result, opts dynamic.Options) (*sarif.Log, error) {
	run := sarif.NewRun(opts.Tool, opts.ToolVersion, opts.InfoURI)
	if opts.Failed != "" {
		run.MarkFailed(opts.Failed)
	}
	for _, r := range results {
		data, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		var props map[string]any
		if err := json.Unmarshal(data, &props); err != nil {
			return nil, err
		}
		run.Results = append(run.Results, &sarif.Result{RuleID: r.RuleID, Message: sarif.Message{Text: r.Message}, Properties: props})
	}
	run.Properties = map[string]any{"baseURL": opts.BaseURL, "templates": opts.Templates, "category": opts.Category}
	return sarif.NewLog(run), nil
}

// newFixture starts an engine and a fake target on 127.0.0.1 that "app.staging.test" resolves to. Loopback
// 127.0.0.1 is exempt from the address rules (the target lives there); tests of the rules use other addresses
// or strict().
func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	target := newFakeTarget(t)
	_, port, _ := net.SplitHostPort(target.srv.Listener.Addr().String())
	res := newFakeResolver()
	res.set("app.staging.test", "127.0.0.1")
	logs := &syncBuffer{}
	cfg := Config{
		MaxTTL:    time.Hour,
		DenyHosts: []string{"db"},
		Logger:    slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Resolver:  res.resolve,
		ZAP:       "/nonexistent/zap.sh",
		Nuclei:    "/nonexistent/nuclei",
		Exec:      func(context.Context, Command) error { return errNoTools },
		ImportZAP: func([]byte) ([]dynamic.Result, error) { return nil, nil },
		ImportNuclei: func([]byte) ([]dynamic.Result, error) {
			return nil, nil
		},
		Build:            fakeBuild,
		OpenAPITemplates: func([]byte, string) ([]string, error) { return []string{"/api/orders/{id}"}, nil },
		AuthCheck: func(context.Context, authcheck.Config) ([]dynamic.Result, []authcheck.Outcome, error) {
			return nil, nil, errNoTools
		},
		BrowserLogin: func(context.Context, BrowserLoginRequest) (*BrowserLoginResult, error) {
			return nil, errors.New("no browser in tests")
		},
	}
	for _, m := range mutate {
		m(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	srv.exempt = func(ip netip.Addr) bool { return ip == loopback }
	return &fixture{
		srv: srv, res: res, logs: logs, target: target, port: port,
		targetURL: "http://app.staging.test:" + port + "/app",
	}
}

// strict restores the real address rules (loopback refused).
func (f *fixture) strict() { f.srv.exempt = nil }

// secretValues are the fake values that must never leave a run.
func secretValues() []string {
	return []string{fakeToken, fakeAPIKey, fakePassword, fakeSession, fakeSeed, fakeJWT(),
		base64.StdEncoding.EncodeToString([]byte("carol:" + fakePassword))}
}

func assertNoSecrets(t *testing.T, where, s string) {
	t.Helper()
	for _, v := range secretValues() {
		if strings.Contains(s, v) {
			t.Fatalf("%s leaks %q: %s", where, v, clip(s, 2000))
		}
	}
}

// assertNoSecretsJSON checks v's JSON form.
func assertNoSecretsJSON(t *testing.T, where string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, where, string(data))
}

// request is a valid request for the fake target with every login method but the browser.
func (f *fixture) request() Request {
	return Request{
		Target:    f.targetURL,
		Allowlist: AllowlistSpec{Hosts: []string{"*.staging.test"}},
		Modes:     []string{"passive", "active"},
		Exclude:   []string{"/admin/**", "/logout"},
		Identities: []IdentitySpec{
			{Name: "alice", Login: LoginSpec{Method: "bearer", Token: fakeToken}},
			{Name: "bob", Login: LoginSpec{Method: "header", Header: "X-Test-Key", Value: fakeAPIKey}},
			{Name: "carol", Login: LoginSpec{Method: "basic", Username: "carol", Password: fakePassword}},
			{Name: "dave", Login: LoginSpec{
				Method: "form", URL: "/login", UsernameField: "user", PasswordField: "pass",
				Username: "dave", Password: fakePassword, ExtraFields: map[string]string{"remember": "1"},
			}},
		},
		LoggedInPath:  "/api/me",
		RatePerSecond: 100,
	}
}

// open opens a run (closed when the test ends) and returns it with what opening found out.
func (f *fixture) open(t *testing.T, req Request) (*Run, *Opened) {
	t.Helper()
	run, opened, err := f.srv.Open(context.Background(), &req)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { run.Close() })
	assertNoSecretsJSON(t, "opened", opened)
	return run, opened
}

func TestNew(t *testing.T) {
	t.Parallel()
	srv, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if srv.cfg.ZAP != "/zap/zap.sh" || srv.cfg.Nuclei != "nuclei" || srv.cfg.NucleiTemplates != "/opt/nuclei-templates" ||
		srv.cfg.MaxTTL != DefaultMaxTTL || len(srv.cfg.DenyHosts) != 0 {
		t.Fatalf("defaults: %+v", srv.cfg)
	}
}

func TestEngine_Versions(t *testing.T) {
	t.Parallel()
	if got := newFixture(t).srv.Versions(); got["zap"] != "missing" || got["nuclei"] != "missing" {
		t.Fatalf("versions without tools: %v", got)
	}
	bin := t.TempDir() + "/tool"
	if err := writeExecutable(bin); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) {
		c.ZAP, c.Nuclei = bin, bin
		c.Exec = func(_ context.Context, cmd Command) error {
			if cmd.Args[0] == "-cmd" {
				_, _ = io.WriteString(cmd.Stdout, "Found Java version 17.0.12\nAvailable memory: 1024 MB\n2.17.0\n")
				return nil
			}
			_, _ = io.WriteString(cmd.Stderr, "[INF] Nuclei Engine Version: v3.11.1\n")
			return nil
		}
	})
	if got := f.srv.Versions(); got["zap"] != "2.17.0" || got["nuclei"] != "3.11.1" {
		t.Fatalf("versions: %v", got)
	}
}

func writeExecutable(path string) error {
	return os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755)
}

func TestEngine_Open(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	req := f.request()
	req.OpenAPI = &OpenAPISpec{URL: "/openapi.json"}
	req.Identities = append(req.Identities,
		IdentitySpec{Name: "eve", Login: LoginSpec{
			Method: "form", URL: "/login", UsernameField: "user", PasswordField: "pass", Username: "dave", Password: "wrong-password",
		}})
	run, opened := f.open(t, req)
	if opened.Address != "127.0.0.1" || opened.ExpiresAt.Before(time.Now().Add(50*time.Minute)) {
		t.Fatalf("opened: %+v", opened)
	}
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		if !opened.Identities[name].OK {
			t.Errorf("identity %s: %+v", name, opened.Identities[name])
		}
	}
	if eve := opened.Identities["eve"]; eve.OK || !strings.Contains(eve.Error, "401") {
		t.Errorf("identity eve must fail with the login's answer: %+v", eve)
	}
	if opened.OpenAPI == nil || !opened.OpenAPI.OK || opened.OpenAPI.Templates != 1 {
		t.Fatalf("openapi: %+v", opened.OpenAPI)
	}
	if got := run.identities["dave"].header.Get("Cookie"); got != "session="+fakeSession {
		t.Fatalf("form login session: %q", got)
	}
	if len(run.identities["dave"].loginCookies) != 1 {
		t.Fatalf("login cookies: %v", run.identities["dave"].loginCookies)
	}
	assertNoSecrets(t, "the engine's log", f.logs.String())
}

func TestEngine_Open_browserLogin(t *testing.T) {
	t.Parallel()
	var got BrowserLoginRequest
	f := newFixture(t, func(c *Config) {
		c.BrowserLogin = func(_ context.Context, req BrowserLoginRequest) (*BrowserLoginResult, error) {
			got = req
			return &BrowserLoginResult{
				Cookies:      []*http.Cookie{{Name: "session", Value: fakeSession}},
				LoginCookies: []string{"session=" + fakeSession + "; Path=/; HttpOnly"},
				Bearer:       fakeToken,
			}, nil
		}
	})
	req := f.request()
	req.Identities = []IdentitySpec{{Name: "erin", Login: LoginSpec{
		Method: "browser", URL: "/", Username: "erin@example.com", Password: fakePassword, TOTPSeed: fakeSeed,
		Steps: []BrowserStep{
			{Action: "fill", Selector: "input[type=email]", Value: "{username}"},
			{Action: "fill", Selector: "input[name=otc]", Value: "{totp}"},
			{Action: "click", Selector: "input[type=submit]"},
			{Action: "wait_url", Value: "http://app.staging.test:*/app/**"},
		},
	}}}
	run, opened := f.open(t, req)
	if !opened.Identities["erin"].OK {
		t.Fatalf("browser login: %+v", opened.Identities["erin"])
	}
	if got.StartURL != f.targetURL+"/" || got.TargetOrigin != "http://app.staging.test:"+f.port ||
		!strings.HasPrefix(got.ProxyURL, "http://127.0.0.1:") || len(got.Steps) != 4 || got.TOTPSeed != fakeSeed {
		t.Fatalf("browser request: %+v", got)
	}
	id := run.identities["erin"]
	if id.header.Get("Authorization") != "Bearer "+fakeToken || id.header.Get("Cookie") != "session="+fakeSession {
		t.Fatalf("browser session: %v", id.header)
	}
	// The login's proxy is gone with the login.
	if c, err := net.DialTimeout("tcp", strings.TrimPrefix(got.ProxyURL, "http://"), time.Second); err == nil {
		_ = c.Close()
		t.Fatal("the browser's proxy outlived the login")
	}
}

func TestEngine_Open_refusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.res.set("meta.staging.test", "169.254.169.254")
	f.res.set("private.staging.test", "10.30.0.5")
	f.res.set("db", "10.30.0.9")
	f.res.set("db-alias.staging.test", "10.30.0.9")
	many := make([]IdentitySpec, 21)
	for i := range many {
		many[i] = IdentitySpec{Name: fmt.Sprintf("u%d", i), Login: LoginSpec{Method: "bearer", Token: fakeToken}}
	}
	tests := []struct {
		name   string
		mutate func(*Request)
	}{
		{name: "not http", mutate: func(r *Request) { r.Target = "ftp://app.staging.test/" }},
		{name: "no scheme", mutate: func(r *Request) { r.Target = "app.staging.test" }},
		{name: "user in target", mutate: func(r *Request) { r.Target = "http://u:p@app.staging.test/" }},
		{name: "query in target", mutate: func(r *Request) { r.Target = f.targetURL + "?x=1" }},
		{name: "host outside the allowlist", mutate: func(r *Request) { r.Target = "http://staging.other.test/" }},
		{name: "empty allowlist", mutate: func(r *Request) { r.Allowlist = AllowlistSpec{} }},
		{name: "IP outside the ranges", mutate: func(r *Request) { r.Target = "http://10.30.0.5/" }},
		{name: "metadata address", mutate: func(r *Request) {
			r.Target = "http://meta.staging.test/"
			r.Allowlist.Ranges = []string{"169.254.0.0/16"}
		}},
		{name: "private address outside the ranges", mutate: func(r *Request) { r.Target = "http://private.staging.test/" }},
		{name: "deny host address inside the ranges", mutate: func(r *Request) {
			r.Target = "http://db-alias.staging.test/"
			r.Allowlist.Ranges = []string{"10.30.0.0/16"}
		}},
		{name: "unresolvable", mutate: func(r *Request) { r.Target = "http://nothing.staging.test/" }},
		{name: "production with active", mutate: func(r *Request) { r.Production = true }},
		{name: "unknown mode", mutate: func(r *Request) { r.Modes = []string{"aggressive"} }},
		{name: "too many identities", mutate: func(r *Request) { r.Identities = many }},
		{name: "duplicate identity", mutate: func(r *Request) { r.Identities = append(r.Identities, r.Identities[0]) }},
		{name: "unknown login method", mutate: func(r *Request) { r.Identities[0].Login.Method = "kerberos" }},
		{name: "bearer without token", mutate: func(r *Request) { r.Identities[0].Login.Token = "" }},
		{name: "header login with Host", mutate: func(r *Request) { r.Identities[1].Login.Header = "Host" }},
		{name: "bad identity name", mutate: func(r *Request) { r.Identities[0].Name = "a b" }},
		{name: "bad TOTP seed", mutate: func(r *Request) {
			r.Identities[0].Login = LoginSpec{Method: "browser", TOTPSeed: "not base32!", Steps: []BrowserStep{{Action: "click", Selector: "a"}}}
		}},
		{name: "browser without steps", mutate: func(r *Request) { r.Identities[0].Login = LoginSpec{Method: "browser"} }},
		{name: "bad include", mutate: func(r *Request) { r.Include = []string{"api/**"} }},
		{name: "bad logged_in_path", mutate: func(r *Request) { r.LoggedInPath = "http://elsewhere/" }},
		{name: "negative rate", mutate: func(r *Request) { r.RatePerSecond = -1 }},
		{name: "openapi with both", mutate: func(r *Request) { r.OpenAPI = &OpenAPISpec{URL: "/o", Content: "{}"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := f.request()
			tt.mutate(&req)
			if run, _, err := f.srv.Open(context.Background(), &req); err == nil {
				run.Close()
				t.Fatal("the request must be refused")
			}
		})
	}
}

func TestRun_Close(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	req := f.request()
	req.LoggedInPath = "/api/me?token=" + fakeToken
	run, _ := f.open(t, req)
	requests := run.Close()
	var last LogEntry
	for _, e := range requests {
		if strings.HasPrefix(e.Path, "/app/api/me?") && e.Identity == "alice" {
			last = e
		}
	}
	if last.Status != http.StatusOK || last.Method != http.MethodGet || last.Path != "/app/api/me?token=****" {
		t.Fatalf("request log: %+v", requests)
	}
	assertNoSecretsJSON(t, "request log", requests)
	if run.ctx.Err() == nil {
		t.Fatal("a closed run must end its context")
	}
	if _, err := f.srv.Scan(context.Background(), run, &ScanRequest{Kind: "zap"}); !errors.Is(err, errClosed) {
		t.Fatalf("scan of a closed run: %v", err)
	}
}

func TestEngine_Open_maxSeconds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	req := f.request()
	req.MaxSeconds = 60
	run, opened := f.open(t, req)
	if d := time.Until(opened.ExpiresAt); d > 61*time.Second || d < 50*time.Second {
		t.Fatalf("expires in %v, want about a minute", d)
	}
	if deadline, ok := run.ctx.Deadline(); !ok || deadline.After(time.Now().Add(61*time.Second)) {
		t.Fatalf("the run's context must end with its time limit: %v %v", deadline, ok)
	}
}
