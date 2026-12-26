package dast

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// dialRecorder replaces the engine's dialer: it records every address dialed and connects only to the fake
// target (for addresses it is told to), never anywhere else.
type dialRecorder struct {
	mu     sync.Mutex
	dialed []string
	// connect maps a dialed address to the address really connected to ("" fails the dial).
	connect map[string]string
}

func (d *dialRecorder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	to := d.connect[addr]
	d.mu.Unlock()
	if to == "" {
		return nil, errors.New("unreachable in tests")
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

func (d *dialRecorder) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dialed...)
}

// external is list without loopback addresses: the fixture's own test servers may still be dialed by
// work started before the recorder was swapped in.
func (d *dialRecorder) external() []string {
	var out []string
	for _, a := range d.list() {
		if host, _, err := net.SplitHostPort(a); err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				continue
			}
		}
		out = append(out, a)
	}
	return out
}

// get sends a GET for path through the run's guarded client and returns the body.
func get(t *testing.T, run *Run, path string) (string, error) {
	t.Helper()
	u, err := run.url(path)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	resp, err := run.client.Do(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body), nil
}

// DNS rebinding: the resolver answers a public address when the run is opened and loopback afterwards.
// A connection resolves once, checks and dials exactly the checked address: loopback is never dialed.
func TestEngine_dialTarget_rebinding(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.strict()
	rec := &dialRecorder{connect: map[string]string{"203.0.113.5:" + f.port: f.target.srv.Listener.Addr().String()}}
	f.srv.dial = rec.dial
	f.res.sequence("app.staging.test", []string{"203.0.113.5"}, []string{"127.0.0.1"}, []string{"203.0.113.5"}, []string{"127.0.0.1"})
	req := f.request()
	req.Identities, req.LoggedInPath = nil, ""
	run, opened := f.open(t, req) // first answer: 203.0.113.5
	if opened.Address != "203.0.113.5" {
		t.Fatalf("address %s", opened.Address)
	}
	if _, err := get(t, run, "/home"); err == nil || !strings.Contains(err.Error(), "refused addresses") {
		t.Fatalf("second answer (loopback): %v", err)
	}
	if body, err := get(t, run, "/home"); err != nil || body != "home" {
		t.Fatalf("third answer (public): %q %v", body, err)
	}
	for _, a := range rec.list() {
		if !strings.HasPrefix(a, "203.0.113.5:") {
			t.Fatalf("dialed %s: only checked addresses may be dialed", a)
		}
	}
	if len(rec.list()) != 1 {
		t.Fatalf("dialed %v", rec.list())
	}
}

// A host that moves to the address of a denied host (resolved at each connect) is refused, even inside a
// listed range; so is a deny host whose address changes to the target's.
func TestEngine_dialTarget_denyHosts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.strict()
	rec := &dialRecorder{}
	f.srv.dial = rec.dial
	f.res.set("app.staging.test", "10.20.0.5")
	f.res.set("db", "10.20.0.9")
	req := f.request()
	req.Identities, req.LoggedInPath = nil, ""
	req.Allowlist.Ranges = []string{"10.20.0.0/16"}
	run, _ := f.open(t, req)

	if _, err := get(t, run, "/home"); err == nil || !strings.Contains(err.Error(), "unreachable in tests") {
		t.Fatalf("allowed private address: %v", err)
	}
	if got := rec.list(); len(got) != 1 || got[0] != "10.20.0.5:"+f.port {
		t.Fatalf("dialed %v", got)
	}

	f.res.set("app.staging.test", "10.20.0.9") // the target now points at the database
	if _, err := get(t, run, "/home"); err == nil || !strings.Contains(err.Error(), "denied host") {
		t.Fatalf("deny host address: %v", err)
	}
	f.res.set("app.staging.test", "10.20.0.5")
	f.res.set("db", "10.20.0.5") // the database moved to the target's address
	if _, err := get(t, run, "/home"); err == nil || !strings.Contains(err.Error(), "denied host") {
		t.Fatalf("moved deny host: %v", err)
	}
	f.res.set("app.staging.test", "169.254.169.254")
	if _, err := get(t, run, "/home"); err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Fatalf("metadata address: %v", err)
	}
	f.res.set("app.staging.test", "127.0.0.1")
	if _, err := get(t, run, "/home"); err == nil {
		t.Fatal("loopback address must be refused")
	}
	if got := rec.list(); len(got) != 1 {
		t.Fatalf("refused addresses were dialed: %v", got)
	}
}

// A private address is reachable only inside a listed range; public addresses need no range.
func TestEngine_dialTarget_privateRanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.strict()
	f.srv.dial = (&dialRecorder{}).dial
	f.res.set("app.staging.test", "10.40.0.5", "203.0.113.9")
	req := f.request()
	req.Identities, req.LoggedInPath = nil, ""
	if _, opened := f.open(t, req); opened.Address != "203.0.113.9" {
		t.Fatalf("only the public address may be used without a range: %s", opened.Address)
	}
	f.res.set("app.staging.test", "10.40.0.5")
	if run, _, err := f.srv.Open(context.Background(), &req); err == nil {
		run.Close()
		t.Fatal("private address without range must be refused")
	}
	req.Allowlist.Ranges = []string{"10.40.0.0/16"}
	if _, opened := f.open(t, req); opened.Address != "10.40.0.5" {
		t.Fatalf("private address in a listed range: %s", opened.Address)
	}
}

func TestTargetTransport_otherHost(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	req := f.request()
	req.Identities, req.LoggedInPath = nil, ""
	run, _ := f.open(t, req)
	for _, raw := range []string{"http://evil.example/", "https://app.staging.test:" + f.port + "/app/", "http://app.staging.test:1/app/"} {
		r, _ := http.NewRequest(http.MethodGet, raw, nil)
		if _, err := run.client.Do(r); !errors.Is(err, errRefused) {
			t.Fatalf("%s: %v, want refused", raw, err)
		}
	}
}

func TestBucket_wait(t *testing.T) {
	t.Parallel()
	b := newBucket(100)
	start := time.Now()
	for range 120 {
		if err := b.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("120 requests at 100/s (burst 100) took %v", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	slow := newBucket(0.5)
	_ = slow.wait(ctx)
	if err := slow.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled wait: %v", err)
	}
}

func TestPathScope_allows(t *testing.T) {
	t.Parallel()
	scope, err := parseScope([]string{"/api/**", "/static/"}, []string{"/api/admin/**", "/logout", "/api/*/delete"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path string
		want bool
	}{
		{path: "/api", want: true},
		{path: "/api/orders/1", want: true},
		{path: "/static/app.js", want: true},
		{path: "/home"},
		{path: "/api/admin"},
		{path: "/api/admin/users"},
		{path: "/API/Admin/users"}, // excludes ignore case
		{path: "/logout"},
		{path: "/logout/now"},
		{path: "/api/orders/delete"},
		{path: "/apix/orders"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			if got, why := scope.allows(tt.path); got != tt.want {
				t.Fatalf("allows(%q) = %v (%s), want %v", tt.path, got, why, tt.want)
			}
		})
	}
	if ok, _ := (pathScope{}).allows("/anything"); !ok {
		t.Fatal("an empty scope allows everything")
	}
	for _, bad := range [][]string{{"api"}, {"/a b"}, {"/a?x"}, {"/[a"}} {
		if _, err := parseScope(bad, nil); err == nil {
			t.Errorf("parseScope(%q) must fail", bad)
		}
	}
}

func TestCleanPath(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"http://h/api/%61dmin/x": "/api/admin/x",
		"http://h/api/../admin/": "/admin/",
		"http://h":               "/",
		"http://h/a//b":          "/a/b",
		"http://h/a/./b/..":      "/a",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := cleanPath(u); got != want {
			t.Errorf("cleanPath(%s) = %q, want %q", raw, got, want)
		}
	}
}
