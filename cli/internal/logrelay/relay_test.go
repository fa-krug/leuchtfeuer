package logrelay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const (
	testKey   = "test-arcane-key"
	testToken = "lfi_test-not-a-real-token"
	testUA    = "leuchtfeuer-cli/test"
)

var base = time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

func at(d time.Duration) time.Time { return base.Add(d) }

// fakeArcane serves the container list and the log WebSocket.
type fakeArcane struct {
	srv *httptest.Server

	mu          sync.Mutex
	containers  []container
	listHeaders []http.Header
	wsHeaders   []http.Header
	sinces      map[string][]string
	conns       map[string]int
	// script writes one connection's messages and reports whether to keep it open.
	script func(id string, conn int, c *websocket.Conn) bool

	listed chan struct{}
	closed chan string
}

func newFakeArcane(t *testing.T, script func(id string, conn int, c *websocket.Conn) bool, cs ...container) *fakeArcane {
	t.Helper()
	a := &fakeArcane{
		containers: cs, script: script, sinces: map[string][]string{}, conns: map[string]int{},
		listed: make(chan struct{}, 100), closed: make(chan string, 10),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/agents/0/containers", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.listHeaders = append(a.listHeaders, r.Header.Clone())
		list := append([]container{}, a.containers...)
		a.mu.Unlock()
		if r.URL.Query().Get("limit") != "200" {
			http.Error(w, "limit", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": list})
		select {
		case a.listed <- struct{}{}:
		default:
		}
	})
	mux.HandleFunc("GET /api/agents/0/ws/containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		q := r.URL.Query()
		if q.Get("follow") != "true" || q.Get("format") != "json" || q.Get("timestamps") != "true" || q.Get("tail") != "0" {
			http.Error(w, "query", http.StatusBadRequest)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		a.mu.Lock()
		a.wsHeaders = append(a.wsHeaders, r.Header.Clone())
		a.sinces[id] = append(a.sinces[id], q.Get("since"))
		n := a.conns[id]
		a.conns[id]++
		a.mu.Unlock()
		if !a.script(id, n, c) {
			c.Close(websocket.StatusNormalClosure, "")
			return
		}
		for {
			if _, _, err := c.Read(r.Context()); err != nil {
				a.closed <- id
				return
			}
		}
	})
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeArcane) setContainers(cs ...container) {
	a.mu.Lock()
	a.containers = cs
	a.mu.Unlock()
}

func send(t *testing.T, c *websocket.Conn, level, msg string, ts time.Time) {
	t.Helper()
	b, _ := json.Marshal(message{Level: level, Message: msg, Timestamp: ts.Format(time.RFC3339Nano)})
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Errorf("write: %v", err)
	}
}

// got is a record as Leuchtfeuer received it.
type got struct {
	Service, Body, SeverityText, Container string
	Severity                               int
	Time                                   string
}

// fakeIngest is Leuchtfeuer's /v1/logs.
type fakeIngest struct {
	srv *httptest.Server

	mu      sync.Mutex
	headers []http.Header
	times   []time.Time
	bodies  [][]got
	// status answers request n (from 0); nil: 200.
	status  func(n int, w http.ResponseWriter) bool
	records chan got
}

func newFakeIngest(t *testing.T, status func(n int, w http.ResponseWriter) bool) *fakeIngest {
	t.Helper()
	in := &fakeIngest{status: status, records: make(chan got, 100)}
	in.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/logs" {
			http.NotFound(w, r)
			return
		}
		var req otlpRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var recs []got
		for _, rl := range req.ResourceLogs {
			service := ""
			for _, a := range rl.Resource.Attributes {
				if a.Key == "service.name" {
					service = a.Value.StringValue
				}
			}
			for _, sl := range rl.ScopeLogs {
				if sl.Scope.Name != scopeName {
					t.Errorf("scope %q", sl.Scope.Name)
				}
				for _, lr := range sl.LogRecords {
					g := got{Service: service, Body: lr.Body.StringValue, SeverityText: lr.SeverityText, Severity: lr.SeverityNumber, Time: lr.TimeUnixNano}
					for _, a := range lr.Attributes {
						if a.Key == "container.name" {
							g.Container = a.Value.StringValue
						}
					}
					recs = append(recs, g)
				}
			}
		}
		in.mu.Lock()
		n := len(in.headers)
		in.headers = append(in.headers, r.Header.Clone())
		in.times = append(in.times, time.Now())
		in.bodies = append(in.bodies, recs)
		in.mu.Unlock()
		if in.status != nil && in.status(n, w) {
			return
		}
		for _, g := range recs {
			in.records <- g
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(in.srv.Close)
	return in
}

// collect waits for n records.
func (in *fakeIngest) collect(t *testing.T, n int) []got {
	t.Helper()
	var out []got
	deadline := time.After(5 * time.Second)
	for len(out) < n {
		select {
		case g := <-in.records:
			out = append(out, g)
		case <-deadline:
			t.Fatalf("got %d of %d records: %+v", len(out), n, out)
		}
	}
	return out
}

// quiet fails when another record arrives within d.
func (in *fakeIngest) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case g := <-in.records:
		t.Fatalf("unexpected record %+v", g)
	case <-time.After(d):
	}
}

func testConfig(a *fakeArcane, in *fakeIngest) Config {
	return Config{
		ArcaneURL: a.srv.URL, APIKey: testKey, IngestURL: in.srv.URL, IngestToken: testToken, UserAgent: testUA,
		RefreshInterval: 50 * time.Millisecond, FlushInterval: 20 * time.Millisecond, JoinWindow: 150 * time.Millisecond,
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		Logf: func(string, ...any) {},
	}
}

// start runs the relay and stops it at the test's end.
func start(t *testing.T, cfg Config) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Run: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Error("Run did not return")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func running(id string, labels map[string]string, names ...string) container {
	return container{ID: id, Names: names, Labels: labels, State: "running"}
}

func TestRelayEndToEnd(t *testing.T) {
	script := func(id string, _ int, c *websocket.Conn) bool {
		switch id {
		case "c1":
			send(t, c, "stdout", "INFO: started", at(0))
			send(t, c, "stderr", "Traceback (most recent call last):", at(time.Millisecond))
			send(t, c, "stderr", `  File "/app/main.py", line 3, in <module>`, at(2*time.Millisecond))
			send(t, c, "stderr", "    boom()", at(3*time.Millisecond))
			send(t, c, "stderr", "ValueError: boom\n", at(4*time.Millisecond))
			send(t, c, "stdout", "ERROR db down", at(5*time.Second))
			send(t, c, "stdout", "GET /health 200", at(5*time.Second+time.Millisecond))
		case "c2":
			send(t, c, "stderr", "panic: oh no", at(0))
			send(t, c, "stderr", "", at(time.Millisecond))
			send(t, c, "stderr", "goroutine 1 [running]:", at(2*time.Millisecond))
			send(t, c, "stderr", "main.main()", at(3*time.Millisecond))
			send(t, c, "stderr", "\t/app/main.go:5 +0x1d", at(4*time.Millisecond))
		}
		return true
	}
	a := newFakeArcane(t, script,
		running("c1", map[string]string{labelProject: "shop", labelService: "web"}, "/shop-web-1"),
		running("c2", nil, "/lonely"),
		container{ID: "c3", Names: []string{"/stopped"}, State: "exited"},
	)
	in := newFakeIngest(t, nil)
	stop := start(t, testConfig(a, in))

	byBody := map[string]got{}
	for _, g := range in.collect(t, 3) {
		byBody[strings.SplitN(g.Body, "\n", 2)[0]] = g
	}
	in.quiet(t, 300*time.Millisecond)
	stop()

	tb := byBody["Traceback (most recent call last):"]
	wantTB := "Traceback (most recent call last):\n  File \"/app/main.py\", line 3, in <module>\n    boom()\nValueError: boom"
	if tb.Body != wantTB || tb.Service != "shop/web" || tb.Severity != 17 || tb.SeverityText != "ERROR" || tb.Container != "shop-web-1" {
		t.Errorf("traceback record %+v", tb)
	}
	if tb.Time != strconv.FormatInt(at(time.Millisecond).UnixNano(), 10) {
		t.Errorf("timeUnixNano %s", tb.Time)
	}
	if g := byBody["ERROR db down"]; g.Body != "ERROR db down" || g.Service != "shop/web" {
		t.Errorf("error line %+v", g)
	}
	panicRec := byBody["panic: oh no"]
	if panicRec.Body != "panic: oh no\n\ngoroutine 1 [running]:\nmain.main()\n\t/app/main.go:5 +0x1d" || panicRec.Service != "lonely" ||
		panicRec.Severity != 21 || panicRec.SeverityText != "FATAL" {
		t.Errorf("panic record %+v", panicRec)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.listHeaders) == 0 || len(a.wsHeaders) != 2 {
		t.Fatalf("list %d, ws %d (the exited container is not followed)", len(a.listHeaders), len(a.wsHeaders))
	}
	for _, h := range append(append([]http.Header{}, a.listHeaders...), a.wsHeaders...) {
		if h.Get("X-API-Key") != testKey || h.Get("User-Agent") != testUA {
			t.Errorf("Arcane headers %v", h)
		}
	}
	if s := a.sinces["c1"]; len(s) != 1 || s[0] != "" {
		t.Errorf("first connect sends no since: %q", s)
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, h := range in.headers {
		if h.Get("Authorization") != "Bearer "+testToken || h.Get("Content-Type") != "application/json" || h.Get("User-Agent") != testUA {
			t.Errorf("ingest headers %v", h)
		}
	}
}

func TestRelayReconnectsWithSinceAndDedupes(t *testing.T) {
	script := func(_ string, conn int, c *websocket.Conn) bool {
		switch conn {
		case 0:
			send(t, c, "stderr", "ERROR one", at(time.Millisecond))
			send(t, c, "stderr", "ERROR two", at(2*time.Millisecond))
			return false // the server ends the stream
		default:
			send(t, c, "stderr", "ERROR two", at(2*time.Millisecond)) // sent again: since is inclusive
			send(t, c, "stderr", "ERROR three", at(3*time.Millisecond))
			return true
		}
	}
	a := newFakeArcane(t, script, running("c1", map[string]string{labelProject: "p", labelService: "s"}))
	in := newFakeIngest(t, nil)
	stop := start(t, testConfig(a, in))

	var bodies []string
	for _, g := range in.collect(t, 3) {
		bodies = append(bodies, g.Body)
	}
	in.quiet(t, 300*time.Millisecond)
	stop()
	if strings.Join(bodies, "|") != "ERROR one|ERROR two|ERROR three" {
		t.Fatalf("records %q", bodies)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sinces["c1"]
	if len(s) < 2 || s[0] != "" || s[1] != at(2*time.Millisecond).Format(time.RFC3339Nano) {
		t.Fatalf("since %q", s)
	}
}

func TestRelayRetriesAfterTooManyRequests(t *testing.T) {
	script := func(_ string, _ int, c *websocket.Conn) bool {
		send(t, c, "stderr", "ERROR once", at(0))
		return true
	}
	a := newFakeArcane(t, script, running("c1", nil, "/app"))
	in := newFakeIngest(t, func(n int, w http.ResponseWriter) bool {
		if n == 0 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"detail":"Too many requests for this token.","code":"rate_limited"}`))
			return true
		}
		return false
	})
	stop := start(t, testConfig(a, in))
	recs := in.collect(t, 1)
	in.quiet(t, 100*time.Millisecond)
	stop()
	if recs[0].Body != "ERROR once" {
		t.Fatalf("record %+v", recs[0])
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if len(in.bodies) != 2 || len(in.bodies[0]) != 1 || in.bodies[0][0].Body != "ERROR once" {
		t.Fatalf("requests %+v", in.bodies)
	}
	if gap := in.times[1].Sub(in.times[0]); gap < 900*time.Millisecond {
		t.Fatalf("Retry-After not honoured: resent after %s", gap)
	}
}

func TestRelayRefreshFollowsNewAndDropsGoneContainers(t *testing.T) {
	script := func(id string, _ int, c *websocket.Conn) bool {
		send(t, c, "stderr", "ERROR from "+id, at(0))
		return true
	}
	a := newFakeArcane(t, script)
	in := newFakeIngest(t, nil)
	start(t, testConfig(a, in))

	<-a.listed
	a.setContainers(running("late", nil, "/late"))
	if g := in.collect(t, 1)[0]; g.Body != "ERROR from late" || g.Service != "late" {
		t.Fatalf("record %+v", g)
	}
	a.setContainers()
	select {
	case id := <-a.closed:
		if id != "late" {
			t.Fatalf("closed %s", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream of a removed container stays open")
	}
}

func TestRelaySendsPendingRecordsOnShutdown(t *testing.T) {
	sent := make(chan struct{})
	script := func(_ string, _ int, c *websocket.Conn) bool {
		send(t, c, "stderr", "ERROR bye", at(0))
		close(sent)
		return true
	}
	a := newFakeArcane(t, script, running("c1", nil, "/app"))
	in := newFakeIngest(t, nil)
	cfg := testConfig(a, in)
	cfg.FlushInterval, cfg.JoinWindow = time.Hour, time.Hour
	stop := start(t, cfg)
	<-sent
	time.Sleep(100 * time.Millisecond) // let the relay read it
	stop()
	if g := in.collect(t, 1)[0]; g.Body != "ERROR bye" {
		t.Fatalf("record %+v", g)
	}
}

func TestValidate(t *testing.T) {
	err := Config{ArcaneURL: "https://arcane.example"}.Validate()
	if err == nil {
		t.Fatal("missing values accepted")
	}
	for _, name := range []string{"ARCANE_API_KEY", "LEUCHTFEUER_URL", "LEUCHTFEUER_INGEST_TOKEN"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("%q does not name %s", err, name)
		}
	}
	if strings.Contains(err.Error(), "ARCANE_URL") {
		t.Errorf("%q names a value that is set", err)
	}
	ok := Config{ArcaneURL: "https://a.example", APIKey: "k", IngestURL: "https://l.example", IngestToken: "t"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRunRefusesBadURLs(t *testing.T) {
	for name, cfg := range map[string]Config{
		"arcane scheme": {ArcaneURL: "ftp://a.example", APIKey: "k", IngestURL: "https://l.example", IngestToken: "t"},
		"ingest host":   {ArcaneURL: "https://a.example", APIKey: "k", IngestURL: "https://", IngestToken: "t"},
		"credentials":   {ArcaneURL: "https://u:p@a.example", APIKey: "k", IngestURL: "https://l.example", IngestToken: "t"},
		"missing token": {ArcaneURL: "https://a.example", APIKey: "k", IngestURL: "https://l.example"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Run(context.Background(), cfg); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestServiceName(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    container
		want string
	}{
		{"compose", running("abc", map[string]string{labelProject: "shop", labelService: "api"}, "/shop-api-1"), "shop/api"},
		{"name", running("abc", map[string]string{labelProject: "shop"}, "/standalone"), "standalone"},
		{"id", running("0123456789abcdef", nil), "0123456789ab"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.c.serviceName(); got != tc.want {
				t.Fatalf("%q, want %q", got, tc.want)
			}
		})
	}
}
