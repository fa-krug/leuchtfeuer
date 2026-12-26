package outdated

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }

const day = 24 * time.Hour

// index is a fake package index: path → body (status 200), anything else 404.
type index struct {
	mu     sync.Mutex
	bodies map[string]string
	status map[string]int
	seen   []string
	agent  string
}

func (ix *index) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	p := r.URL.EscapedPath()
	ix.seen = append(ix.seen, p)
	ix.agent = r.Header.Get("User-Agent")
	if st, ok := ix.status[p]; ok {
		w.WriteHeader(st)
		return
	}
	body, ok := ix.bodies[p]
	if !ok {
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write([]byte(body))
}

func newClient(t *testing.T, ix *index) *Client {
	t.Helper()
	srv := httptest.NewServer(ix)
	t.Cleanup(srv.Close)
	return &Client{
		UserAgent: "leuchtfeuer-cli/test",
		Now:       func() time.Time { return now },
		BaseURLs:  map[string]string{NPM: srv.URL, PyPI: srv.URL, Go: srv.URL},
	}
}

func TestPick(t *testing.T) {
	t.Parallel()
	cutoff := now.Add(-DefaultCooldown)
	releases := map[string]time.Time{
		"1.0.0": now.Add(-100 * day),
		"1.2.0": now.Add(-10 * day),
		"1.3.0": now.Add(-1 * day), // too fresh
		"2.0.0": now.Add(-5 * day),
	}
	tests := []struct {
		name    string
		current string
		ceiling string
		below   string
		want    string
	}{
		{"newest old enough", "1.0.0", "", "", "2.0.0"},
		{"capped by latest", "1.0.0", "1.2.0", "", "1.2.0"},
		{"up to date", "2.0.0", "", "", ""},
		{"only too fresh is newer", "1.2.0", "1.3.0", "", ""},
		{"held below 2", "1.0.0", "", "2", "1.2.0"},
		{"held below 2.0.0", "1.0.0", "", "2.0.0", "1.2.0"},
		{"held below 1.2: nothing under it", "1.0.0", "", "1.2", ""},
		{"held below and capped by latest", "1.0.0", "1.2.0", "3", "1.2.0"},
		{"too fresh under the hold is not proposed", "1.2.0", "", "2", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := pick(tt.current, releases, cutoff, tt.ceiling, tt.below)
			if (got == nil) != (tt.want == "") || (got != nil && got.version != tt.want) {
				t.Fatalf("pick = %+v, want %q", got, tt.want)
			}
		})
	}
}

func TestBelow(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, version, below string
		want                 bool
	}{
		{"7.0.0 is held by 7", "7.0.0", "7", false},
		{"6.9.9 is under 7", "6.9.9", "7", true},
		{"7 is held by 7.0.0", "7", "7.0.0", false},
		{"7.0 is held by 7.0.0", "7.0", "7.0.0", false},
		{"6.99 is under 7.0.0", "6.99", "7.0.0", true},
		{"a v prefix counts as nothing", "v1.5.9", "v1.6", true},
		{"a newer patch is held", "v1.6.1", "1.6", false},
		{"a post release counts by its numbers", "4.9.0.post1", "5", true},
		{"no numbers", "latest", "7", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Below(tt.version, tt.below); got != tt.want {
				t.Fatalf("Below(%q, %q) = %v, want %v", tt.version, tt.below, got, tt.want)
			}
		})
	}
}

func TestHoldKey(t *testing.T) {
	t.Parallel()
	if HoldKey(PyPI, "Typing_Extensions") != HoldKey(PyPI, "typing.extensions") || HoldKey(PyPI, "a--b") != HoldKey(PyPI, "A_b") {
		t.Fatal("pypi names are not normalized (PEP 503)")
	}
	if HoldKey(NPM, "Left-Pad") == HoldKey(NPM, "left-pad") || HoldKey(NPM, "x") == HoldKey(PyPI, "x") {
		t.Fatal("npm names are compared as given, per ecosystem")
	}
}

func TestCheckHolds(t *testing.T) {
	t.Parallel()
	npmDoc := func(latest string, times map[string]string) string {
		parts := make([]string, 0, len(times))
		for v, at := range times {
			parts = append(parts, fmt.Sprintf("%q:%q", v, at))
		}
		return fmt.Sprintf(`{"dist-tags":{"latest":%q},"time":{%s}}`, latest, strings.Join(parts, ","))
	}
	pypiDoc := func(times map[string]string) string {
		parts := make([]string, 0, len(times))
		for v, at := range times {
			parts = append(parts, fmt.Sprintf(`%q:[{"upload_time_iso_8601":%q}]`, v, at))
		}
		return `{"releases":{` + strings.Join(parts, ",") + `}}`
	}
	ix := &index{bodies: map[string]string{
		// held below 7: 6.0.5 is proposed, 7.0.0 is held
		"/typescript": npmDoc("7.0.0", map[string]string{"6.0.3": ago(90 * day), "6.0.5": ago(20 * day), "7.0.0": ago(10 * day)}),
		// held below 31: only 31 is newer, so held and not outdated
		"/jsdom": npmDoc("31.0.0", map[string]string{"30.0.0": ago(90 * day), "31.0.0": ago(10 * day)}),
		// held without below: held only
		"/eslint": npmDoc("10.0.0", map[string]string{"9.0.0": ago(90 * day), "9.4.0": ago(20 * day), "10.0.0": ago(10 * day)}),
		// held below 3: 3.0.0 is too fresh, so nothing is held; 2.1.0 is proposed
		"/vite": npmDoc("3.0.0", map[string]string{"2.0.0": ago(90 * day), "2.1.0": ago(20 * day), "3.0.0": ago(day)}),
		// not held
		"/left-pad":                    npmDoc("1.3.0", map[string]string{"1.0.0": ago(90 * day), "1.3.0": ago(20 * day)}),
		"/pypi/typing-extensions/json": pypiDoc(map[string]string{"4.12.0": ago(90 * day), "4.15.0": ago(20 * day), "5.0.0": ago(10 * day)}),
		"/pypi/pydantic/json":          pypiDoc(map[string]string{"2.8.0": ago(90 * day), "2.11.0": ago(20 * day)}),
	}}
	c := newClient(t, ix)
	c.Holds = []Hold{
		{Ecosystem: NPM, Name: "typescript", Below: "7"},
		{Ecosystem: NPM, Name: "jsdom", Below: "31"},
		{Ecosystem: NPM, Name: "eslint"},
		{Ecosystem: NPM, Name: "vite", Below: "3"},
		{Ecosystem: PyPI, Name: "Typing_Extensions", Below: "5.0"},
		{Ecosystem: PyPI, Name: "left-pad"}, // another ecosystem: no effect on npm's left-pad
	}
	deps := []Dependency{
		{Ecosystem: NPM, Name: "typescript", Current: "6.0.3", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "jsdom", Current: "30.0.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "eslint", Current: "9.0.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "vite", Current: "2.0.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "left-pad", Current: "1.0.0", Manifest: "package.json"},
		{Ecosystem: PyPI, Name: "typing-extensions", Current: "4.12.0", Manifest: "pyproject.toml"},
		{Ecosystem: PyPI, Name: "pydantic", Current: "2.8.0", Manifest: "pyproject.toml"},
	}
	outdated, held, warns := c.Check(context.Background(), deps)
	if len(warns) != 0 {
		t.Fatalf("warnings %v", warns)
	}
	wantOutdated := []Package{
		{Ecosystem: NPM, Name: "left-pad", Current: "1.0.0", Latest: "1.3.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "typescript", Current: "6.0.3", Latest: "6.0.5", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "vite", Current: "2.0.0", Latest: "2.1.0", Manifest: "package.json"},
		{Ecosystem: PyPI, Name: "pydantic", Current: "2.8.0", Latest: "2.11.0", Manifest: "pyproject.toml"},
		{Ecosystem: PyPI, Name: "typing-extensions", Current: "4.12.0", Latest: "4.15.0", Manifest: "pyproject.toml"},
	}
	wantHeld := []Package{
		{Ecosystem: NPM, Name: "eslint", Current: "9.0.0", Latest: "10.0.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "jsdom", Current: "30.0.0", Latest: "31.0.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "typescript", Current: "6.0.3", Latest: "7.0.0", Manifest: "package.json"},
		{Ecosystem: PyPI, Name: "typing-extensions", Current: "4.12.0", Latest: "5.0.0", Manifest: "pyproject.toml"},
	}
	if fmt.Sprint(outdated) != fmt.Sprint(wantOutdated) {
		t.Errorf("outdated %+v\nwant     %+v", outdated, wantOutdated)
	}
	if fmt.Sprint(held) != fmt.Sprint(wantHeld) {
		t.Errorf("held %+v\nwant %+v", held, wantHeld)
	}
}

func TestCheckHoldsGo(t *testing.T) {
	t.Parallel()
	info := func(at string) string { return fmt.Sprintf(`{"Version":"x","Time":%q}`, at) }
	ix := &index{bodies: map[string]string{
		"/example.com/lib/@v/list":        "v1.4.0\nv1.5.0\nv1.5.1\nv1.6.0\nv1.7.0\n",
		"/example.com/lib/@v/v1.7.0.info": info(ago(10 * day)),
		"/example.com/lib/@v/v1.6.0.info": info(ago(20 * day)),
		"/example.com/lib/@v/v1.5.1.info": info(ago(time.Hour)), // too fresh
		"/example.com/lib/@v/v1.5.0.info": info(ago(30 * day)),
	}}
	c := newClient(t, ix)
	c.Holds = []Hold{{Ecosystem: Go, Name: "example.com/lib", Below: "v1.6"}}
	outdated, held, _ := c.Check(context.Background(), []Dependency{{Ecosystem: Go, Name: "example.com/lib", Current: "v1.4.0", Manifest: "go.mod"}})
	if len(outdated) != 1 || outdated[0].Latest != "v1.5.0" || len(held) != 1 || held[0].Latest != "v1.7.0" {
		t.Fatalf("outdated %+v held %+v", outdated, held)
	}
	seen := map[string]int{}
	for _, p := range ix.seen {
		seen[p]++
	}
	if seen["/example.com/lib/@v/v1.7.0.info"] != 1 {
		t.Fatalf("a version's date was read more than once: %v", ix.seen)
	}
}

func TestCheckNPM(t *testing.T) {
	t.Parallel()
	ix := &index{bodies: map[string]string{
		"/left-pad": fmt.Sprintf(`{"dist-tags":{"latest":"1.3.0","next":"2.0.0"},"time":{"created":%q,"modified":%q,
			"1.1.0":%q,"1.2.0":%q,"1.3.0":%q,"1.4.0-beta.1":%q,"2.0.0":%q}}`,
			ago(400*day), ago(day), ago(300*day), ago(100*day), ago(30*day), ago(10*day), ago(5*day)),
		"/@scope%2Fpkg": fmt.Sprintf(`{"dist-tags":{"latest":"2.1.0"},"time":{"2.0.3":%q,"2.1.0":%q}}`, ago(50*day), ago(day)),
	}}
	c := newClient(t, ix)
	deps := []Dependency{
		{Ecosystem: NPM, Name: "left-pad", Current: "1.1.0", Manifest: "web/package.json"},
		{Ecosystem: NPM, Name: "left-pad", Current: "1.1.0", Manifest: "admin/package.json"},
		{Ecosystem: NPM, Name: "@scope/pkg", Current: "2.0.3", Manifest: "web/package.json"},
		{Ecosystem: NPM, Name: "private-thing", Current: "1.0.0", Manifest: "web/package.json"},
	}
	got, held, warns := c.Check(context.Background(), deps)
	if len(warns) != 0 || len(held) != 0 {
		t.Fatalf("a 404 is no warning: %v", warns)
	}
	want := []Package{
		{Ecosystem: NPM, Name: "left-pad", Current: "1.1.0", Latest: "1.3.0", Manifest: "admin/package.json"},
		{Ecosystem: NPM, Name: "left-pad", Current: "1.1.0", Latest: "1.3.0", Manifest: "web/package.json"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	leftPad := 0
	for _, p := range ix.seen {
		if p == "/left-pad" {
			leftPad++
		}
	}
	if leftPad != 1 || ix.agent != "leuchtfeuer-cli/test" {
		t.Fatalf("lookups %v, user agent %q", ix.seen, ix.agent)
	}
}

func TestCheckPyPI(t *testing.T) {
	t.Parallel()
	file := func(at string, yanked bool) string {
		return fmt.Sprintf(`{"upload_time_iso_8601":%q,"yanked":%v}`, at, yanked)
	}
	ix := &index{bodies: map[string]string{
		"/pypi/fastapi/json": fmt.Sprintf(`{"releases":{
			"0.115.0":[%s],
			"0.116.0":[%s,%s],
			"0.117.0":[%s],
			"0.118.0rc1":[%s],
			"0.118.0":[%s],
			"0.116.1.post1":[%s]}}`,
			file(ago(200*day), false),
			file(ago(10*day), false), file(ago(90*day), false),
			file(ago(8*day), true), // yanked
			file(ago(7*day), false),
			file(ago(1*day), false), // too fresh
			file(ago(6*day), false)),
	}}
	c := newClient(t, ix)
	got, _, warns := c.Check(context.Background(), []Dependency{{Ecosystem: PyPI, Name: "fastapi", Current: "0.115.0", Manifest: "pyproject.toml"}})
	if len(warns) != 0 || len(got) != 1 || got[0].Latest != "0.116.1.post1" {
		t.Fatalf("got %+v, warns %v", got, warns)
	}
	if rel := pypiReleases(map[string]any{"releases": map[string]any{"1.0": []any{map[string]any{"upload_time": "2026-01-02T03:04:05"}}}}); !rel["1.0"].Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("upload_time without zone: %v", rel)
	}
}

func TestCheckGo(t *testing.T) {
	t.Parallel()
	info := func(at string) string { return fmt.Sprintf(`{"Version":"x","Time":%q}`, at) }
	ix := &index{bodies: map[string]string{
		"/github.com/!burnt!sushi/toml/@v/list":           "v1.4.0\nv1.5.0\nv1.6.0\nv1.7.0-rc.1\nv2.0.0+incompatible\n",
		"/github.com/!burnt!sushi/toml/@v/v1.6.0.info":    info(ago(time.Hour)), // too fresh
		"/github.com/!burnt!sushi/toml/@v/v1.5.0.info":    info(ago(60 * day)),
		"/example.com/zero/@v/list":                       "v0.1.0\nv0.2.0\nv1.0.0\n",
		"/example.com/zero/@v/v0.2.0.info":                info(ago(60 * day)),
		"/example.com/zero/@v/v1.0.0.info":                info(ago(60 * day)),
		"/example.com/current/@v/list":                    "v1.0.0\n",
		"/example.com/broken/@v/list":                     "v1.1.0\n",
		"/example.com/broken/@v/v1.1.0.info":              "not json",
		"/github.com/!burnt!sushi/toml/@v/v1.4.0.info":    info(ago(400 * day)),
		"/github.com/!burnt!sushi/toml/@v/v1.7.0.info":    info(ago(400 * day)),
		"/github.com/!burnt!sushi/toml/@v/v2.0.0.info":    info(ago(400 * day)),
		"/github.com/!burnt!sushi/toml/v2/@v/list":        "v2.1.0\n",
		"/github.com/!burnt!sushi/toml/v2/@v/v2.1.0.info": info(ago(400 * day)),
	}}
	c := newClient(t, ix)
	deps := []Dependency{
		{Ecosystem: Go, Name: "github.com/BurntSushi/toml", Current: "v1.4.0", Manifest: "go.mod"},
		{Ecosystem: Go, Name: "example.com/zero", Current: "v0.1.0", Manifest: "go.mod"},
		{Ecosystem: Go, Name: "example.com/current", Current: "v1.0.0", Manifest: "go.mod"},
		{Ecosystem: Go, Name: "example.com/broken", Current: "v1.0.0", Manifest: "go.mod"},
	}
	got, _, warns := c.Check(context.Background(), deps)
	want := []Package{
		{Ecosystem: Go, Name: "example.com/zero", Current: "v0.1.0", Latest: "v0.2.0", Manifest: "go.mod"},
		{Ecosystem: Go, Name: "github.com/BurntSushi/toml", Current: "v1.4.0", Latest: "v1.5.0", Manifest: "go.mod"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if len(warns) != 1 || !strings.HasPrefix(warns[0], "go: ") || !strings.Contains(warns[0], "1 package(s)") {
		t.Fatalf("warnings %v", warns)
	}
}

func TestCheckFailuresWarnOncePerEcosystem(t *testing.T) {
	t.Parallel()
	ix := &index{status: map[string]int{"/a": http.StatusInternalServerError, "/b": http.StatusBadGateway}, bodies: map[string]string{}}
	c := newClient(t, ix)
	deps := []Dependency{
		{Ecosystem: NPM, Name: "a", Current: "1.0.0", Manifest: "package.json"},
		{Ecosystem: NPM, Name: "b", Current: "1.0.0", Manifest: "package.json"},
	}
	got, _, warns := c.Check(context.Background(), deps)
	if len(got) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "2 package(s)") {
		t.Fatalf("got %v, warnings %v", got, warns)
	}

	// An unreachable index is a warning, never an error.
	c.BaseURLs = map[string]string{PyPI: "http://127.0.0.1:9"}
	got, _, warns = c.Check(context.Background(), []Dependency{{Ecosystem: PyPI, Name: "x", Current: "1", Manifest: "pyproject.toml"}})
	if len(got) != 0 || len(warns) != 1 || !strings.HasPrefix(warns[0], "pypi: ") {
		t.Fatalf("got %v, warnings %v", got, warns)
	}
}

func TestCheckEcosystemFilter(t *testing.T) {
	t.Parallel()
	ix := &index{bodies: map[string]string{}}
	c := newClient(t, ix)
	c.Ecosystems = map[string]bool{Go: true}
	got, _, warns := c.Check(context.Background(), []Dependency{{Ecosystem: NPM, Name: "a", Current: "1.0.0"}})
	if len(got) != 0 || len(warns) != 0 || len(ix.seen) != 0 {
		t.Fatalf("npm must not be looked up: %v %v %v", got, warns, ix.seen)
	}
}

func TestGoEscape(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, in, want string }{
		{"upper case", "github.com/BurntSushi/toml", "github.com/!burnt!sushi/toml"},
		{"lower case", "golang.org/x/text", "golang.org/x/text"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := GoEscape(tt.in); got != tt.want {
				t.Fatalf("GoEscape(%q) = %q", tt.in, got)
			}
		})
	}
}
