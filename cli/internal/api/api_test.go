package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

func TestIsUUID(t *testing.T) {
	for s, want := range map[string]bool{
		"11111111-2222-3333-4444-555555555555": true, "11111111-2222-3333-4444-55555555555g": false,
		"shop": false, "11111111222233334444555555555555": false,
	} {
		if IsUUID(s) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

func TestResolveProject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"1","name":"Shop"},{"id":"2","name":"blog"},{"id":"3","name":"BLOG"},{"id":"4","name":"shop-api"}]`))
	}))
	defer srv.Close()
	c := New(upload.New(srv.URL, "lfp_x"))
	tests := []struct{ ref, id, err string }{
		{"Shop", "1", ""}, {"shop", "1", ""}, {"blog", "2", ""}, {"Blog", "", "ambiguous"}, {"nope", "", "no project"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			p, err := c.ResolveProject(context.Background(), tt.ref)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("%v", err)
				}
				return
			}
			if err != nil || p.ID != tt.id {
				t.Fatalf("%+v %v", p, err)
			}
		})
	}
}

func TestResolveProjectByIDPrefix(t *testing.T) {
	const a, b = "abcdef11-0000-0000-0000-000000000001", "abcdef22-0000-0000-0000-000000000002"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"` + a + `","name":"shop"},{"id":"` + b + `","name":"blog"},{"id":"dddddd33-0000-0000-0000-000000000003","name":"abcdef"}]`))
	}))
	defer srv.Close()
	c := New(upload.New(srv.URL, "lfp_x"))
	ctx := context.Background()
	// The short id a table shows.
	if p, err := c.ResolveProject(ctx, "ABCDEF11"); err != nil || p.ID != a {
		t.Fatalf("%+v %v", p, err)
	}
	// A name wins over an id prefix.
	if p, err := c.ResolveProject(ctx, "abcdef"); err != nil || p.Name != "abcdef" {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := c.ResolveProject(ctx, "abcdef0"); err == nil || !strings.Contains(err.Error(), "no project") {
		t.Fatalf("abcdef0 matches nothing: %v", err)
	}
	if _, err := c.ResolveProject(ctx, "abcdef1"); err != nil {
		t.Fatal(err)
	}
	two := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":"` + a + `","name":"shop"},{"id":"` + b + `","name":"blog"}]`))
	}))
	defer two.Close()
	c = New(upload.New(two.URL, "lfp_x"))
	var amb *AmbiguousIDError
	if _, err := c.ResolveProject(ctx, "abcdef"); !errors.As(err, &amb) || len(amb.Matches) != 2 {
		t.Fatalf("ambiguous: %v", err)
	}
	// Fewer than 6 characters are no id prefix.
	if _, err := c.ResolveProject(ctx, "abcde"); err == nil || !strings.Contains(err.Error(), "no project") {
		t.Fatalf("%v", err)
	}
}

func TestResolveRepository(t *testing.T) {
	const (
		p1, p2 = "11111111-0000-0000-0000-000000000001", "22222222-0000-0000-0000-000000000002"
		r1, r2 = "beef0011-0000-0000-0000-000000000001", "beef0022-0000-0000-0000-000000000002"
	)
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/repositories":
			if strings.EqualFold(r.URL.Query().Get("path"), "acme/shop") {
				_, _ = w.Write([]byte(`[{"id":"` + r1 + `","project_id":"` + p1 + `","path":"acme/shop"}]`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case "/api/v1/projects":
			_, _ = w.Write([]byte(`[{"id":"` + p1 + `","name":"shop"},{"id":"` + p2 + `","name":"blog"}]`))
		case "/api/v1/projects/" + p1 + "/repositories":
			_, _ = w.Write([]byte(`[{"id":"` + r1 + `","project_id":"` + p1 + `","path":"acme/shop"}]`))
		case "/api/v1/projects/" + p2 + "/repositories":
			_, _ = w.Write([]byte(`[{"id":"` + r2 + `","project_id":"` + p2 + `","path":"acme/blog"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(upload.New(srv.URL, "lfp_x"))
	ctx := context.Background()
	tests := []struct {
		name, ref string
		project   *Project
		id, err   string
	}{
		{name: "path", ref: "acme/shop", id: r1},
		{name: "short id", ref: "beef0022", id: r2},
		{name: "short id in project", ref: "BEEF00", project: &Project{ID: p1, Name: "shop"}, id: r1},
		{name: "ambiguous", ref: "beef00", err: "ambiguous"},
		{name: "unknown prefix", ref: "beef0033", err: "no repository"},
		{name: "unknown path", ref: "acme/nope", err: "no repository"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := c.ResolveRepository(ctx, tt.project, tt.ref)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("%+v %v", r, err)
				}
				return
			}
			if err != nil || r.ID != tt.id {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
	var amb *AmbiguousIDError
	if _, err := c.ResolveRepository(ctx, nil, "beef00"); !errors.As(err, &amb) {
		t.Fatalf("want an AmbiguousIDError: %v", err)
	}
	// Scoped to a project, only its repositories are listed.
	paths = nil
	_, _ = c.ResolveRepository(ctx, &Project{ID: p2}, "beef0022")
	for _, p := range paths {
		if p == "/api/v1/projects" || strings.Contains(p, p1) {
			t.Fatalf("listed %v", paths)
		}
	}
}

func TestNormalizeIDPrefix(t *testing.T) {
	tests := []struct {
		ref, want string
		ok        bool
	}{
		{"11111111-2222-3333-4444-555555555555", "11111111-2222-3333-4444-555555555555", true},
		{"ABCDEF", "abcdef", true},
		{"abcdef12-34", "abcdef12-34", true},
		{"abcde", "", false},
		{"abcdefg", "", false},
		{"abc-def12", "", false},
		{"shop", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			got, err := NormalizeIDPrefix("event", tt.ref)
			if (err == nil) != tt.ok || got != tt.want {
				t.Fatalf("got %q %v", got, err)
			}
		})
	}
}

func TestResolveEventID(t *testing.T) {
	const a, b = "aaaaaa11-0000-0000-0000-000000000001", "aaaaaa22-0000-0000-0000-000000000002"
	var queries []string
	ignorePrefix := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/events/"+a {
			_, _ = w.Write([]byte(`{"id":"` + a + `","type":"bug","project":{"id":"p"},"summary":"one"}`))
			return
		}
		queries = append(queries, r.URL.RawQuery)
		items := `{"id":"` + a + `","type":"bug","project":{"id":"p","name":"shop"},"summary":"one"},{"id":"` + b + `","type":"bug","project":{"id":"p"},"summary":"two"}`
		if p := r.URL.Query().Get("id_prefix"); p != "" && !ignorePrefix && !strings.HasPrefix(b, p) {
			items = `{"id":"` + a + `","type":"bug","project":{"id":"p","name":"shop"},"summary":"one"}`
		}
		_, _ = w.Write([]byte(`{"items":[` + items + `],"total":2}`))
	}))
	defer srv.Close()
	c := New(upload.New(srv.URL, "lfp_x"))
	ctx := context.Background()

	if id, _, err := c.ResolveEventID(ctx, a, true); err != nil || id != a || len(queries) != 0 {
		t.Fatalf("a full id needs no search: %q %v %v", id, err, queries)
	}
	if id, _, err := c.ResolveEventID(ctx, "AAAAAA1", true); err != nil || id != a {
		t.Fatalf("%q %v", id, err)
	}
	if !strings.Contains(queries[0], "id_prefix=aaaaaa1") || !strings.Contains(queries[0], "state=all") {
		t.Fatalf("query %q", queries[0])
	}
	_, _, err := c.ResolveEventID(ctx, "aaaaaa", true)
	var amb *AmbiguousIDError
	if !errors.As(err, &amb) || len(amb.Matches) != 2 || !strings.Contains(err.Error(), "use a longer prefix") || !strings.Contains(err.Error(), b) {
		t.Fatalf("ambiguous: %v", err)
	}
	// A server without id_prefix lists every event: the CLI filters them itself.
	ignorePrefix = true
	queries = nil
	if id, _, err := c.ResolveEventID(ctx, "aaaaaa2", true); err != nil || id != b || len(queries) != 2 || strings.Contains(queries[1], "id_prefix") {
		t.Fatalf("fallback: %q %v %v", id, err, queries)
	}
	var nf *NotFoundIDError
	if _, _, err := c.ResolveEventID(ctx, "bbbbbb", true); !errors.As(err, &nf) {
		t.Fatalf("not found: %v", err)
	}
}

func TestResolveEventIDProblemFallback(t *testing.T) {
	const ev, pid = "eeeeee11-0000-0000-0000-000000000001", "fafafa22-0000-0000-0000-000000000002"
	evJSON := `{"id":"` + ev + `","type":"bug","project":{"id":"p","name":"shop"},"summary":"KeyError","problem_id":"` + pid + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/events":
			if p := r.URL.Query().Get("id_prefix"); p != "" && !strings.HasPrefix(ev, p) {
				_, _ = w.Write([]byte(`{"items":[],"total":0}`))
				return
			}
			_, _ = w.Write([]byte(`{"items":[` + evJSON + `],"total":1}`))
		case "/api/v1/events/" + ev:
			_, _ = w.Write([]byte(evJSON))
		case "/api/v1/problems/" + pid:
			_, _ = w.Write([]byte(evJSON))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"not found","code":"not_found"}`))
		}
	}))
	defer srv.Close()
	c := New(upload.New(srv.URL, "lfp_x"))
	ctx := context.Background()
	tests := []struct {
		name, ref     string
		problemPrefix bool
		viaProblem    bool
		notFound      bool
	}{
		{name: "event prefix", ref: "eeeeee", viaProblem: false},
		{name: "full problem id", ref: pid, viaProblem: true},
		{name: "problem link", ref: "https://lf.example/problems/" + pid, viaProblem: true},
		// A problem prefix (a typo of an event prefix, say) changes no state.
		{name: "problem prefix refused", ref: "fafafa", notFound: true},
		{name: "problem prefix for reading", ref: "fafafa", problemPrefix: true, viaProblem: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, via, err := c.ResolveEventID(ctx, tt.ref, tt.problemPrefix)
			var nf *NotFoundIDError
			if tt.notFound {
				if !errors.As(err, &nf) || !strings.Contains(err.Error(), "full id or its link") {
					t.Fatalf("%q %v", id, err)
				}
				return
			}
			if err != nil || id != ev || (via != nil) != tt.viaProblem {
				t.Fatalf("%q %+v %v", id, via, err)
			}
		})
	}
}

func TestResolveFindingID(t *testing.T) {
	const a = "cccccc11-0000-0000-0000-000000000001"
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"items":[{"id":"` + a + `","severity":"high","tool":"ruff","rule_id":"S1","file":"a.py"}],"total":1}`))
	}))
	defer srv.Close()
	c := New(upload.New(srv.URL, "lfp_x"))
	id, err := c.ResolveFindingID(context.Background(), "cccccc", FindingScope{ProjectID: "p1"})
	if err != nil || id != a {
		t.Fatalf("%q %v", id, err)
	}
	for _, want := range []string{"id_prefix=cccccc", "include_fixed=true", "project_id=p1"} {
		if !strings.Contains(query, want) {
			t.Errorf("query %q lacks %q", query, want)
		}
	}
}

func TestProblemIDFromURL(t *testing.T) {
	const id = "0b6f9a1e-2c4d-4e8f-9a7b-1c2d3e4f5a6b"
	tests := []struct {
		ref, base, want string
		ok              bool
	}{
		{"https://lf.example/problems/" + id, "https://lf.example", id, true},
		{"https://lf.example/sub/path/problems/" + strings.ToUpper(id) + "/?tab=prompt#x", "https://lf.example/sub/path", id, true},
		{"/problems/" + id, "", id, true},
		{"http://localhost:8000/problems/" + id, "http://localhost:8000", id, true},
		// Credentials in a link are never part of the base URL.
		{"https://user:pw@lf.example/problems/" + id, "https://lf.example", id, true},
		{"https://lf.example/events/" + id, "", "", false},
		{"https://lf.example/problems/0b6f9a1e", "", "", false},
		{id, "", "", false},
		{"0b6f9a", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			got, ok := ProblemIDFromURL(tt.ref)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("got %q %v", got, ok)
			}
			base, got, ok := ProblemURLParts(tt.ref)
			if base != tt.base || got != tt.want || ok != tt.ok {
				t.Fatalf("parts: got %q %q %v", base, got, ok)
			}
		})
	}
}

// TestReleaseProblem: POST /api/v1/problems/{id}/release with the one-time token as bearer and the
// reason (none: an empty body object); it is sent once, even when the server fails.
func TestReleaseProblem(t *testing.T) {
	const id = "0b6f9a1e-2c4d-4e8f-9a7b-1c2d3e4f5a6b"
	token := ReleaseTokenPrefix + strings.Repeat("x1", 16) // a fake, built at runtime
	tests := []struct {
		name, reason, body string
		status             int
	}{
		{name: "with reason", reason: "released 1.4.2", body: `{"reason":"released 1.4.2"}`, status: http.StatusOK},
		{name: "without reason", body: `{}`, status: http.StatusOK},
		{name: "server error is not retried", body: `{}`, status: http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				b, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.URL.Path != "/lf/api/v1/problems/"+id+"/release" ||
					r.Header.Get("Authorization") != "Bearer "+token || string(b) != tt.body {
					t.Errorf("%s %s %q", r.Method, r.URL.Path, b)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(`{"problem_id":"` + id + `","state":"fixed","resolution":"released 1.4.2"}`))
			}))
			defer srv.Close()
			c := New(upload.New(srv.URL+"/lf", token))
			c.C.Sleep = func(context.Context, time.Duration) error { return nil }
			r, err := c.ReleaseProblem(context.Background(), id, tt.reason)
			if calls != 1 {
				t.Fatalf("%d requests: a one-time token must be sent once", calls)
			}
			if tt.status != http.StatusOK {
				var ae *upload.APIError
				if !errors.As(err, &ae) || ae.Status != tt.status {
					t.Fatalf("%v", err)
				}
				return
			}
			if err != nil || r.ProblemID != id || r.State != "fixed" || r.Resolution == nil || *r.Resolution != "released 1.4.2" {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
}
