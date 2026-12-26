package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestUnknownSubcommand: a mistyped subcommand is a usage error with suggestions, never the help
// with exit 0; the parent alone still prints its help.
func TestUnknownSubcommand(t *testing.T) {
	clearCI(t)
	tests := []struct {
		args []string
		want []string
	}{
		{args: []string{"event", "close", eventID}, want: []string{`unknown command "close" for "leuchtfeuer event"`}},
		{args: []string{"event", "fixd"}, want: []string{`unknown command "fixd"`, "did you mean fixed?"}},
		{args: []string{"project", "lsit"}, want: []string{`unknown command "lsit" for "leuchtfeuer project"`, "did you mean list?"}},
		{args: []string{"token", "revok", "x"}, want: []string{`for "leuchtfeuer token"`, "revoke"}},
		{args: []string{"subscribe", "slack"}, want: []string{`unknown command "slack" for "leuchtfeuer subscribe"`}},
		{args: []string{"dast", "scan"}, want: []string{`for "leuchtfeuer dast"`}},
		{args: []string{"logs", "docker"}, want: []string{`for "leuchtfeuer logs"`}},
		{args: []string{"deps", "upgrade"}, want: []string{`for "leuchtfeuer deps"`}},
		{args: []string{"hook", "instal"}, want: []string{`for "leuchtfeuer hook"`, "install"}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			stdout, _, err := execCLI(t, tt.args...)
			if err == nil || exitCodeFor(err) != ExitUsage {
				t.Fatalf("exit %d, err %v, stdout %q", exitCodeFor(err), err, stdout)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error lacks %q: %v", w, err)
				}
			}
			if strings.Contains(stdout, "Usage:") {
				t.Errorf("printed the help:\n%s", stdout)
			}
		})
	}
	for _, parent := range []string{"event", "project", "token", "subscribe", "dast", "logs", "deps", "hook"} {
		t.Run(parent+" alone", func(t *testing.T) {
			stdout, _, err := execCLI(t, parent)
			if err != nil || !strings.Contains(stdout, "Available Commands:") {
				t.Fatalf("err %v, stdout:\n%s", err, stdout)
			}
		})
	}
}

// TestArgsErrors: missing arguments name what is missing and where to find it.
func TestArgsErrors(t *testing.T) {
	clearCI(t)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"prompt"}, "prompt needs an event id: leuchtfeuer prompt <event-id> (leuchtfeuer inbox lists them)"},
		{[]string{"prompt", "a", "b"}, "prompt takes one argument, an event id, got 2"},
		{[]string{"event", "fixed"}, "fixed needs an event id"},
		{[]string{"triage", "--reopen"}, "triage needs finding ids: leuchtfeuer triage <finding-id>... (leuchtfeuer findings lists them)"},
		{[]string{"project", "show"}, "show needs a project (name or id)"},
		{[]string{"token", "revoke"}, "revoke needs a token id"},
		{[]string{"subscribe", "delete"}, "delete needs a subscription id"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			_, _, err := execCLI(t, tt.args...)
			if exitCodeFor(err) != ExitUsage || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d, err %v, want %q", exitCodeFor(err), err, tt.want)
			}
		})
	}
}

// TestEnumValidation: filter values are lower-cased and checked before anything is asked.
func TestEnumValidation(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	bad := []struct {
		args []string
		want string
	}{
		{[]string{"findings", "--state", "opn"}, `unknown state "opn", did you mean "open"? (known: open, confirmed,`},
		{[]string{"findings", "--severity", "hihg"}, `unknown severity "hihg", did you mean "high"?`},
		{[]string{"findings", "--kpi", "securty"}, `unknown KPI "securty"`},
		{[]string{"inbox", "--type", "gate"}, `unknown event type "gate", did you mean "gate_failed"?`},
		{[]string{"subscribe", "email", "a@example.com", "--events", "bugs"}, `unknown event type "bugs"`},
		{[]string{"subscribe", "webhook", "--url", "https://x.example", "--format", "slack"}, `unknown --format "slack"`},
		{[]string{"token", "create", "--name", "x", "--scope", "root"}, `unknown scope "root"`},
		{[]string{"token", "list", "--kind", "cli"}, `unknown --kind "cli", did you mean "ci"?`},
		{[]string{"inbox", "--limit", "0"}, "--limit 0"},
	}
	for _, tt := range bad {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			_, _, err := execCLI(t, tt.args...)
			if exitCodeFor(err) != ExitUsage || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d, err %v, want %q", exitCodeFor(err), err, tt.want)
			}
		})
	}
	if c := f.last("GET", "/api/v1/findings"); c != nil {
		t.Fatalf("an invalid filter reached the server: %+v", c)
	}

	good := []struct {
		args  []string
		path  string
		query []string
	}{
		{[]string{"findings", "--severity", "HIGH,Critical", "--state", "Open"}, "/api/v1/findings", []string{"severity=high", "severity=critical", "status=open"}},
		{[]string{"findings", "--kpi", "Supply_Chain", "--tool", "Ruff"}, "/api/v1/findings", []string{"kpi=supply_chain", "tool=ruff"}},
		{[]string{"inbox", "--type", "GATE_FAILED", "--limit", "10"}, "/api/v1/events", []string{"type=gate_failed"}},
	}
	for _, tt := range good {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			if _, stderr, err := execCLI(t, tt.args...); err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			c := f.last("GET", tt.path)
			for _, q := range tt.query {
				if c == nil || !strings.Contains(c.Query, q) {
					t.Errorf("query %+v lacks %q", c, q)
				}
			}
		})
	}

	// A tool outside the catalog only warns: imported SARIF keeps its own tool names.
	_, stderr, err := execCLI(t, "findings", "--tool", "my-importer")
	if err != nil || !strings.Contains(stderr, `tool "my-importer" is not in the tool catalog`) {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if c := f.last("GET", "/api/v1/findings"); !strings.Contains(c.Query, "tool=my-importer") {
		t.Fatalf("query %q", c.Query)
	}
}

// TestEventReferences: prompt and event take an event id or prefix, a problem id or prefix, or the
// problem's URL from a notification.
func TestEventReferences(t *testing.T) {
	clearCI(t)
	const problemID = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
	event := strings.Replace(eventJSON, `"problem_id":"p1"`, `"problem_id":"`+problemID+`"`, 1)
	f := newFakeAPI(t)
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/events":
			if p := r.URL.Query().Get("id_prefix"); p != "" && !strings.HasPrefix(eventID, p) {
				_, _ = w.Write([]byte(`{"items":[],"total":0,"page":1,"page_size":200}`))
				return true
			}
			_, _ = w.Write([]byte(`{"items":[` + event + `}],"total":1,"page":1,"page_size":200}`))
		case "GET /api/v1/problems/" + problemID:
			_, _ = w.Write([]byte(event + `,"prompt":"# Problem prompt"}`))
		default:
			return false
		}
		return true
	}
	tests := []struct {
		name  string
		args  []string
		want  string
		calls []string // requests that must have happened
	}{
		{name: "problem URL", args: []string{"prompt", "https://lf.example/problems/" + problemID}, want: "# Problem prompt",
			calls: []string{"GET /api/v1/problems/" + problemID}},
		{name: "problem URL with a slash and query", args: []string{"prompt", "https://lf.example/problems/" + strings.ToUpper(problemID) + "/?tab=prompt"}, want: "# Problem prompt"},
		{name: "full problem id", args: []string{"prompt", problemID}, want: "# Problem prompt",
			calls: []string{"GET /api/v1/events/" + problemID, "GET /api/v1/problems/" + problemID}},
		{name: "problem prefix", args: []string{"prompt", "99999999"}, want: "# Problem prompt"},
		{name: "event prefix", args: []string{"prompt", "333333"}, want: "# Fix the gate"},
		{name: "event fixed by problem URL", args: []string{"event", "fixed", "https://lf.example/problems/" + problemID}, want: "problem fixed",
			calls: []string{"POST /api/v1/events/" + eventID + "/state"}},
		// Changing a state needs the full problem id (a prefix is refused: TestEventStateByProblem).
		{name: "event dismiss by full problem id", args: []string{"event", "dismiss", problemID}, want: "problem dismissed",
			calls: []string{"POST /api/v1/events/" + eventID + "/state"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.mu.Lock()
			f.calls = nil
			f.mu.Unlock()
			stdout, stderr, err := execCLI(t, tt.args...)
			if err != nil || !strings.Contains(stdout, tt.want) {
				t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
			}
			for _, c := range tt.calls {
				method, path, _ := strings.Cut(c, " ")
				if f.last(method, path) == nil {
					t.Errorf("no %s", c)
				}
			}
		})
	}
	for _, args := range [][]string{
		{"prompt", "https://lf.example/problems/12345678-aaaa-4bbb-8ccc-dddddddddddd"},
		{"prompt", "12345678-aaaa-4bbb-8ccc-dddddddddddd"},
		{"prompt", "777777"},
	} {
		t.Run("unknown "+args[1], func(t *testing.T) {
			_, _, err := execCLI(t, args...)
			if exitCodeFor(err) != ExitNotFound || !strings.Contains(err.Error(), "no ") {
				t.Fatalf("exit %d, err %v", exitCodeFor(err), err)
			}
		})
	}
}

// TestStatusJSON: status --json is {total, items} with null for a missing grade or gate, never "-".
func TestStatusJSON(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	bare := `{"id":"` + projectID + `","name":"fresh","owner":"","description":"","services":[],"created_at":"x","repository_count":0,
"kpis":{"security":{"key":"security","grade":null,"counts":{}}},"last_gate_status":null,"last_gate_at":null,"last_gate_repository_path":null}`
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		if r.Method+" "+r.URL.Path == "GET /api/v1/projects" {
			_, _ = w.Write([]byte(`[` + bare + `]`))
			return true
		}
		return false
	}
	stdout, _, err := execCLI(t, "status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, `"-"`) {
		t.Fatalf("placeholder in JSON:\n%s", stdout)
	}
	var page struct {
		Total int              `json:"total"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal([]byte(stdout), &page); err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("%v\n%s", err, stdout)
	}
	item := page.Items[0]
	for _, k := range []string{"last_gate", "last_gate_at", "last_gate_repository"} {
		if v, ok := item[k]; !ok || v != nil {
			t.Errorf("%s = %v (present %v), want null", k, v, ok)
		}
	}
	grades := item["grades"].(map[string]any)
	for _, k := range kpiOrder {
		if v, ok := grades[k]; !ok || v != nil {
			t.Errorf("grade %s = %v (present %v), want null", k, v, ok)
		}
	}
	// The table keeps its dashes.
	stdout, _, err = execCLI(t, "status")
	if err != nil || !strings.Contains(stdout, "fresh    -    -    -      -    -       -          1") {
		t.Fatalf("%v\n%s", err, stdout)
	}
}

// TestStatusParallel: the per-project lookups run concurrently (bounded) and the output keeps
// the order by name.
func TestStatusParallel(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	const n = 30
	var projects []string
	for i := range n {
		id := fmt.Sprintf("%08d-0000-4000-8000-000000000000", i)
		projects = append(projects, `{"id":"`+id+`","name":"p`+fmt.Sprintf("%02d", i)+`","repository_count":1,"kpis":{},"services":[]}`)
	}
	rand.Shuffle(len(projects), func(i, j int) { projects[i], projects[j] = projects[j], projects[i] })
	var inFlight, peak atomic.Int32
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/projects":
			_, _ = w.Write([]byte(`[` + strings.Join(projects, ",") + `]`))
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/kpis"):
			cur := inFlight.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			time.Sleep(time.Duration(5+rand.IntN(20)) * time.Millisecond)
			inFlight.Add(-1)
			_, _ = w.Write([]byte(`{"kpis":[],"recent_scans":[],"repositories":[]}`))
		default:
			return false
		}
		return true
	}
	start := time.Now()
	stdout, stderr, err := execCLI(t, "status", "--json")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var page struct {
		Items []projectStatus `json:"items"`
	}
	if err := json.Unmarshal([]byte(stdout), &page); err != nil || len(page.Items) != n {
		t.Fatalf("%v\n%s", err, stdout)
	}
	names := make([]string, 0, n)
	for _, it := range page.Items {
		names = append(names, it.Name)
	}
	if !slices.IsSorted(names) {
		t.Errorf("order %v", names)
	}
	if p := peak.Load(); p < 2 || p > statusConcurrency {
		t.Errorf("peak of %d concurrent KPI requests, want 2..%d", p, statusConcurrency)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("status took %s", d)
	}
	stdout, _, err = execCLI(t, "status")
	if err != nil {
		t.Fatal(err)
	}
	if i, j := strings.Index(stdout, "p00 "), strings.Index(stdout, "p29 "); i < 0 || j < i {
		t.Errorf("table order:\n%s", stdout)
	}
}

// TestInitDetect: --detect prints the detection and writes nothing; --json alone still does that
// for now, with a note; --json --detect=false prints the result of a real init.
func TestInitDetect(t *testing.T) {
	clearCI(t)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "app.py"), []byte("print(1)\n"), 0o644)
	tests := []struct {
		args     []string
		note     bool
		wantLang bool
	}{
		{args: []string{"init", "--detect", "--dir", dir}, wantLang: true},
		{args: []string{"init", "--json", "--dir", dir}, note: true, wantLang: true},
		{args: []string{"init", "--detect", "--json", "--dir", dir}, wantLang: true},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			stdout, stderr, err := execCLI(t, tt.args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			var res map[string]any
			if err := json.Unmarshal([]byte(stdout), &res); err != nil || (res["languages"] != nil) != tt.wantLang {
				t.Fatalf("%v\n%s", err, stdout)
			}
			if got := strings.Contains(stderr, "use --detect"); got != tt.note {
				t.Errorf("deprecation note %v:\n%s", got, stderr)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 1 {
				t.Errorf("init wrote files: %v", entries)
			}
		})
	}

	// A real init with JSON output.
	f := newFakeAPI(t)
	f.extra = func(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
		if r.Method+" "+r.URL.Path == "POST /api/v1/repositories/"+repoID+"/pipeline" {
			_ = json.NewEncoder(w).Encode(map[string]any{"files": []map[string]string{{"path": ".github/workflows/leuchtfeuer.yml", "content": "name: Leuchtfeuer\n"}},
				"config": "version: 1\n", "warnings": []string{"a warning"}})
			return true
		}
		return false
	}
	repo := remoteRepo(t, "https://github.com/acme/shop.git")
	fr := &fakeRunner{installed: map[string]bool{}}
	stdout, stderr, err := runInit(t, &initOpts{dir: repo, remote: "origin", noToken: true, asJSON: true}, fr.deps(nil))
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var res struct {
		Project  struct{ Name string }
		Files    []fileChange
		Warnings []string
		Commit   []string
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || res.Project.Name != "shop" || len(res.Files) != 2 ||
		!slices.Contains(res.Commit, ".github/workflows/leuchtfeuer.yml") || !slices.Equal(res.Warnings, []string{"a warning"}) {
		t.Fatalf("%v\n%s", err, stdout)
	}
	if _, err := os.Stat(filepath.Join(repo, ".github", "workflows", "leuchtfeuer.yml")); err != nil {
		t.Fatalf("the real init wrote no pipeline: %v", err)
	}
	if f.last("POST", "/api/v1/repositories/"+repoID+"/pipeline") == nil {
		t.Fatal("no pipeline request")
	}
}

// TestTokenRevokeByPrefix: a unique prefix of any kind of token is enough; --ci looks only among
// CI tokens and revokes through the CI token endpoint.
func TestTokenRevokeByPrefix(t *testing.T) {
	clearCI(t)
	const (
		personal = "abcdef01-1111-4111-8111-111111111111"
		ingest   = "abcdef02-2222-4222-8222-222222222222"
		ciTok    = "c1c1c1c1-3333-4333-8333-333333333333"
	)
	f := newFakeAPI(t)
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/admin/tokens":
			all := []string{
				`{"id":"` + personal + `","kind":"personal","name":"laptop","prefix":"lfp_aa","scopes":["read"],"username":"jane","created_at":"x"}`,
				`{"id":"` + ingest + `","kind":"ingest","name":"pi","prefix":"lfi_bb","scopes":[],"created_at":"x"}`,
				`{"id":"` + ciTok + `","kind":"ci","name":"GitLab CI","prefix":"lfci_cc","scopes":[],"created_at":"x"}`,
			}
			if r.URL.Query().Get("kind") == "ci" {
				all = all[2:]
			}
			_, _ = w.Write([]byte(`[` + strings.Join(all, ",") + `]`))
		case "DELETE /api/v1/admin/tokens/" + personal, "DELETE /api/v1/admin/tokens/" + ingest, "DELETE /api/v1/ci-tokens/" + ciTok,
			"DELETE /api/v1/admin/tokens/" + ciTok:
			w.WriteHeader(http.StatusNoContent)
		default:
			return false
		}
		return true
	}
	tests := []struct {
		name    string
		args    []string
		want    string
		deleted string
		listed  bool
		err     string
	}{
		{name: "personal by prefix", args: []string{"abcdef01"}, want: `personal token "laptop"`, deleted: "/api/v1/admin/tokens/" + personal, listed: true},
		{name: "ci token without --ci", args: []string{"c1c1c1"}, want: `ci token "GitLab CI"`, deleted: "/api/v1/ci-tokens/" + ciTok, listed: true},
		{name: "ci token with --ci", args: []string{"c1c1c1c1", "--ci"}, want: "Revoked", deleted: "/api/v1/ci-tokens/" + ciTok, listed: true},
		{name: "full id needs no lookup", args: []string{ingest}, want: "Revoked " + ingest, deleted: "/api/v1/admin/tokens/" + ingest},
		{name: "ambiguous", args: []string{"abcdef"}, err: "is ambiguous"},
		{name: "--ci narrows", args: []string{"abcdef01", "--ci"}, err: `no token id starts with "abcdef01"`},
		{name: "not an id", args: []string{"t1"}, err: "is not a token id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.mu.Lock()
			f.calls = nil
			f.mu.Unlock()
			stdout, _, err := execCLI(t, append([]string{"token", "revoke"}, tt.args...)...)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil || !strings.Contains(stdout, tt.want) {
				t.Fatalf("%v\n%s", err, stdout)
			}
			if f.last("DELETE", tt.deleted) == nil {
				t.Errorf("no DELETE %s", tt.deleted)
			}
			if (f.last("GET", "/api/v1/admin/tokens") != nil) != tt.listed {
				t.Errorf("listed tokens: want %v", tt.listed)
			}
		})
	}
}

// TestTokenCreateForUser: --user resolves the user name and sends its id; only admins may.
func TestTokenCreateForUser(t *testing.T) {
	clearCI(t)
	const userID = "7a7a7a7a-0000-4000-8000-000000000000"
	f := newFakeAPI(t)
	forbidden := false
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		if r.Method+" "+r.URL.Path != "GET /api/v1/admin/users" {
			return false
		}
		if forbidden {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":"Admins only.","code":"admin_required"}`))
			return true
		}
		_, _ = w.Write([]byte(`[{"id":"` + userID + `","username":"Jane","display_name":"Jane Doe","is_admin":false,"must_change_password":false,"disabled":false,"created_at":"x"},
			{"id":"7b7b7b7b-0000-4000-8000-000000000000","username":"max","display_name":"Max","is_admin":true,"must_change_password":false,"disabled":false,"created_at":"x"}]`))
		return true
	}
	tests := []struct {
		name   string
		args   []string
		user   any
		err    string
		before func()
	}{
		{name: "by name", args: []string{"--name", "laptop", "--user", "Jane", "--scope", "write"}, user: userID},
		{name: "case-insensitive", args: []string{"--name", "laptop", "--user", "jane"}, user: userID},
		{name: "yourself", args: []string{"--name", "laptop"}, user: nil},
		{name: "unknown user", args: []string{"--name", "x", "--user", "nobody"}, err: `no user "nobody"`},
		{name: "not for ingest tokens", args: []string{"--name", "x", "--kind", "ingest", "--user", "jane"}, err: "--user goes with personal tokens"},
		{name: "admins only", args: []string{"--name", "x", "--user", "jane"}, err: "only an admin may create a token for another user", before: func() { forbidden = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.before != nil {
				tt.before()
			}
			f.mu.Lock()
			f.calls = nil
			f.mu.Unlock()
			_, _, err := execCLI(t, append([]string{"token", "create"}, tt.args...)...)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err %v, want %q", err, tt.err)
				}
				if f.last("POST", "/api/v1/admin/tokens") != nil {
					t.Fatal("a token was created")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c := f.last("POST", "/api/v1/admin/tokens")
			if c == nil || c.Body["user_id"] != tt.user || c.Body["kind"] != "personal" {
				t.Fatalf("create %+v", c)
			}
		})
	}
}

// TestFlagAliases: the old spellings keep working next to the new ones.
func TestFlagAliases(t *testing.T) {
	clearCI(t)
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a/go.mod": goMod, "b/go.mod": goMod})
	_, stderr, _ := runDepsUpdate(t, &fakeGoRunner{}, "--ecosystem", "go", "-C", root, "--project-dir", "a", "--dir", "b")
	if !strings.Contains(stderr, "in 2 project(s)") {
		t.Fatalf("--project-dir and --dir must both count:\n%s", stderr)
	}

	repo := gitRepo(t)
	t.Setenv("LEUCHTFEUER_URL", "")
	if _, stderr, err := execCLI(t, "hook", "init", "-C", repo, "--url", "https://lf.example.com"); err != nil || !strings.Contains(stderr, "Wrote ") {
		t.Fatalf("hook init --url: %v %s", err, stderr)
	}
	committed, _ := os.ReadFile(filepath.Join(repo, ".githooks", "pre-commit"))
	if !strings.Contains(string(committed), "default_server='https://lf.example.com'") {
		t.Fatal("--url did not set the server")
	}
}

// TestNotAGitRepository: no Git internals, a hint instead.
func TestNotAGitRepository(t *testing.T) {
	clearCI(t)
	for _, args := range [][]string{{"precommit", "-C", t.TempDir()}, {"hook", "install", "-C", t.TempDir()}} {
		_, _, err := execCLI(t, args...)
		if err == nil || !strings.Contains(err.Error(), "not inside a git repository (run it in a clone, or pass -C <dir>)") ||
			strings.Contains(err.Error(), "exit status") || strings.Contains(err.Error(), "fatal:") {
			t.Fatalf("%s: %v", args[0], err)
		}
	}
}

// TestCompletion: enum flags complete their values, comma lists after the last comma.
func TestCompletion(t *testing.T) {
	clearCI(t)
	tests := []struct {
		args    []string
		want    []string
		notWant []string
	}{
		{args: []string{"__complete", "findings", "--severity", "h"}, want: []string{"high"}, notWant: []string{"low"}},
		{args: []string{"__complete", "findings", "--severity", "high,c"}, want: []string{"high,critical"}},
		{args: []string{"__complete", "findings", "--state", "high,"}, want: []string{"high,open"}},
		{args: []string{"__complete", "inbox", "--type", "gate"}, want: []string{"gate_failed"}},
		{args: []string{"__complete", "subscribe", "webhook", "--format", ""}, want: []string{"github-dispatch", "gitlab-trigger", "json"}},
		{args: []string{"__complete", "findings", "--tool", "ruf"}, want: []string{"ruff"}},
		// No server configured: the dynamic completions stay quiet.
		{args: []string{"__complete", "status", "--project", ""}, notWant: []string{"shop"}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args[1:], " "), func(t *testing.T) {
			stdout, _, err := execCLI(t, tt.args...)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tt.want {
				if !strings.Contains(stdout, w+"\n") {
					t.Errorf("lacks %q:\n%s", w, stdout)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(stdout, w) {
					t.Errorf("has %q:\n%s", w, stdout)
				}
			}
		})
	}

	// With a server: project names and event ids.
	newFakeAPI(t)
	stdout, _, err := execCLI(t, "__complete", "status", "--project", "s")
	if err != nil || !strings.Contains(stdout, "shop\n") {
		t.Fatalf("%v\n%s", err, stdout)
	}
	stdout, _, err = execCLI(t, "__complete", "prompt", "")
	if err != nil || !strings.Contains(stdout, "33333333\tgate_failed: 2 new high findings") {
		t.Fatalf("%v\n%s", err, stdout)
	}
}

func TestDidYouMean(t *testing.T) {
	tests := []struct{ v, want string }{
		{"opn", "open"}, {"hihg", "high"}, {"gate", "gate_failed"}, {"zzzzzz", ""}, {"crit", "critical"},
	}
	known := append(append(append([]string{}, findingStates...), severities...), eventTypes...)
	for _, tt := range tests {
		got := didYouMean(tt.v, known)
		if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.v, got, tt.want)
		}
	}
}

// TestPersonalSubscription: subscribe email --me creates a personal subscription; list shows its
// owner.
func TestPersonalSubscription(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	noEmail := false
	f.extra = func(w http.ResponseWriter, r *http.Request, body map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/subscriptions":
			if body["personal"] == true && noEmail {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"detail":"Your user has no e-mail address.","code":"email_required"}`))
				return true
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + subID + `","name":"","kind":"email","email":"jane@example.com","personal":true,"owner":"jane","event_types":[],"enabled":true,"created_at":"x"}`))
		case "GET /api/v1/subscriptions":
			_, _ = w.Write([]byte(`[{"id":"` + subID + `","name":"","kind":"email","email":"jane@example.com","personal":true,"owner":"jane","event_types":[],"enabled":true,"created_at":"x"}]`))
		default:
			return false
		}
		return true
	}
	tests := []struct {
		name  string
		args  []string
		body  map[string]any
		err   string
		setup func()
	}{
		{name: "me", args: []string{"--me", "--project", "shop"}, body: map[string]any{"personal": true, "email": nil, "project_id": projectID}},
		{name: "to", args: []string{"--to", "team@example.com"}, body: map[string]any{"personal": nil, "email": "team@example.com"}},
		{name: "argument", args: []string{"team@example.com"}, body: map[string]any{"email": "team@example.com"}},
		{name: "me and an address", args: []string{"--me", "team@example.com"}, err: "--me sends to your own address"},
		{name: "me and to", args: []string{"--me", "--to", "team@example.com"}, err: "--me and --to exclude each other"},
		{name: "address twice", args: []string{"a@example.com", "--to", "b@example.com"}, err: "give the address once"},
		{name: "no address", args: nil, err: "email needs an address"},
		{name: "no e-mail address of the user", args: []string{"--me"}, err: "email_required", setup: func() { noEmail = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup != nil {
				tt.setup()
			}
			f.mu.Lock()
			f.calls = nil
			f.mu.Unlock()
			_, _, err := execCLI(t, append([]string{"subscribe", "email"}, tt.args...)...)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err %v, want %q", err, tt.err)
				}
				if tt.setup != nil && !strings.Contains(describeError(err, nil, "").hint, "account page") {
					t.Errorf("no hint: %+v", describeError(err, nil, ""))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c := f.last("POST", "/api/v1/subscriptions")
			for k, v := range tt.body {
				if c.Body[k] != v {
					t.Errorf("%s = %v, want %v (%+v)", k, c.Body[k], v, c.Body)
				}
			}
		})
	}
	stdout, _, err := execCLI(t, "subscribe", "list")
	if err != nil || !strings.Contains(stdout, "email (personal)") || !strings.Contains(stdout, "jane@example.com") || !strings.Contains(stdout, "OWNER") ||
		!strings.Contains(stdout, " jane ") {
		t.Fatalf("%v\n%s", err, stdout)
	}
}

// TestInboxState: --state picks the problems' state; closed lists every closed one.
func TestInboxState(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	tests := []struct {
		args  []string
		state string
		err   string
	}{
		{args: []string{"inbox"}, state: "state=open"},
		{args: []string{"inbox", "--state", "Closed"}, state: "state=closed"},
		{args: []string{"inbox", "--state", "fixed"}, state: "state=fixed"},
		{args: []string{"inbox", "--all"}, state: "state=all"},
		{args: []string{"inbox", "--state", "done"}, err: `unknown state "done"`},
		{args: []string{"inbox", "--all", "--state", "fixed"}, err: "--all lists every event"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			f.mu.Lock()
			f.calls = nil
			f.mu.Unlock()
			stdout, _, err := execCLI(t, tt.args...)
			if tt.err != "" {
				if exitCodeFor(err) != ExitUsage || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("exit %d, err %v", exitCodeFor(err), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c := f.last("GET", "/api/v1/events"); c == nil || !strings.Contains(c.Query, tt.state) {
				t.Fatalf("query %+v, want %s", c, tt.state)
			}
			if tt.state != "state=open" && !strings.Contains(stdout, "[open]") {
				t.Errorf("the state is not shown:\n%s", stdout)
			}
		})
	}
}

// TestToolTimeoutFlag: daily, sbom and deps update call their tool's time limit --tool-timeout;
// the old --timeout still works there (hidden, deprecated).
func TestToolTimeoutFlag(t *testing.T) {
	clearCI(t)
	for _, path := range [][]string{{"daily"}, {"sbom"}, {"deps", "update"}} {
		t.Run(strings.Join(path, " "), func(t *testing.T) {
			stdout, _, err := execCLI(t, append(path, "--help")...)
			if err != nil || !strings.Contains(stdout, "--tool-timeout duration") || strings.Contains(stdout, "--timeout duration") {
				t.Fatalf("%v\n%s", err, stdout)
			}
			root := newRootCmd(&globalOpts{stdout: io.Discard, stderr: io.Discard})
			cmd, _, err := root.Find(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.ParseFlags([]string{"--timeout", "90s"}); err != nil {
				t.Fatal(err)
			}
			if v := cmd.Flags().Lookup("tool-timeout").Value.String(); v != "1m30s" {
				t.Fatalf("--timeout did not set the tool timeout: %s", v)
			}
		})
	}
}
