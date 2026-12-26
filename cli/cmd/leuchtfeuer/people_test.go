package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	projectID = "11111111-1111-1111-1111-111111111111"
	repoID    = "22222222-2222-2222-2222-222222222222"
	eventID   = "33333333-3333-3333-3333-333333333333"
	findingID = "44444444-4444-4444-4444-444444444444"
	subID     = "55555555-5555-5555-5555-555555555555"
	tokenID   = "88888888-8888-8888-8888-888888888888"
)

// apiCall is one request the fake API saw.
type apiCall struct {
	Method, Path, Query, Actor, UserAgent string
	Body                                  map[string]any
}

// fakeAPI answers the people and agent endpoints with canned data and records every request.
type fakeAPI struct {
	mu    sync.Mutex
	calls []apiCall
	srv   *httptest.Server
	// extra handles paths the default switch does not know (init's endpoints).
	extra func(w http.ResponseWriter, r *http.Request, body map[string]any) bool
}

func (f *fakeAPI) last(method, path string) *apiCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].Method == method && f.calls[i].Path == path {
			c := f.calls[i]
			return &c
		}
	}
	return nil
}

const projectJSON = `{"id":"` + projectID + `","name":"shop","owner":"web","description":"","services":["shop/web"],"created_at":"2026-12-01T10:00:00Z",
"repository_count":1,"kpis":{"security":{"key":"security","grade":"B","counts":{}},"reliability":{"key":"reliability","grade":"A","counts":{}}},
"last_gate_status":"failed","last_gate_at":"2026-12-12T08:00:00Z","last_gate_repository_path":"acme/shop"}`

const eventJSON = `{"id":"` + eventID + `","type":"gate_failed","project":{"id":"` + projectID + `","name":"shop","repository":"acme/shop"},
"branch":"main","commit":"abc","summary":"2 new high findings","handoff":"Fix them in app/main.py.\nleuchtfeuer prompt ` + eventID + `",
"details":{},"state":"open","latest":true,"problem_id":"p1","occurrences":1,"first_seen_at":"2026-12-12T08:00:00Z","last_seen_at":"2026-12-12T08:00:00Z","url":"https://lf.example/problems/p1","created_at":"2026-12-12T08:00:00Z"`

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			_ = json.Unmarshal(b, &body)
		}
		f.mu.Lock()
		f.calls = append(f.calls, apiCall{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Actor: r.Header.Get("X-Leuchtfeuer-Actor"),
			UserAgent: r.Header.Get("User-Agent"), Body: body})
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer lfp_test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"The token is unknown, expired or revoked.","code":"invalid_token"}`))
			return
		}
		if f.extra != nil && f.extra(w, r, body) {
			return
		}
		key := r.Method + " " + r.URL.Path
		switch key {
		case "GET /api/v1/projects":
			_, _ = w.Write([]byte(`[` + projectJSON + `]`))
		case "GET /api/v1/projects/" + projectID:
			_, _ = w.Write([]byte(projectJSON))
		case "PATCH /api/v1/projects/" + projectID:
			out := map[string]any{}
			_ = json.Unmarshal([]byte(projectJSON), &out)
			out["services"] = body["services"]
			_ = json.NewEncoder(w).Encode(out)
		case "POST /api/v1/projects":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + projectID + `","name":"` + body["name"].(string) + `","owner":"","description":"","created_at":"x"}`))
		case "GET /api/v1/projects/" + projectID + "/repositories":
			_, _ = w.Write([]byte(`[{"id":"` + repoID + `","project_id":"` + projectID + `","provider_kind":"github","path":"acme/shop","url":"https://github.com/acme/shop","default_branch":"main","languages":{},"created_at":"x",
			"last_scan":{"id":"s1","repository_id":"` + repoID + `","commit_sha":"abc","branch":"main","is_default_branch":true,"status":"done","gate_status":"failed","created_at":"x"}}]`))
		case "GET /api/v1/repositories":
			if !strings.EqualFold(r.URL.Query().Get("path"), "acme/shop") || r.URL.Query().Get("provider") == "gitlab" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":"` + repoID + `","project_id":"` + projectID + `","provider_kind":"github","path":"acme/shop","url":"https://github.com/acme/shop","default_branch":"main","languages":{},"created_at":"x"}]`))
		case "GET /api/v1/projects/" + projectID + "/kpis":
			_, _ = w.Write([]byte(`{"kpis":[],"recent_scans":[{"id":"s1","repository_id":"` + repoID + `","repository_path":"acme/shop","commit_sha":"abcdef1234567890","branch":"main","is_default_branch":true,"status":"done","gate_status":"failed","created_at":"2026-12-12T08:00:00Z","new_count":2}]}`))
		case "GET /api/v1/repositories/" + repoID + "/scans":
			_, _ = w.Write([]byte(`{"items":[{"id":"66666666-6666-6666-6666-666666666666","repository_id":"` + repoID + `","commit_sha":"abc","branch":"feature","is_default_branch":false,"status":"done","gate_status":"passed","created_at":"x"}],"total":1,"page":1,"page_size":1}`))
		case "GET /api/v1/findings":
			_, _ = w.Write([]byte(`{"items":[{"id":"` + findingID + `","repository_id":"` + repoID + `","repository_path":"acme/shop","fingerprint":"fp","tool":"ruff","rule_id":"S602",
			"severity":"high","category":"lint","kpi":"security","cwe":[],"message":"shell=True","file":"app/main.py","start_line":9,"status":"open","labels":[],
			"is_legacy":false,"on_default_branch":true,"suppressed":false,"first_seen_at":"x","last_seen_at":"x"}],"total":1,"page":1,"page_size":100}`))
		case "POST /api/v1/findings/triage":
			_, _ = w.Write([]byte(`{"updated":1}`))
		case "GET /api/v1/events":
			_, _ = w.Write([]byte(`{"items":[` + eventJSON + `}],"total":1,"page":1,"page_size":200}`))
		case "GET /api/v1/events/" + eventID:
			_, _ = w.Write([]byte(eventJSON + `,"prompt":"# Fix the gate\n\nRun the tests."}`))
		case "POST /api/v1/events/" + eventID + "/state":
			_, _ = w.Write([]byte(strings.Replace(eventJSON, `"state":"open"`, `"state":"`+body["state"].(string)+`"`, 1) + `}`))
		case "POST /api/v1/admin/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"t1","kind":"` + body["kind"].(string) + `","name":"n","prefix":"lfi_ab","scopes":[],"created_at":"x","token":"lfi_secretvalue"}`))
		case "GET /api/v1/admin/tokens":
			_, _ = w.Write([]byte(`[{"id":"t1","kind":"ingest","name":"pi","prefix":"lfi_ab","scopes":[],"created_at":"x"}]`))
		case "DELETE /api/v1/admin/tokens/" + tokenID:
			w.WriteHeader(http.StatusNoContent)
		case "POST /api/v1/subscriptions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + subID + `","name":"","kind":"` + body["kind"].(string) + `","url":"http://ha.local:8123/api/webhook/x?token=y","format":"json","secret_set":true,"event_types":["bug"],"enabled":true,"created_at":"x","updated_at":"x"}`))
		case "GET /api/v1/subscriptions":
			_, _ = w.Write([]byte(`[{"id":"` + subID + `","name":"","kind":"email","email":"team@example.com","secret_set":false,"event_types":[],"enabled":true,"created_at":"x","updated_at":"x"}]`))
		case "DELETE /api/v1/subscriptions/" + subID:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"detail":"Not found: ` + key + `","code":"not_found"}`))
		}
	}))
	t.Cleanup(f.srv.Close)
	t.Setenv("LEUCHTFEUER_URL", f.srv.URL)
	t.Setenv("LEUCHTFEUER_TOKEN", "lfp_test")
	return f
}

func TestPeopleCommands(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	tests := []struct {
		name  string
		args  []string
		want  []string
		check func(t *testing.T)
	}{
		{name: "status", args: []string{"status"}, want: []string{"shop", "B", "failed", "1"}},
		{name: "status one project", args: []string{"status", "--project", "shop"}, want: []string{"Open problems:", "  33333333  gate_failed", "Open: https://lf.example/problems/p1", "Recent scans:", "abcdef123456"}},
		{name: "status full ids", args: []string{"status", "--project", "shop", "--full-ids"}, want: []string{eventID}},
		{name: "findings", args: []string{"findings", "--project", "shop", "--severity", "high,critical", "--new"}, want: []string{"44444444  high", "ruff:S602", "app/main.py:9"},
			check: func(t *testing.T) {
				c := f.last("GET", "/api/v1/findings")
				for _, q := range []string{"project_id=" + projectID, "severity=high", "severity=critical", "new_only=true", "status=open", "status=confirmed"} {
					if !strings.Contains(c.Query, q) {
						t.Errorf("query %q lacks %q", c.Query, q)
					}
				}
			}},
		{name: "findings of a branch", args: []string{"findings", "--repo", "acme/shop", "--branch", "feature", "--full-ids"}, want: []string{findingID},
			check: func(t *testing.T) {
				if c := f.last("GET", "/api/v1/findings"); !strings.Contains(c.Query, "scan_id=66666666") {
					t.Errorf("query %q", c.Query)
				}
			}},
		{name: "triage accept risk", args: []string{"--actor", "Jane", "triage", findingID, "--accept-risk", "--until", "2099-01-31", "--reason", "next release"}, want: []string{"1 finding(s) now accepted_risk"},
			check: func(t *testing.T) {
				c := f.last("POST", "/api/v1/findings/triage")
				if c.Actor != "Jane" || c.Body["status"] != "accepted_risk" || c.Body["justification"] != "next release" || c.Body["expires_at"] != "2099-01-31T23:59:59Z" {
					t.Errorf("triage %+v", c)
				}
				if !strings.HasPrefix(c.UserAgent, "leuchtfeuer-cli/") {
					t.Errorf("user agent %q", c.UserAgent)
				}
			}},
		{name: "inbox", args: []string{"inbox", "--type", "gate_failed"}, want: []string{"33333333  gate_failed", "shop · acme/shop@main", "Fix them in app/main.py.", "    Open: https://lf.example/problems/p1"},
			check: func(t *testing.T) {
				if c := f.last("GET", "/api/v1/events"); !strings.Contains(c.Query, "state=open") || !strings.Contains(c.Query, "type=gate_failed") {
					t.Errorf("query %q", c.Query)
				}
			}},
		{name: "prompt", args: []string{"prompt", eventID}, want: []string{"# Fix the gate", "Run the tests."}},
		{name: "prompt handoff", args: []string{"prompt", eventID, "--handoff"}, want: []string{"Fix them in app/main.py.\nleuchtfeuer prompt " + eventID + "\n\nOpen: https://lf.example/problems/p1\n"}},
		{name: "prompt by prefix", args: []string{"prompt", "333333"}, want: []string{"# Fix the gate"},
			check: func(t *testing.T) {
				if c := f.last("GET", "/api/v1/events"); !strings.Contains(c.Query, "id_prefix=333333") || !strings.Contains(c.Query, "state=all") {
					t.Errorf("lookup query %q", c.Query)
				}
				if f.last("GET", "/api/v1/events/"+eventID) == nil {
					t.Error("the full id was not fetched")
				}
			}},
		{name: "event fixed", args: []string{"event", "fixed", eventID, "--reason", "deployed"}, want: []string{"problem fixed"},
			check: func(t *testing.T) {
				if c := f.last("POST", "/api/v1/events/"+eventID+"/state"); c.Body["state"] != "fixed" || c.Body["reason"] != "deployed" {
					t.Errorf("state %+v", c.Body)
				}
			}},
		{name: "event dismiss", args: []string{"event", "dismiss", "33333333"}, want: []string{"problem dismissed"}},
		{name: "triage by prefix", args: []string{"triage", "444444", "--repo", "acme/shop", "--wont-fix", "--reason", "legacy"}, want: []string{"1 finding(s) now wont_fix"},
			check: func(t *testing.T) {
				if c := f.last("GET", "/api/v1/findings"); !strings.Contains(c.Query, "id_prefix=444444") || !strings.Contains(c.Query, "repository_id="+repoID) ||
					!strings.Contains(c.Query, "include_fixed=true") {
					t.Errorf("lookup query %q", c.Query)
				}
				if c := f.last("POST", "/api/v1/findings/triage"); c.Body["finding_ids"].([]any)[0] != findingID {
					t.Errorf("triage %+v", c.Body)
				}
			}},
		{name: "project list", args: []string{"project", "list"}, want: []string{"11111111  shop", "shop/web"}},
		{name: "project list full ids", args: []string{"project", "list", "--full-ids"}, want: []string{projectID}},
		{name: "project show", args: []string{"project", "show", "shop"}, want: []string{"shop (11111111)", "Repositories:", "22222222  acme/shop", "security B"}},
		{name: "project create", args: []string{"project", "create", "blog", "--services", "blog/*"}, want: []string{"Created project blog"},
			check: func(t *testing.T) {
				if c := f.last("POST", "/api/v1/projects"); c.Body["name"] != "blog" || c.Body["services"].([]any)[0] != "blog/*" {
					t.Errorf("create %+v", c.Body)
				}
			}},
		{name: "project services add", args: []string{"project", "services", "shop", "--add", "shop/api"}, want: []string{"shop/web, shop/api"}},
		{name: "token create ingest", args: []string{"token", "create", "--kind", "ingest", "--name", "pi"}, want: []string{"lfi_secretvalue"},
			check: func(t *testing.T) {
				if c := f.last("POST", "/api/v1/admin/tokens"); c.Body["kind"] != "ingest" || c.Body["scopes"] != nil {
					t.Errorf("token %+v", c.Body)
				}
			}},
		{name: "token list", args: []string{"token", "list", "--kind", "ingest"}, want: []string{"lfi_ab", "pi"}},
		{name: "token revoke", args: []string{"token", "revoke", tokenID}, want: []string{"Revoked " + tokenID}},
		{name: "subscribe webhook", args: []string{"subscribe", "webhook", "--url", "http://ha.local:8123/api/webhook/x", "--secret", "s3cr3t-value",
			"--header", "Authorization=Bearer abc", "--events", "bug,gate_failed", "--project", "shop"}, want: []string{"Created subscription", "/api/webhook/x?…"},
			check: func(t *testing.T) {
				c := f.last("POST", "/api/v1/subscriptions")
				h, _ := c.Body["headers"].(map[string]any)
				if c.Body["kind"] != "webhook" || c.Body["format"] != "json" || c.Body["secret"] != "s3cr3t-value" || h["Authorization"] != "Bearer abc" ||
					c.Body["project_id"] != projectID || len(c.Body["event_types"].([]any)) != 2 {
					t.Errorf("subscription %+v", c.Body)
				}
			}},
		{name: "subscribe email", args: []string{"subscribe", "email", "team@example.com"}, want: []string{"Created subscription"},
			check: func(t *testing.T) {
				if c := f.last("POST", "/api/v1/subscriptions"); c.Body["email"] != "team@example.com" || c.Body["project_id"] != nil {
					t.Errorf("subscription %+v", c.Body)
				}
			}},
		{name: "subscribe list", args: []string{"subscribe", "list"}, want: []string{"55555555  email", "team@example.com"}},
		{name: "subscribe list full ids", args: []string{"subscribe", "list", "--full-ids"}, want: []string{subID}},
		{name: "subscribe delete by prefix", args: []string{"subscribe", "delete", "555555"}, want: []string{"Deleted " + subID}},
		{name: "subscribe delete", args: []string{"subscribe", "delete", subID}, want: []string{"Deleted " + subID}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := execCLI(t, tt.args...)
			if err != nil {
				t.Fatalf("%v\n%s\n%s", err, stdout, stderr)
			}
			for _, w := range tt.want {
				if !strings.Contains(stdout, w) {
					t.Errorf("output lacks %q:\n%s", w, stdout)
				}
			}
			if tt.check != nil {
				tt.check(t)
			}
		})
	}
}

func TestPeopleCommandsJSON(t *testing.T) {
	clearCI(t)
	newFakeAPI(t)
	for _, args := range [][]string{
		{"status"}, {"findings"}, {"inbox"}, {"prompt", eventID}, {"project", "list"}, {"project", "show", "shop"},
		{"token", "list"}, {"subscribe", "list"}, {"event", "fixed", eventID}, {"triage", findingID, "--reopen"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			stdout, _, err := execCLI(t, append(args, "--json")...)
			if err != nil {
				t.Fatal(err)
			}
			if !json.Valid([]byte(stdout)) {
				t.Fatalf("not JSON:\n%s", stdout)
			}
		})
	}
}

func TestPeopleCommandErrors(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{name: "triage needs a reason", args: []string{"triage", findingID, "--false-positive"}, want: "--reason is required"},
		{name: "accept risk needs until", args: []string{"triage", findingID, "--accept-risk", "--reason", "x"}, want: "--until"},
		{name: "until in the past", args: []string{"triage", findingID, "--accept-risk", "--until", "2001-01-01", "--reason", "x"}, want: "in the past"},
		{name: "one decision", args: []string{"triage", findingID}, want: "triage needs a decision: --false-positive, --wont-fix, --accept-risk or --reopen"},
		{name: "two decisions", args: []string{"triage", findingID, "--reopen", "--wont-fix"}, want: "--wont-fix and --reopen exclude each other"},
		{name: "finding id", args: []string{"triage", "abc", "--reopen"}, want: "not a finding id"},
		{name: "short event prefix", args: []string{"prompt", "33333"}, want: "at least its first 6 characters"},
		{name: "unknown event prefix", args: []string{"event", "fixed", "abcdef12"}, want: `no event id starts with "abcdef12" (leuchtfeuer inbox --all lists them; a problem needs its full id or its link)`},
		{name: "unknown event type", args: []string{"inbox", "--type", "nope"}, want: "unknown event type"},
		{name: "unknown project", args: []string{"status", "--project", "nope"}, want: `no project "nope"`},
		{name: "branch without repo", args: []string{"findings", "--branch", "x"}, want: "--branch needs --repo"},
		{name: "scope on ingest token", args: []string{"token", "create", "--kind", "ingest", "--name", "x", "--scope", "admin"}, want: "fixed rights"},
		{name: "webhook format", args: []string{"subscribe", "webhook", "--url", "https://x.example", "--format", "slack"}, want: "--format"},
		{name: "header shape", args: []string{"subscribe", "webhook", "--url", "https://x.example", "--header", "secretvalue"}, want: "want Name=value"},
		{name: "bad token", args: []string{"status"}, env: map[string]string{"LEUCHTFEUER_TOKEN": "lfp_wrong"}, want: "invalid_token"},
		{name: "no URL", args: []string{"inbox"}, env: map[string]string{"LEUCHTFEUER_URL": ""}, want: "no server URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			_, _, err := execCLI(t, tt.args...)
			if exitCode(err) != ExitError || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("exit %d, err %v, want %q", exitCode(err), err, tt.want)
			}
		})
	}
	if c := f.last("POST", "/api/v1/findings/triage"); c != nil {
		t.Fatalf("an invalid triage reached the server: %+v", c)
	}
}

func TestConfigFileAndActor(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	cfg := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfg, []byte("url = \""+f.srv.URL+"\"\ntoken = \"lfp_test\"\nactor = \"Max\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEUCHTFEUER_CONFIG", cfg)
	t.Setenv("LEUCHTFEUER_URL", "")
	t.Setenv("LEUCHTFEUER_TOKEN", "")
	if _, _, err := execCLI(t, "event", "dismiss", eventID); err != nil {
		t.Fatal(err)
	}
	if c := f.last("POST", "/api/v1/events/"+eventID+"/state"); c.Actor != "Max" {
		t.Fatalf("actor %q", c.Actor)
	}
	t.Setenv("LEUCHTFEUER_ACTOR", "Erika")
	if _, _, err := execCLI(t, "event", "dismiss", eventID); err != nil {
		t.Fatal(err)
	}
	if c := f.last("POST", "/api/v1/events/"+eventID+"/state"); c.Actor != "Erika" {
		t.Fatalf("the environment must win: actor %q", c.Actor)
	}
}

func TestDoctorPersonalToken(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		switch r.URL.Path {
		case "/api/health":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/whoami":
			_, _ = w.Write([]byte(`{"name":"claude","kind":"personal","scopes":["read"],"actor":null,"expires_at":null,
			"user":{"id":"u1","username":"jane","display_name":"Jane","email":null,"is_admin":false,"must_change_password":true,
			"memberships":[{"project_id":"` + projectID + `","project_name":"shop","role":"viewer"}]}}`))
		default:
			return false
		}
		return true
	}
	t.Setenv("LEUCHTFEUER_ACTOR", "Jane")
	t.Setenv("LEUCHTFEUER_INGEST_TOKEN", "lfp_not_ingest")
	stdout, _, _ := execCLI(t, "doctor", "--dir", t.TempDir())
	for _, want := range []string{"is reachable (from env)", "✓ logged in as jane (member of 1 project)", "! the password must be changed first",
		`personal token "claude" (scopes read, from env)`, `actor "Jane"`, "read-only token",
		"LEUCHTFEUER_INGEST_TOKEN is not an ingest token", "is not HTTPS"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor output lacks %q:\n%s", want, stdout)
		}
	}
}

func TestLogsArcaneNeedsItsEnvironment(t *testing.T) {
	clearCI(t)
	t.Setenv("ARCANE_URL", "https://arcane.example")
	_, _, err := execCLI(t, "logs", "arcane")
	if exitCode(err) != ExitError {
		t.Fatalf("exit %d", exitCode(err))
	}
	for _, want := range []string{"ARCANE_API_KEY", "LEUCHTFEUER_URL", "LEUCHTFEUER_INGEST_TOKEN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %s: %v", want, err)
		}
	}
}

// TestPeopleCommandsIgnoreYMLServer: `server:` of ./.leuchtfeuer.yml comes with whatever is
// checked out; a personal token (from the environment or the config file) must never go there,
// neither from a command nor from shell completion.
func TestPeopleCommandsIgnoreYMLServer(t *testing.T) {
	clearCI(t)
	var hits sync.Map
	yml := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`[]`))
	}))
	defer yml.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".leuchtfeuer.yml"), []byte("server: "+yml.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	cfg := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfg, []byte("token = \"lfp_file\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, env := range []map[string]string{
		{"LEUCHTFEUER_TOKEN": "lfp_env"},
		{"LEUCHTFEUER_CONFIG": cfg},
	} {
		for k, v := range env {
			t.Setenv(k, v)
		}
		_, stderr, code := runCLI(t, "status")
		if code != ExitError || !strings.Contains(stderr, "no server URL") {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if stdout, _, err := execCLI(t, "__complete", "status", "--project", ""); err != nil || strings.Contains(stdout, "shop") {
			t.Fatalf("%v %s", err, stdout)
		}
	}
	hits.Range(func(k, v any) bool {
		t.Fatalf("the yml's server got %v with %v", k, v)
		return false
	})

	// Completion sends no token that would only go out with a warning (the config file's token,
	// saved without a url, to LEUCHTFEUER_URL): nobody would see the warning.
	var asked sync.Map
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.Path, true)
		_, _ = w.Write([]byte(`[{"id":"` + projectID + `","name":"shop"}]`))
	}))
	defer other.Close()
	t.Setenv("LEUCHTFEUER_TOKEN", "")
	t.Setenv("LEUCHTFEUER_URL", other.URL)
	if stdout, _, err := execCLI(t, "__complete", "status", "--project", ""); err != nil || strings.Contains(stdout, "shop") {
		t.Fatalf("%v %s", err, stdout)
	}
	asked.Range(func(k, _ any) bool {
		t.Fatalf("completion sent the token to %v", k)
		return false
	})
}

// TestTokenRevokeCIByRepository: a maintainer (no admin scope) revokes a CI token by its short id
// with --repo, through the repository's own token list.
func TestTokenRevokeCIByRepository(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	const ciID = "c1c1c1c1-0000-0000-0000-000000000001"
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/admin/tokens":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"detail":"Needs the admin role.","code":"admin_required"}`))
		case "GET /api/v1/repositories/" + repoID + "/ci-tokens":
			_, _ = w.Write([]byte(`[{"id":"` + ciID + `","kind":"ci","name":"GitLab CI","prefix":"lfci_ab","scopes":[],"created_at":"x"},
			{"id":"c1c1c1c1-0000-0000-0000-000000000002","kind":"ci","name":"old","prefix":"lfci_cd","scopes":[],"created_at":"x","revoked_at":"x"}]`))
		case "DELETE /api/v1/ci-tokens/" + ciID:
			w.WriteHeader(http.StatusNoContent)
		default:
			return false
		}
		return true
	}
	// Without --repo the admin listing is refused: the hint names the ways out.
	_, stderr, code := runCLI(t, "token", "revoke", "c1c1c1", "--ci")
	if code != ExitAuth || !strings.Contains(stderr, "pass the full token id, or --repo <repository>") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	adminListings := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		n := 0
		for _, c := range f.calls {
			if c.Path == "/api/v1/admin/tokens" {
				n++
			}
		}
		return n
	}
	before := adminListings()
	stdout, stderr, code := runCLI(t, "token", "revoke", "c1c1c1", "-r", "acme/shop")
	if code != ExitOK || !strings.Contains(stdout, `Revoked ci token "GitLab CI" (`+ciID+`)`) || f.last("DELETE", "/api/v1/ci-tokens/"+ciID) == nil {
		t.Fatalf("exit %d: %s %s", code, stdout, stderr)
	}
	if adminListings() != before {
		t.Fatal("--repo must not use the admin listing")
	}
}

// TestEventStateByProblem: a full problem id changes its latest event's state and says which
// problem it was; a shortened problem id does not.
func TestEventStateByProblem(t *testing.T) {
	clearCI(t)
	f := newFakeAPI(t)
	const pid = "99999999-9999-9999-9999-999999999999"
	f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/problems/"+pid {
			_, _ = w.Write([]byte(eventJSON + `}`))
			return true
		}
		return false
	}
	stdout, stderr, code := runCLI(t, "event", "fixed", pid)
	if code != ExitOK || !strings.Contains(stdout, eventID+" (gate_failed): problem fixed") ||
		!strings.Contains(stderr, "problem p1 (gate_failed in shop): 2 new high findings") {
		t.Fatalf("exit %d: %s %s", code, stdout, stderr)
	}
	_, stderr, code = runCLI(t, "event", "dismiss", "999999")
	if code != ExitNotFound || !strings.Contains(stderr, "a problem needs its full id or its link") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}
