package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestStatusWaiting shows "waiting" instead of grades while no repository's default branch has a
// scan, and names the repositories still waiting.
func TestStatusWaiting(t *testing.T) {
	const otherRepo = "77777777-7777-7777-7777-777777777777"
	tests := []struct {
		name     string
		project  string
		repos    string
		scans    string
		kpis     string
		want     []string
		notWant  []string
		lookups  bool
		jsonWait int
	}{
		{
			name:    "no scan at all",
			project: projectJSON,
			repos:   `[{"id":"` + repoID + `","project_id":"` + projectID + `","path":"acme/shop","default_branch":"main","languages":{},"created_at":"x","last_scan":null}]`,
			want:    []string{"waiting", "Waiting for the first scan of the default branch", "shop: acme/shop@main"}, notWant: []string{"grades cover", "  B  "},
			jsonWait: 1,
		},
		{
			name:    "only a feature branch scanned",
			project: projectJSON,
			repos: `[{"id":"` + repoID + `","project_id":"` + projectID + `","path":"acme/shop","default_branch":"main","languages":{},"created_at":"x",
				"last_scan":{"id":"s1","repository_id":"` + repoID + `","commit_sha":"abc","branch":"feature","is_default_branch":false,"status":"done","gate_status":"passed","created_at":"x"}}]`,
			scans: `{"items":[],"total":0,"page":1,"page_size":1}`,
			want:  []string{"waiting", "shop: acme/shop@main"}, lookups: true, jsonWait: 1,
		},
		{
			name:    "one of two repositories waiting",
			project: projectJSON,
			repos: `[{"id":"` + repoID + `","project_id":"` + projectID + `","path":"acme/shop","default_branch":"main","languages":{},"created_at":"x",
				"last_scan":{"id":"s1","repository_id":"` + repoID + `","commit_sha":"abc","branch":"main","is_default_branch":true,"status":"done","gate_status":"passed","created_at":"x"}},
				{"id":"` + otherRepo + `","project_id":"` + projectID + `","path":"acme/worker","default_branch":"develop","languages":{},"created_at":"x","last_scan":null}]`,
			want:    []string{"B", "shop: acme/worker@develop (the grades cover the other repositories)"},
			notWant: []string{"waiting  "}, jsonWait: 1,
		},
		{
			name:    "the server lists the repositories waiting",
			project: projectJSON,
			kpis:    `{"kpis":[],"recent_scans":[],"repositories":[{"repository_id":"` + repoID + `","path":"acme/shop","default_branch":"trunk","default_branch_scanned":false,"last_default_branch_scan_at":null}]}`,
			repos:   `[]`, want: []string{"waiting", "shop: acme/shop@trunk"}, jsonWait: 1,
		},
		{
			name:    "the server says the default branch is scanned",
			project: projectJSON,
			kpis:    `{"kpis":[],"recent_scans":[],"repositories":[{"repository_id":"` + repoID + `","path":"acme/shop","default_branch":"main","default_branch_scanned":true,"last_default_branch_scan_at":"2026-12-12T08:00:00Z"}]}`,
			repos:   `[]`, want: []string{"B"}, notWant: []string{"waiting", "Waiting"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearCI(t)
			f := newFakeAPI(t)
			f.extra = func(w http.ResponseWriter, r *http.Request, _ map[string]any) bool {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/v1/projects":
					_, _ = w.Write([]byte(`[` + tt.project + `]`))
				case "GET /api/v1/projects/" + projectID + "/repositories":
					_, _ = w.Write([]byte(tt.repos))
				case "GET /api/v1/repositories/" + repoID + "/scans":
					_, _ = w.Write([]byte(tt.scans))
				case "GET /api/v1/projects/" + projectID + "/kpis":
					if tt.kpis == "" {
						return false
					}
					_, _ = w.Write([]byte(tt.kpis))
				default:
					return false
				}
				return true
			}
			stdout, stderr, err := execCLI(t, "status")
			if err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			for _, w := range tt.want {
				if !strings.Contains(stdout, w) {
					t.Errorf("output lacks %q:\n%s", w, stdout)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(stdout, w) {
					t.Errorf("output has %q:\n%s", w, stdout)
				}
			}
			if c := f.last("GET", "/api/v1/projects/"+projectID+"/repositories"); tt.kpis != "" && c != nil {
				t.Errorf("the project's KPIs name the repositories: no lookup needed")
			}
			if c := f.last("GET", "/api/v1/repositories/"+repoID+"/scans"); (c != nil) != tt.lookups {
				t.Errorf("scan lookup %+v, want %v", c, tt.lookups)
			} else if c != nil && !strings.Contains(c.Query, "branch=main") {
				t.Errorf("scan lookup %q", c.Query)
			}
			stdout, _, err = execCLI(t, "status", "--json")
			if err != nil {
				t.Fatal(err)
			}
			var page struct {
				Total int             `json:"total"`
				Items []projectStatus `json:"items"`
			}
			err = json.Unmarshal([]byte(stdout), &page)
			out := page.Items
			if err != nil || page.Total != 1 || len(out) != 1 || len(out[0].Waiting) != tt.jsonWait {
				t.Fatalf("json %v: %s", err, stdout)
			}
		})
	}
}
