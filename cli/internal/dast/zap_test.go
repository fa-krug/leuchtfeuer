package dast

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuildZAPPlan(t *testing.T) {
	t.Parallel()
	in := zapPlanInput{
		Target:      "https://staging.example.com/app",
		Include:     []string{"^https://staging\\.example\\.com/app(?:[/?#].*)?$"},
		Exclude:     []string{"(?i)^https://staging\\.example\\.com/app/logout(?:[/?#].*)?$"},
		Headers:     map[string]string{"Cookie": "a=b", "Authorization": "Bearer x"},
		OriginRegex: "^https://staging\\.example\\.com/.*",
		Rate:        10,
		Seconds:     1200,
		ReportDir:   "/tmp/r",
	}
	tests := []struct {
		name   string
		mutate func(*zapPlanInput)
		jobs   []string
	}{
		{name: "passive spider", mutate: func(*zapPlanInput) {}, jobs: []string{"replacer", "spider", "passiveScan-wait", "report"}},
		{name: "active with OpenAPI", mutate: func(p *zapPlanInput) {
			p.Active, p.OpenAPIFile = true, "/tmp/openapi.json"
		}, jobs: []string{"replacer", "openapi", "passiveScan-wait", "activeScan", "report"}},
		{name: "anonymous focused", mutate: func(p *zapPlanInput) {
			p.Headers, p.Requests = nil, []string{"https://staging.example.com/app/api/health"}
		}, jobs: []string{"requestor", "spider", "passiveScan-wait", "report"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := in
			tt.mutate(&p)
			data, err := buildZAPPlan(p)
			if err != nil {
				t.Fatal(err)
			}
			var plan zapPlan
			if err := yaml.Unmarshal(data, &plan); err != nil {
				t.Fatal(err)
			}
			var jobs []string
			for _, j := range plan.Jobs {
				jobs = append(jobs, j.Type)
				switch j.Type {
				case "replacer":
					if len(j.Rules) != 2 || j.Rules[0]["matchString"] != "Authorization" || j.Rules[0]["url"] != in.OriginRegex {
						t.Errorf("replacer: %v", j.Rules)
					}
				case "activeScan":
					if j.Parameters["threadPerHost"] != 2 || j.Parameters["delayInMs"] != 200 || j.Parameters["maxScanDurationInMins"] != 10 {
						t.Errorf("activeScan: %v", j.Parameters)
					}
				case "spider":
					if j.Parameters["maxDuration"] != 5 || j.Parameters["url"] != in.Target {
						t.Errorf("spider: %v", j.Parameters)
					}
				case "report":
					if j.Parameters["template"] != "traditional-json" || j.Parameters["reportDir"] != "/tmp/r" {
						t.Errorf("report: %v", j.Parameters)
					}
				}
			}
			if !slices.Equal(jobs, tt.jobs) {
				t.Fatalf("jobs %v, want %v", jobs, tt.jobs)
			}
			c := plan.Env.Contexts[0]
			if c.URLs[0] != in.Target || !slices.Equal(c.IncludePaths, in.Include) || !slices.Equal(c.ExcludePaths, in.Exclude) {
				t.Fatalf("context: %+v", c)
			}
			if strings.Contains(string(data), "spiderAjax") {
				t.Fatal("the AJAX spider stays off")
			}
		})
	}
}

func TestZAPArgs(t *testing.T) {
	t.Parallel()
	got := zapArgs("/tmp/h", "/tmp/plan.yaml", 4321)
	want := []string{"-cmd", "-silent", "-dir", "/tmp/h", "-autorun", "/tmp/plan.yaml",
		"-config", "network.connection.httpProxy.enabled=true",
		"-config", "network.connection.httpProxy.host=127.0.0.1",
		"-config", "network.connection.httpProxy.port=4321"}
	if !slices.Equal(got, want) {
		t.Fatalf("zapArgs = %v", got)
	}
}

func TestZAPScope(t *testing.T) {
	t.Parallel()
	tk, err := parseTarget("https://staging.example.com/app/")
	if err != nil {
		t.Fatal(err)
	}
	if tk.scope, err = parseScope([]string{"/api/**", "/static/"}, []string{"/api/admin/**", "/logout", "/api/*/delete"}); err != nil {
		t.Fatal(err)
	}
	include, exclude := zapScope(tk, nil)
	matches := func(list []string, u string) bool {
		for _, re := range list {
			if regexp.MustCompile(re).MatchString(u) {
				return true
			}
		}
		return false
	}
	base := "https://staging.example.com/app"
	for u, want := range map[string]bool{
		base + "/api": true, base + "/api/orders/1?x=1": true, base + "/static/a.js": true,
		base + "/home": false, "https://staging.example.com/api/x": false, "https://evil.example/app/api/x": false,
	} {
		if got := matches(include, u); got != want {
			t.Errorf("include %s = %v, want %v (%v)", u, got, want, include)
		}
	}
	for u, want := range map[string]bool{
		base + "/api/admin/users": true, base + "/API/ADMIN": true, base + "/logout": true, base + "/logout?next=/": true,
		base + "/api/orders/delete": true, base + "/logoutx": false, base + "/api/orders/1": false,
	} {
		if got := matches(exclude, u); got != want {
			t.Errorf("exclude %s = %v, want %v (%v)", u, got, want, exclude)
		}
	}
	include, _ = zapScope(tk, []route{{method: "GET", path: "/api/orders/{id}"}})
	if !matches(include, base+"/api/orders/42?expand=1") || matches(include, base+"/api/orders/42/items") || len(include) != 1 {
		t.Fatalf("route include: %v", include)
	}
	tk.scope = pathScope{}
	if include, _ = zapScope(tk, nil); !matches(include, base+"/anything") || matches(include, base+"x/y") {
		t.Fatalf("whole target: %v", include)
	}
}

func TestOpenAPIExt(t *testing.T) {
	t.Parallel()
	if openAPIExt([]byte(" {\"openapi\":\"3.0.0\"}")) != ".json" || openAPIExt([]byte("openapi: 3.0.0")) != ".yaml" {
		t.Fatal("openAPIExt")
	}
}
