package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/config"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

func TestDASTRequest(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "openapi.yaml"), []byte("openapi: 3.1.0\n"), 0o644)
	env := map[string]string{"LF_DAST_USER_PASSWORD": "pw-123456", "LF_DAST_TOKEN": "tok-abcdef", "LEUCHTFEUER_TOKEN": "lfci_x"}
	getenv := func(k string) string { return env[k] }
	d := &config.DAST{
		Target: "https://staging.example.com/app/", Modes: []string{"passive", "active"}, OpenAPI: "openapi.yaml",
		AllowRanges: []string{"10.0.0.0/8"}, MaxMinutes: 20, LoggedInPath: "/api/me",
		Identities: []config.DASTIdentity{
			{Name: "user", Method: "form", URL: "/login", Username: "tester", PasswordEnv: "LF_DAST_USER_PASSWORD"},
			{Name: "api", Method: "bearer", TokenEnv: "LF_DAST_TOKEN"},
		},
	}
	req, kinds, err := dastRequest(root, d, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if req.Target != "https://staging.example.com/app" || req.Allowlist.Hosts[0] != "staging.example.com" || req.Allowlist.Ranges[0] != "10.0.0.0/8" ||
		req.MaxSeconds != 1200 || req.OpenAPI == nil || req.OpenAPI.Content != "openapi: 3.1.0\n" || strings.Join(kinds, ",") != "zap,nuclei,authcheck" {
		t.Fatalf("%+v %v", req, kinds)
	}
	if req.Identities[0].Login.Password != "pw-123456" || req.Identities[1].Login.Token != "tok-abcdef" {
		t.Fatalf("identities %+v", req.Identities)
	}

	d.OpenAPI = "/openapi.json"
	if req, _, err := dastRequest(root, d, getenv); err != nil || req.OpenAPI.URL != "/openapi.json" {
		t.Fatalf("%+v %v", req.OpenAPI, err)
	}

	bad := []struct {
		name string
		edit func(d *config.DAST)
		want string
	}{
		{"another secret", func(d *config.DAST) { d.Identities[0].PasswordEnv = "LEUCHTFEUER_TOKEN" }, "LF_DAST_"},
		{"unset variable", func(d *config.DAST) { d.Identities[0].PasswordEnv = "LF_DAST_MISSING" }, "is not set"},
		{"method", func(d *config.DAST) { d.Identities[1].Method = "oauth" }, "bearer, header, basic or form"},
		{"scan kind", func(d *config.DAST) { d.Scans = []string{"burp"} }, "unknown scan"},
		{"openapi outside", func(d *config.DAST) { d.OpenAPI = "../secret.yaml" }, "inside the repository"},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			cp := *d
			cp.Identities = append([]config.DASTIdentity{}, d.Identities...)
			tt.edit(&cp)
			if _, _, err := dastRequest(root, &cp, getenv); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("%v, want %q", err, tt.want)
			}
		})
	}
}

func TestDASTRunNeedsATarget(t *testing.T) {
	clearCI(t)
	dir := t.TempDir()
	_, _, err := execCLI(t, "dast", "run", "--dir", dir, "--no-upload")
	if exitCode(err) != ExitError || !strings.Contains(err.Error(), "dast.target") {
		t.Fatalf("%v", err)
	}
	if _, _, err := execCLI(t, "dast", "run", "--dir", dir, "--target", "https://staging.example.com"); exitCode(err) != ExitError || !strings.Contains(err.Error(), "must be set to upload") {
		t.Fatalf("%v", err)
	}
}

func TestUploadDAST(t *testing.T) {
	clearCI(t)
	srv := newCIServer(t)
	runs := []upload.DASTRun{
		{Tool: "zap", Category: "dast", SARIF: json.RawMessage(`{"version":"2.1.0","runs":[]}`)},
		{Tool: "zap", Category: "dast", SARIF: json.RawMessage(`{"version":"2.1.0","runs":[]}`)},
		{Tool: "leuchtfeuer-authcheck", Category: "dast", SARIF: json.RawMessage(`{"version":"2.1.0","runs":[]}`)},
	}
	dir := t.TempDir()
	if err := writeDASTRuns(dir, runs); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"zap.sarif", "zap-1.sarif", "leuchtfeuer-authcheck.sarif"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	client := upload.New(srv.srv.URL, "lfci_x")
	d := &config.DAST{Target: "https://staging.example.com/"}
	res, err := uploadDAST(context.Background(), client, d, &ci.Metadata{CommitSHA: strings.Repeat("d", 40), Branch: "main"}, runs)
	if err != nil || res.ScanID != "s-dast" || res.NewCount != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	b := srv.body("/api/v1/ci/dast")
	if b["target_url"] != "https://staging.example.com" || b["modes"].([]any)[0] != "passive" || len(b["runs"].([]any)) != 3 {
		t.Fatalf("body %v", b)
	}
	if _, err := uploadDAST(context.Background(), client, d, &ci.Metadata{}, runs); err == nil {
		t.Fatal("a missing commit must fail")
	}
}
