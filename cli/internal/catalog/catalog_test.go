package catalog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedCatalogMatchesContract(t *testing.T) {
	contract := filepath.Join("..", "..", "..", "contracts", "tool-catalog.json")
	want, err := os.ReadFile(contract)
	if os.IsNotExist(err) {
		t.Skip("contracts/tool-catalog.json not present (CLI built outside the monorepo)")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, Raw()) {
		t.Fatalf("internal/catalog/tool-catalog.json differs from %s; run `go generate ./...`", contract)
	}
}

func TestDefaultCatalog(t *testing.T) {
	c := Default()
	if c.CatalogVersion == "" {
		t.Fatal("no catalog version")
	}
	for _, id := range []string{"opengrep", "ruff", "gitleaks", "grype", "syft", "lizard", "jscpd"} {
		tool, ok := c.Get(id)
		if !ok {
			t.Fatalf("tool %s missing", id)
		}
		if tool.Version == "" || tool.Category == "" {
			t.Fatalf("tool %s incomplete: %+v", id, tool)
		}
	}
	if _, ok := c.Get("nope"); ok {
		t.Fatal("unexpected tool")
	}
	if _, err := Parse([]byte(`{"catalog_version":"x","tools":[{"id":"a"},{"id":"a"}]}`)); err == nil {
		t.Fatal("duplicate ids must be rejected")
	}
}

func TestPrecommitBundle(t *testing.T) {
	c := Default()
	if !c.InPrecommit("gitleaks") {
		t.Fatal("gitleaks must be in the pre-commit bundle")
	}
	// Whole-project, networked or repository-wide tools stay in the pipeline.
	for _, id := range []string{"opengrep", "mypy", "pyright", "tsc", "gosec", "golangci-lint", "mobsfscan", "grype", "osv-scanner", "syft", "checkov", "lizard", "jscpd"} {
		if c.InPrecommit(id) {
			t.Errorf("%s must not run before every commit", id)
		}
	}
	if _, err := Parse([]byte(`{"catalog_version":"x","precommit":{"tools":["nope"]},"tools":[{"id":"a"}]}`)); err == nil {
		t.Fatal("unknown pre-commit tools must be rejected")
	}
}

func TestVersionStatus(t *testing.T) {
	pinned := Tool{ID: "ruff", Version: "0.17.5"}
	project := Tool{ID: "eslint", Version: "10.14.0", VersionPolicy: "project"}
	for _, tc := range []struct {
		tool Tool
		ran  string
		want string
	}{
		{pinned, "0.17.5", VersionPinned},
		{pinned, "v0.17.5", VersionPinned},
		{pinned, "0.17.5+build.3", VersionPinned},
		{pinned, "0.16.0", VersionDrift},
		{pinned, "0.17.5-rc1", VersionDrift},
		{pinned, "", VersionUnknown},
		{project, "9.0.0", VersionProject},
		{project, "", VersionProject},
		{Tool{ID: "junit", Version: "builtin"}, "", ""},
	} {
		if got := tc.tool.VersionStatus(tc.ran); got != tc.want {
			t.Errorf("%s ran %q: status %q, want %q", tc.tool.ID, tc.ran, got, tc.want)
		}
	}
	if _, err := Parse([]byte(`{"catalog_version":"x","tools":[{"id":"a","version_policy":"loose"}]}`)); err == nil {
		t.Fatal("unknown version policies must be rejected")
	}
}

func TestPipelineSteps(t *testing.T) {
	c := Default()
	images := map[string]string{} // job → image
	for _, tool := range c.Tools {
		if tool.CI == nil || tool.CI.Image == "" {
			continue
		}
		if tool.CI.Version == "" {
			t.Errorf("%s: the pipeline step must record its version (ci.version)", tool.ID)
		}
		if tool.CI.Job == "" {
			continue
		}
		if img, ok := images[tool.CI.Job]; ok && img != tool.CI.Image {
			t.Errorf("job %s mixes images %s and %s", tool.CI.Job, img, tool.CI.Image)
		}
		images[tool.CI.Job] = tool.CI.Image
	}
	if tool, _ := c.Get("gitleaks"); !tool.InUploadJob() {
		t.Error("gitleaks must run in the upload job: raw secrets never leave it")
	}
}

// TestReleases: a tool's official release names one asset per <os>-<arch> with its sha256.
func TestReleases(t *testing.T) {
	for _, tool := range Default().Tools {
		if tool.Release == nil {
			continue
		}
		if !strings.HasPrefix(tool.Release.URL, "https://") || len(tool.Release.Assets) == 0 {
			t.Errorf("%s: release %+v", tool.ID, tool.Release)
		}
		for platform, a := range tool.Release.Assets {
			if !strings.Contains(platform, "-") || a.Name == "" || len(a.SHA256) != 64 || strings.Trim(a.SHA256, "0123456789abcdef") != "" {
				t.Errorf("%s: asset %s = %+v", tool.ID, platform, a)
			}
		}
	}
	var c Catalog
	if err := json.Unmarshal([]byte(`{"tools":[{"id":"gitleaks","release":{"url":"https://example.com/v1","assets":{"linux-amd64":{"name":"g.tgz","sha256":"`+strings.Repeat("a", 64)+`"}}}}]}`), &c); err != nil {
		t.Fatal(err)
	}
	if r := c.Tools[0].Release; r == nil || r.Assets["linux-amd64"].Name != "g.tgz" {
		t.Fatalf("release not decoded: %+v", r)
	}
}
