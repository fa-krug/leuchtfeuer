package detect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetect(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"pyproject.toml":                    "[project]\nname='x'\n",
		"requirements-dev.txt":              "pytest\n",
		"src/app.py":                        "import os\n\n\nprint(os.name)\n",
		"web/package.json":                  "{}",
		"web/tsconfig.json":                 "{}",
		"web/src/main.ts":                   "export const x = 1;\n",
		"web/src/legacy.js":                 "var a;\n",
		"web/src/styles.scss":               "a { b: c; }\n",
		"web/src/plain.css":                 "a { b: c; }\n",
		"web/node_modules/lib/index.js":     "ignored\n",
		"svc/go.mod":                        "module x\n",
		"svc/main.go":                       "package main\n",
		"Dockerfile":                        "FROM scratch\n",
		"images/api.Dockerfile":             "FROM scratch\n",
		"deploy/helm/app/Chart.yaml":        "apiVersion: v2\nname: app\n",
		"deploy/helm/app/templates/d.yaml":  "apiVersion: apps/v1\nkind: Deployment\n",
		"deploy/k8s/svc.yaml":               "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: x\n",
		"deploy/compose.yaml":               "services:\n  a: {}\n",
		"infra/main.tf":                     "resource \"x\" \"y\" {}\n",
		"scripts/build.sh":                  "#!/bin/sh\necho hi\n",
		"ios/Package.swift":                 "// swift-tools-version:6.0\n",
		"ios/Sources/App/ContentView.swift": "import SwiftUI\n",
		"ios/Legacy/Crypto.m":               "#import <Foundation/Foundation.h>\n",
		"ios/Legacy/Crypto.h":               "@interface Crypto\n@end\n",
		"ios/Legacy/Bridge.mm":              "#import \"Crypto.h\"\n",
		"ios/Pods/Alamofire/AF.swift":       "ignored\n",
		"ios/Carthage/Checkouts/X.m":        "ignored\n",
		"generated/skip.py":                 "x = 1\n",
		".venv/lib/x.py":                    "ignored\n",
		".github/workflows/ci.yaml":         "apiVersion: v1\nkind: Fake\n",
		"Dockerfile.dockerignore":           "*\n",
	}
	for rel, c := range files {
		write(t, root, rel, c)
	}
	res, err := Detect(root, Options{CountLines: true, Exclude: func(rel string) bool { return strings.HasPrefix(rel, "generated") }})
	if err != nil {
		t.Fatal(err)
	}
	wantLangs := map[string]int{
		Python: 3, JavaScript: 2, TypeScript: 2, Go: 2, Dockerfile: 2, Helm: 1, Kubernetes: 1,
		Terraform: 1, Shell: 1, CSS: 1, SCSS: 1, Swift: 2, ObjectiveC: 2,
	}
	if !reflect.DeepEqual(res.Languages, wantLangs) {
		t.Fatalf("languages: %v\nwant %v", res.Languages, wantLangs)
	}
	wantMarkers := []string{"Dockerfile", "deploy/helm/app/Chart.yaml", "deploy/k8s/svc.yaml", "images/api.Dockerfile", "infra/main.tf", "ios/Package.swift", "pyproject.toml", "requirements-dev.txt", "svc/go.mod", "web/package.json", "web/tsconfig.json"}
	if !reflect.DeepEqual(res.Markers, wantMarkers) {
		t.Fatalf("markers: %v", res.Markers)
	}
	for _, tool := range []string{"ruff", "bandit", "mypy", "eslint", "tsc", "gosec", "golangci-lint", "hadolint", "checkov", "shellcheck", "gitleaks", "grype", "syft", "lizard", "jscpd", "opengrep", "swiftlint", "mobsfscan"} {
		found := false
		for _, p := range res.Tools {
			found = found || p == tool
		}
		if !found {
			t.Errorf("tool %s not proposed: %v", tool, res.Tools)
		}
	}
	for _, p := range res.Tools {
		if p == "biome" || p == "grype-image" || p == "pyright" || ServerSide[p] {
			t.Errorf("tool %s must not be proposed", p)
		}
	}
	for _, id := range []string{"zap", "nuclei", "leuchtfeuer-authcheck"} {
		if !ServerSide[id] {
			t.Errorf("tool %s never runs in `leuchtfeuer run`", id)
		}
	}
	if res.Stats.Files == 0 || res.Stats.LOC == 0 {
		t.Fatalf("stats: %+v", res.Stats)
	}
	if got := res.FilesFor(Shell); len(got) != 1 || got[0] != "scripts/build.sh" {
		t.Fatalf("shell files: %v", got)
	}
	if got := res.FilesFor(Swift); !reflect.DeepEqual(got, []string{"ios/Package.swift", "ios/Sources/App/ContentView.swift"}) {
		t.Fatalf("swift files (Pods must be skipped): %v", got)
	}
}

func TestDetectEmpty(t *testing.T) {
	res, err := Detect(t.TempDir(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Languages) != 0 || len(res.Markers) != 0 || !res.Has(Generic) {
		t.Fatalf("%+v", res)
	}
	// Language-independent default tools are always proposed.
	want := []string{"coverage", "gitleaks", "grype", "jscpd", "junit", "opengrep", "sarif-import", "syft"}
	if !reflect.DeepEqual(res.Tools, want) {
		t.Fatalf("tools: %v", res.Tools)
	}
	if _, err := Detect(filepath.Join(t.TempDir(), "missing"), Options{}); err == nil {
		t.Fatal("missing root must fail")
	}
}

func TestDetectFiles(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"a.py", "web/b.ts", "node_modules/x/c.js", ".github/run.sh", "gen/d.go", "k8s/deploy.yaml", "notes.md"} {
		p := filepath.Join(root, filepath.FromSlash(f))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		content := "x\n"
		if strings.HasSuffix(f, ".yaml") {
			content = "apiVersion: apps/v1\nkind: Deployment\n"
		}
		_ = os.WriteFile(p, []byte(content), 0o644)
	}
	files := []string{"a.py", "web/b.ts", "node_modules/x/c.js", ".github/run.sh", "gen/d.go", "k8s/deploy.yaml", "notes.md", "deleted.py"}
	r := DetectFiles(root, files, Options{Exclude: func(rel string) bool { return strings.HasPrefix(rel, "gen/") }})
	want := map[string]int{Python: 1, TypeScript: 1, Kubernetes: 1}
	if !reflect.DeepEqual(r.Languages, want) {
		t.Fatalf("languages = %v, want %v", r.Languages, want)
	}
	if !reflect.DeepEqual(r.Markers, []string{"k8s/deploy.yaml"}) || r.Stats.Files != 3 {
		t.Fatalf("markers = %v, stats = %+v", r.Markers, r.Stats)
	}
}
