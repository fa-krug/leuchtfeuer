package deps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// fakeRunner answers package manager calls from a function; it records every call. The npm updater
// asks the registry from several goroutines, so recording is locked; read calls after Update returned.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fn    func(dir string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, dir string, _ []string, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	return f.fn(dir, append([]string{name}, args...))
}

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNewestAndUpdateType(t *testing.T) {
	t.Parallel()
	versions := []string{"1.2.3", "1.3.0", "1.4.0-beta.1", "2.0.0", "2.1.0", "0.9.0"}
	tests := []struct {
		current string
		major   bool
		want    string
	}{
		{"1.2.3", true, "2.1.0"},
		{"1.2.3", false, "1.3.0"},
		{"2.1.0", true, ""},
		{"0.4.0", false, ""}, // 0.x stays in its minor line
		{"not-a-version", true, ""},
	}
	for _, tt := range tests {
		if got := Newest(tt.current, versions, tt.major); got != tt.want {
			t.Errorf("Newest(%s, major=%v) = %q, want %q", tt.current, tt.major, got, tt.want)
		}
	}
	for from, want := range map[string]string{"2.0.0": "major", "1.3.0": "minor", "1.2.4": "patch", "x": "other"} {
		if got := UpdateType("1.2.3", from); got != want {
			t.Errorf("UpdateType(1.2.3, %s) = %s, want %s", from, got, want)
		}
	}
	if !parseVersion("1.0.0-rc.1").less(parseVersion("1.0.0")) || parseVersion("1.0.0+build").pre != "" {
		t.Error("pre-release and build metadata are not ordered by semver")
	}
}

func TestParseNpmView(t *testing.T) {
	t.Parallel()
	info, err := parseNpmView([]byte(`{"versions": ["1.0.0", "2.0.0"], "repository": {"type": "git", "url": "git+https://github.com/a/b.git"}}`))
	if err != nil || len(info.versions) != 2 || info.repo != "git+https://github.com/a/b.git" {
		t.Fatalf("object: %+v %v", info, err)
	}
	info, _ = parseNpmView([]byte(`"1.0.0"`)) // one version and no repository: npm prints the bare value
	if len(info.versions) != 1 {
		t.Fatalf("bare value: %+v", info)
	}
	if _, err := parseNpmView([]byte("")); err == nil {
		t.Fatal("empty answer accepted")
	}
}

const packageJSON = `{
  "name": "web",
  "dependencies": {
    "@angular/core": "^20.1.0",
    "left-pad": "1.0.0",
    "local": "file:../local",
    "-evil": "1.0.0"
  },
  "devDependencies": {
    "typescript":   "~5.4.2"
  }
}
`

// npmFake answers `npm view` from versions and writes a lock file for `npm install` that resolves
// each dependency to the version in package.json (failing when failIf matches it).
func npmFake(versions map[string][]string, failIf *regexp.Regexp) *fakeRunner {
	return &fakeRunner{fn: func(dir string, args []string) ([]byte, error) {
		switch {
		case args[1] == "--version":
			return []byte("11.6.0\n"), nil
		case args[1] == "view":
			v, ok := versions[args[2]]
			if !ok {
				return nil, errors.New("E404")
			}
			b, _ := json.Marshal(map[string]any{"versions": v, "repository": map[string]string{"url": "https://github.com/x/" + args[2]}})
			return b, nil
		case args[1] == "install":
			manifest, _ := os.ReadFile(filepath.Join(dir, "package.json"))
			if failIf != nil && failIf.Match(manifest) {
				return nil, errors.New("ERESOLVE could not resolve")
			}
			var doc map[string]map[string]string
			_ = json.Unmarshal(manifest, &doc)
			pkgs := map[string]map[string]string{"": {}}
			for _, section := range []string{"dependencies", "devDependencies"} {
				for name, spec := range doc[section] {
					pkgs["node_modules/"+name] = map[string]string{"version": strings.TrimLeft(spec, "^~")}
				}
			}
			b, _ := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": pkgs})
			return nil, os.WriteFile(filepath.Join(dir, "package-lock.json"), b, 0o644)
		}
		return nil, fmt.Errorf("unexpected %v", args)
	}}
}

func npmLock() string {
	return `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/@angular/core": {"version": "20.1.2"},
"node_modules/left-pad": {"version": "1.0.0"}, "node_modules/typescript": {"version": "5.4.2"}}}`
}

func TestNpmUpdate(t *testing.T) {
	t.Parallel()
	versions := map[string][]string{
		"@angular/core": {"20.1.2", "20.3.0", "21.0.0"},
		"left-pad":      {"1.0.0", "1.3.0"},
		"typescript":    {"5.4.2", "5.4.5", "5.9.0-beta"},
	}
	t.Run("all updates", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		write(t, root, map[string]string{"web/package.json": packageJSON, "web/package-lock.json": npmLock()})
		f := npmFake(versions, nil)
		changes, _, err := (&Npm{Run: f}).Update(context.Background(), root, "web", true, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := read(t, filepath.Join(root, "web/package.json"))
		for _, want := range []string{`"@angular/core": "^21.0.0"`, `"left-pad": "1.3.0"`, `"typescript":   "~5.4.5"`, `"local": "file:../local"`} {
			if !strings.Contains(got, want) {
				t.Errorf("package.json lacks %s:\n%s", want, got)
			}
		}
		if len(changes) != 3 || changes[0].Name != "@angular/core" || changes[0].From != "20.1.2" || changes[0].Type != "major" {
			t.Fatalf("changes: %+v", changes)
		}
		if changes[0].Manifest != "web/package.json" || changes[0].SourceURL == "" {
			t.Fatalf("change details: %+v", changes[0])
		}
		for _, c := range f.calls {
			if strings.Contains(c, "-evil") {
				t.Fatalf("a name that looks like an option reached npm: %s", c)
			}
			if strings.HasPrefix(c, "npm install") && !strings.Contains(c, "--package-lock-only --ignore-scripts") {
				t.Fatalf("install may run scripts: %s", c)
			}
		}
	})
	t.Run("no major versions", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": npmLock()})
		changes, skipped, err := (&Npm{Run: npmFake(versions, nil)}).Update(context.Background(), root, "", false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(read(t, filepath.Join(root, "package.json")), `"@angular/core": "^20.3.0"`) {
			t.Fatal("not updated within the major version")
		}
		if len(changes) != 3 || !strings.Contains(strings.Join(skipped, "\n"), "@angular/core 21.0.0: major update not allowed") {
			t.Fatalf("changes %+v skipped %v", changes, skipped)
		}
	})
	t.Run("a conflicting major update is left out", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": npmLock()})
		f := npmFake(versions, regexp.MustCompile(`\^21`))
		changes, skipped, err := (&Npm{Run: f}).Update(context.Background(), root, "", true, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(changes) != 2 || !strings.Contains(strings.Join(skipped, "\n"), "@angular/core 21.0.0: major update left out") {
			t.Fatalf("changes %+v skipped %v", changes, skipped)
		}
	})
	t.Run("a peer conflict with the locked versions resolves the bumped packages anew", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		lock := `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/@angular/core": {"version": "20.1.2"},
"node_modules/@angular/core/node_modules/tslib": {"version": "2.0.0"},
"node_modules/left-pad": {"version": "1.0.0"}, "node_modules/typescript": {"version": "5.4.2"},
"node_modules/zone.js": {"version": "0.15.0"}}}`
		write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": lock})
		f := npmFake(versions, nil)
		var installs []string
		inner := f.fn
		f.fn = func(dir string, args []string) ([]byte, error) {
			if args[1] == "install" {
				locked := read(t, filepath.Join(dir, "package-lock.json"))
				installs = append(installs, locked)
				// npm checks the bumped packages against their locked versions (ERESOLVE).
				if strings.Contains(locked, `"node_modules/@angular/core"`) {
					return nil, errors.New("ERESOLVE could not resolve: Conflicting peer dependency")
				}
				for _, gone := range []string{"left-pad", "typescript", "@angular/core/node_modules/tslib"} {
					if strings.Contains(locked, `"node_modules/`+gone+`"`) {
						t.Errorf("the entries of %s stay in the pruned lock file:\n%s", gone, locked)
					}
				}
				if !strings.Contains(locked, `"node_modules/zone.js"`) {
					t.Errorf("an unrelated package left the lock file:\n%s", locked)
				}
			}
			return inner(dir, args)
		}
		changes, skipped, err := (&Npm{Run: f}).Update(context.Background(), root, "", false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(installs) != 2 || len(changes) != 3 || changes[0].To != "20.3.0" {
			t.Fatalf("installs %d changes %+v skipped %v", len(installs), changes, skipped)
		}
	})
}

const pyproject = `[project]
name = "app"
dependencies = [
    "fastapi==0.115.0",
    "httpx>=0.27,<0.28",
    "pydantic[email] ~= 2.8.0 ; python_version >= '3.12'",
    "rich",  # no version: left alone
]

[project.optional-dependencies]
cli = ["typer==0.12.0"]

[dependency-groups]
dev = [
  "pytest==8.3.0", {include-group = "lint"},
]

[tool.ruff]
extend = ["not==1.0"]
`

func TestPyprojectRequirements(t *testing.T) {
	t.Parallel()
	got := PyprojectRequirements(pyproject)
	want := []string{
		"fastapi==0.115.0", "httpx>=0.27,<0.28", "pydantic[email] ~= 2.8.0 ; python_version >= '3.12'", "rich",
		"typer==0.12.0", "pytest==8.3.0", "lint",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	r, ok := ParseRequirement("pydantic[email] ~= 2.8.0 ; python_version >= '3.12'")
	if !ok || r.Name != "pydantic" || r.Op != "~=" || r.Low != "2.8.0" {
		t.Fatalf("parse: %+v %v", r, ok)
	}
	if got := r.Relaxed(false); got != "pydantic[email]>=2.8.0,<3 ; python_version >= '3.12'" {
		t.Errorf("relaxed: %q", got)
	}
	if got := r.Final("2.11.4"); got != "pydantic[email]~=2.11.4 ; python_version >= '3.12'" {
		t.Errorf("final: %q", got)
	}
	h, _ := ParseRequirement("httpx>=0.27,<0.28")
	if h.Relaxed(false) != "httpx>=0.27,<0.28" || h.Final("0.28.1") != "httpx>=0.27,<0.29" || h.Final("0.27.2") != "httpx>=0.27,<0.28" {
		t.Errorf("upper bound: %q %q", h.Relaxed(false), h.Final("0.28.1"))
	}
	for _, bad := range []string{"rich", "x<2", "x!=1.0", "--index-url==1"} {
		if _, ok := ParseRequirement(bad); ok {
			t.Errorf("%q should not be updated", bad)
		}
	}
}

func uvLock(versions map[string]string) string {
	var b strings.Builder
	b.WriteString("version = 1\n\n")
	for _, name := range []string{"app", "fastapi", "httpx", "pydantic", "starlette", "typer", "pytest"} {
		v, ok := versions[name]
		if !ok {
			continue
		}
		src := `{ registry = "https://pypi.org/simple" }`
		if name == "app" {
			src = `{ virtual = "." }`
		}
		fmt.Fprintf(&b, "[[package]]\nname = %q\nversion = %q\nsource = %s\n\n[package.metadata]\nx = 1\n\n", name, v, src)
	}
	return b.String()
}

func TestUvUpdate(t *testing.T) {
	t.Parallel()
	pypi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")[0]
		_, _ = fmt.Fprintf(w, `{"info": {"project_urls": {"Source": "https://github.com/x/%s"}}}`, name)
	}))
	defer pypi.Close()
	root := t.TempDir()
	before := map[string]string{"app": "0.1.0", "fastapi": "0.115.0", "httpx": "0.27.0", "pydantic": "2.8.0", "starlette": "0.38.0", "typer": "0.12.0", "pytest": "8.3.0"}
	write(t, root, map[string]string{"pyproject.toml": pyproject, "uv.lock": uvLock(before)})
	var relaxed string
	f := &fakeRunner{fn: func(dir string, args []string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "uv lock --upgrade --no-progress":
			relaxed = read(t, filepath.Join(dir, "pyproject.toml"))
			after := map[string]string{"app": "0.1.0", "fastapi": "0.120.1", "httpx": "0.27.2", "pydantic": "2.11.4", "starlette": "0.40.0", "typer": "0.12.0", "pytest": "8.4.1"}
			return nil, os.WriteFile(filepath.Join(dir, "uv.lock"), []byte(uvLock(after)), 0o644)
		case "uv lock --no-progress":
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected %v", args)
	}}
	changes, _, err := (&Uv{Run: f, PyPI: pypi.URL}).Update(context.Background(), root, "", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(relaxed, `"fastapi>=0.115.0"`) || !strings.Contains(relaxed, `"httpx>=0.27"`) {
		t.Fatalf("not relaxed for the upgrade:\n%s", relaxed)
	}
	final := read(t, filepath.Join(root, "pyproject.toml"))
	for _, want := range []string{`"fastapi==0.120.1"`, `"httpx>=0.27,<0.28"`, `"pydantic[email]~=2.11.4 ; python_version >= '3.12'"`, `"pytest==8.4.1"`, `"rich",  # no version`, `extend = ["not==1.0"]`} {
		if !strings.Contains(final, want) {
			t.Errorf("pyproject.toml lacks %s:\n%s", want, final)
		}
	}
	byName := map[string]Change{}
	for _, c := range changes {
		byName[c.Name] = c
	}
	if len(changes) != 5 || !byName["fastapi"].Direct || byName["starlette"].Direct || byName["fastapi"].Type != "minor" {
		t.Fatalf("changes: %+v", changes)
	}
	// looked up for direct minor and major updates only
	if byName["fastapi"].SourceURL != "https://github.com/x/fastapi" || byName["httpx"].SourceURL != "" || byName["starlette"].SourceURL != "" {
		t.Fatalf("source urls: %+v", byName)
	}
}

func TestGoUpdate(t *testing.T) {
	t.Parallel()
	list := `{"Path": "example.com/app", "Main": true}
{"Path": "github.com/spf13/cobra", "Version": "v1.9.0", "Update": {"Path": "github.com/spf13/cobra", "Version": "v1.10.2"}}
{"Path": "golang.org/x/text", "Version": "v0.20.0", "Indirect": true, "Update": {"Version": "v0.44.0"}}
{"Path": "gopkg.in/yaml.v3", "Version": "v3.0.1"}
`
	f := &fakeRunner{fn: func(dir string, args []string) ([]byte, error) {
		if args[1] == "list" {
			return []byte(list), nil
		}
		return nil, nil
	}}
	changes, skipped, err := (&Go{Run: f}).Update(context.Background(), t.TempDir(), "", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].To != "v1.10.2" || changes[0].SourceURL != "https://github.com/spf13/cobra" || len(skipped) != 1 {
		t.Fatalf("changes %+v", changes)
	}
	if got := strings.Join(f.calls, "\n"); !strings.Contains(got, "go get github.com/spf13/cobra@v1.10.2\ngo mod tidy") {
		t.Fatalf("calls:\n%s", got)
	}
}

func TestUpdateCollectsChangedFilesAndRestoresFailures(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	write(t, root, map[string]string{
		"a/package.json": packageJSON, "a/package-lock.json": npmLock(),
		"b/package.json": packageJSON, "b/package-lock.json": npmLock(),
	})
	versions := map[string][]string{"left-pad": {"1.0.0", "1.3.0"}}
	f := npmFake(versions, nil)
	inner := f.fn
	f.fn = func(dir string, args []string) ([]byte, error) {
		if args[1] == "install" && filepath.Base(dir) == "b" {
			return nil, errors.New("registry down")
		}
		return inner(dir, args)
	}
	req := &Request{Manifests: map[string][]string{"npm": {"a", "b", "../outside"}}, AllowMajor: true}
	res := Update(context.Background(), root, "npm", req, &Npm{Run: f})
	if res.ToolVersion != "npm 11.6.0" || len(res.Updates) != 1 || len(res.Errors) != 2 {
		t.Fatalf("result: %+v", res)
	}
	if strings.Join(res.Files, ",") != "a/package.json,a/package-lock.json" {
		t.Fatalf("files: %v", res.Files)
	}
	if !strings.Contains(read(t, filepath.Join(root, "a/package.json")), `"left-pad": "1.3.0"`) {
		t.Fatalf("the updated package.json was not written in place:\n%s", read(t, filepath.Join(root, "a/package.json")))
	}
	if read(t, filepath.Join(root, "b/package.json")) != packageJSON {
		t.Fatal("the failed project's package.json was not restored")
	}
	if !strings.Contains(res.Errors[1], "not a directory inside the repository") {
		t.Fatalf("errors: %v", res.Errors)
	}
}

func TestCheckTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		current, target string
		allowMajor      bool
		reason          string // a part of it; empty: allowed
		same            bool
	}{
		{"1.2.0", "1.4.0", false, "", false},
		{"1.2.0", "1.2.0", false, "", true},
		{"1.2.0", "1.1.9", true, "older than the current version 1.2.0", false},
		{"1.2.0", "2.0.0", false, "major update", false},
		{"1.2.0", "2.0.0", true, "", false},
		{"0.4.1", "0.5.0", false, "major update", false},
		{"1.2.0", "1.3.0-rc.1", true, "pre-release", false},
		{"1.2.0", "latest", true, "not a version", false},
		{"", "1.0.0", true, "current version", false},
	}
	for _, tt := range tests {
		reason, same := CheckTarget(tt.current, tt.target, tt.allowMajor)
		if same != tt.same || (tt.reason == "") != (reason == "") || !strings.Contains(reason, tt.reason) {
			t.Errorf("CheckTarget(%q, %q, %v) = %q, %v", tt.current, tt.target, tt.allowMajor, reason, same)
		}
	}
}

func TestNpmUpdateHoldsPackagesBack(t *testing.T) {
	t.Parallel()
	versions := map[string][]string{
		"@angular/core": {"20.1.2", "20.3.0", "21.0.0"},
		"left-pad":      {"0.9.0", "1.0.0", "1.3.0"},
		"typescript":    {"5.4.2", "5.4.5"},
	}
	root := t.TempDir()
	write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": npmLock()})
	req := &Request{
		Manifests:  map[string][]string{"npm": {""}},
		AllowMajor: true,
		Exclude:    []string{"typescript", "not-a-dependency"},
		Targets:    map[string]string{"@angular/core": "20.3.0", "left-pad": "0.9.0"},
	}
	res := Update(context.Background(), root, "npm", req, &Npm{Run: npmFake(versions, nil)})
	got := read(t, filepath.Join(root, "package.json"))
	for _, want := range []string{`"@angular/core": "^20.3.0"`, `"left-pad": "1.0.0"`, `"typescript":   "~5.4.2"`} {
		if !strings.Contains(got, want) {
			t.Errorf("package.json lacks %s:\n%s", want, got)
		}
	}
	if len(res.Updates) != 1 || res.Updates[0].Name != "@angular/core" || res.Updates[0].To != "20.3.0" {
		t.Fatalf("updates: %+v", res.Updates)
	}
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "left-pad: target 0.9.0 is older than the current version 1.0.0") {
		t.Fatalf("errors: %v", res.Errors)
	}
	skipped := strings.Join(res.Skipped, "\n")
	if !strings.Contains(skipped, "typescript 5.4.2: excluded") || !strings.Contains(skipped, "not-a-dependency: no direct dependency") {
		t.Fatalf("skipped: %v", res.Skipped)
	}

	root = t.TempDir()
	write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": npmLock()})
	req.Targets = map[string]string{"@angular/core": "20.2.0"}
	res = Update(context.Background(), root, "npm", req, &Npm{Run: npmFake(versions, nil)})
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "20.2.0 is not a published version") {
		t.Fatalf("errors: %v", res.Errors)
	}
}

func TestUvUpdateHoldsPackagesBack(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	before := map[string]string{"app": "0.1.0", "fastapi": "0.115.0", "httpx": "0.27.0", "pydantic": "2.8.0", "starlette": "0.38.0", "typer": "0.12.0", "pytest": "8.3.0"}
	write(t, root, map[string]string{"pyproject.toml": pyproject, "uv.lock": uvLock(before)})
	var relaxed string
	f := &fakeRunner{fn: func(dir string, args []string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "uv lock --upgrade --no-progress":
			relaxed = read(t, filepath.Join(dir, "pyproject.toml"))
			after := map[string]string{"app": "0.1.0", "fastapi": "0.115.0", "httpx": "0.27.2", "pydantic": "2.10.0", "starlette": "0.38.0", "typer": "0.12.0", "pytest": "8.4.1"}
			return nil, os.WriteFile(filepath.Join(dir, "uv.lock"), []byte(uvLock(after)), 0o644)
		case "uv lock --no-progress":
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected %v", args)
	}}
	hold := NewHold("uv", []string{"FastAPI"}, map[string]string{"pydantic": "2.10.0", "typer": "0.11.0"})
	changes, skipped, err := (&Uv{Run: f, PyPI: "http://127.0.0.1:1"}).Update(context.Background(), root, "", true, hold)
	if err != nil {
		t.Fatal(err)
	}
	// held for the upgrade: the excluded one at its locked version, the targeted one at its target
	for _, want := range []string{`"fastapi==0.115.0"`, `"pydantic[email]==2.10.0 ; python_version >= '3.12'"`, `"typer==0.12.0"`, `"pytest>=8.3.0"`} {
		if !strings.Contains(relaxed, want) {
			t.Errorf("not held for the upgrade: %s\n%s", want, relaxed)
		}
	}
	final := read(t, filepath.Join(root, "pyproject.toml"))
	for _, want := range []string{`"fastapi==0.115.0"`, `"pydantic[email]~=2.10.0 ; python_version >= '3.12'"`, `"typer==0.12.0"`, `"pytest==8.4.1"`} {
		if !strings.Contains(final, want) {
			t.Errorf("pyproject.toml lacks %s:\n%s", want, final)
		}
	}
	for _, c := range changes {
		if c.Name == "fastapi" || c.Name == "typer" {
			t.Fatalf("a held package changed: %+v", c)
		}
	}
	if !strings.Contains(strings.Join(skipped, "\n"), "fastapi 0.115.0: excluded") {
		t.Fatalf("skipped: %v", skipped)
	}
	if len(hold.refused) != 1 || !strings.Contains(hold.refused[0], "typer: target 0.11.0 is older") {
		t.Fatalf("refused: %v", hold.refused)
	}
	if unused := hold.unused(); len(unused) != 0 {
		t.Fatalf("unused: %v", unused)
	}
}

func TestUnderCeiling(t *testing.T) {
	t.Parallel()
	versions := []string{"6.0.3", "6.9.9", "7", "7.0.0", "7.0.0-beta.1", "6.10.0", "v6.11.0", "latest"}
	if got := strings.Join(UnderCeiling(versions, "7"), ","); got != "6.0.3,6.9.9,6.10.0,v6.11.0" {
		t.Fatalf("under 7: %s", got)
	}
	if got := strings.Join(UnderCeiling(versions, "7.0.0"), ","); got != "6.0.3,6.9.9,6.10.0,v6.11.0" {
		t.Fatalf("under 7.0.0: %s", got)
	}
	if got := strings.Join(UnderCeiling(versions, "6.10"), ","); got != "6.0.3,6.9.9" {
		t.Fatalf("under 6.10: %s", got)
	}
	if UnderCeiling(versions, "x") != nil || !BelowCeiling("v1.9.9", "v1.10") || BelowCeiling("1.10.0", "1.10") {
		t.Fatal("BelowCeiling")
	}
}

func TestHoldServerHolds(t *testing.T) {
	t.Parallel()
	h := NewHold("uv", []string{"Typer"}, map[string]string{"pydantic": "2.10.0"})
	h.HoldBack(ServerHold{Name: "typer", Below: "1", Reason: "flag wins"})
	h.HoldBack(ServerHold{Name: "Pydantic", Reason: "target wins"})
	h.HoldBack(ServerHold{Name: "Fast_API", Reason: "  waits for\nStarlette 1 "})
	h.HoldBack(ServerHold{Name: "httpx", Below: "0.28", Reason: "proxies argument"})
	if !h.Excluded("typer") || h.ExcludedNote("typer", "0.12.0") != "typer 0.12.0: excluded, left as it is" {
		t.Fatalf("--exclude must win over a server hold: %q", h.ExcludedNote("typer", "0.12.0"))
	}
	if _, ok := h.Target("pydantic"); !ok || h.Excluded("pydantic") {
		t.Fatal("--target must win over a server hold")
	}
	if !h.Excluded("fast-api") || h.ExcludedNote("fast-api", "0.115.0") != "fast-api 0.115.0: held (waits for Starlette 1)" {
		t.Fatalf("a hold without below excludes: %q", h.ExcludedNote("fast-api", "0.115.0"))
	}
	if below, ok := h.Ceiling("HTTPX"); !ok || below != "0.28" || h.Excluded("httpx") {
		t.Fatalf("a hold with below is a ceiling: %q %v", below, ok)
	}
	if got := h.HeldNote("httpx", "0.27.0"); got != "httpx 0.27.0: held below 0.28 (proxies argument)" {
		t.Fatalf("held note %q", got)
	}
	if _, ok := h.Ceiling("fastapi-users"); ok {
		t.Fatal("a ceiling for a package without a hold")
	}
	var none *Hold
	if none.Excluded("x") {
		t.Fatal("a nil Hold holds nothing")
	}
	if _, ok := none.Ceiling("x"); ok {
		t.Fatal("a nil Hold has no ceiling")
	}
	if unused := h.unused(); len(unused) != 0 {
		t.Fatalf("server holds are never reported as unused: %v", unused)
	}
}

func TestNpmUpdateServerHolds(t *testing.T) {
	t.Parallel()
	versions := map[string][]string{
		"@angular/core": {"20.1.2", "20.3.0", "21.0.0"},
		"left-pad":      {"1.0.0", "1.3.0"},
		"typescript":    {"5.4.2", "5.4.5", "5.9.3", "6.0.0", "6.0.3"},
	}
	root := t.TempDir()
	write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": npmLock()})
	req := &Request{
		Manifests:  map[string][]string{"npm": {""}},
		AllowMajor: true,
		Targets:    map[string]string{"@angular/core": "20.3.0"},
		Holds: []ServerHold{
			{Name: "typescript", Below: "6", Reason: "typescript-eslint refuses TS 6"},
			{Name: "left-pad", Reason: "vendored fork"},
			{Name: "@angular/core", Below: "20.2", Reason: "the --target wins"},
			{Name: "not-a-dependency", Reason: "never reported"},
		},
	}
	res := Update(context.Background(), root, "npm", req, &Npm{Run: npmFake(versions, nil)})
	got := read(t, filepath.Join(root, "package.json"))
	for _, want := range []string{`"typescript":   "~5.9.3"`, `"left-pad": "1.0.0"`, `"@angular/core": "^20.3.0"`} {
		if !strings.Contains(got, want) {
			t.Errorf("package.json lacks %s:\n%s", want, got)
		}
	}
	skipped := strings.Join(res.Skipped, "\n")
	for _, want := range []string{"typescript 5.4.2: held below 6 (typescript-eslint refuses TS 6)", "left-pad 1.0.0: held (vendored fork)"} {
		if !strings.Contains(skipped, want) {
			t.Errorf("skipped lacks %q:\n%s", want, skipped)
		}
	}
	if strings.Contains(skipped, "not-a-dependency") || len(res.Errors) != 0 {
		t.Fatalf("skipped %v errors %v", res.Skipped, res.Errors)
	}
	if len(res.Updates) != 2 {
		t.Fatalf("updates: %+v", res.Updates)
	}

	// Without allowMajor the ceiling and the compatibility line both apply; nothing under the
	// ceiling means no update.
	root = t.TempDir()
	write(t, root, map[string]string{"package.json": packageJSON, "package-lock.json": npmLock()})
	req = &Request{Manifests: map[string][]string{"npm": {""}}, Holds: []ServerHold{{Name: "typescript", Below: "5.4.5", Reason: "r"}}}
	res = Update(context.Background(), root, "npm", req, &Npm{Run: npmFake(versions, nil)})
	if !strings.Contains(read(t, filepath.Join(root, "package.json")), `"typescript":   "~5.4.2"`) {
		t.Fatal("updated past the ceiling")
	}
	for _, line := range res.Skipped {
		if strings.HasPrefix(line, "typescript") && strings.Contains(line, "major update") {
			t.Fatalf("a version past the ceiling is reported as a major update: %s", line)
		}
	}
}

func TestGoUpdateServerHolds(t *testing.T) {
	t.Parallel()
	list := `{"Path": "example.com/app", "Main": true}
{"Path": "github.com/spf13/cobra", "Version": "v1.9.0", "Update": {"Path": "github.com/spf13/cobra", "Version": "v1.10.2"}}
{"Path": "golang.org/x/text", "Version": "v0.20.0", "Update": {"Path": "golang.org/x/text", "Version": "v0.21.0"}}
{"Path": "gopkg.in/yaml.v3", "Version": "v3.0.1", "Update": {"Path": "gopkg.in/yaml.v3", "Version": "v3.0.2"}}
`
	versions := `{"Path": "github.com/spf13/cobra", "Version": "v1.9.0", "Versions": ["v1.8.0", "v1.9.0", "v1.9.1", "v1.9.5-rc.1", "v1.9.4", "v1.10.0", "v1.10.2", "v2.0.0+incompatible"]}`
	f := &fakeRunner{fn: func(dir string, args []string) ([]byte, error) {
		switch {
		case strings.Join(args, " ") == "go list -m -versions -json github.com/spf13/cobra":
			return []byte(versions), nil
		case args[1] == "list":
			return []byte(list), nil
		}
		return nil, nil
	}}
	hold := NewHold("go", nil, nil)
	hold.HoldBack(ServerHold{Name: "github.com/spf13/cobra", Below: "v1.10", Reason: "flag parsing changed"})
	hold.HoldBack(ServerHold{Name: "golang.org/x/text", Below: "v0.22", Reason: "update under the ceiling as usual"})
	hold.HoldBack(ServerHold{Name: "gopkg.in/yaml.v3", Reason: "held entirely"})
	changes, skipped, err := (&Go{Run: f}).Update(context.Background(), t.TempDir(), "", true, hold)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(f.calls, "\n")
	if !strings.Contains(calls, "go get github.com/spf13/cobra@v1.9.4 golang.org/x/text@v0.21.0") || strings.Contains(calls, "yaml") {
		t.Fatalf("calls:\n%s", calls)
	}
	if strings.Count(calls, "-versions") != 1 {
		t.Fatalf("the versions are listed only for a newest version past the ceiling:\n%s", calls)
	}
	if len(changes) != 2 || changes[0].To != "v1.9.4" {
		t.Fatalf("changes %+v", changes)
	}
	all := strings.Join(skipped, "\n")
	for _, want := range []string{"github.com/spf13/cobra v1.9.0: held below v1.10 (flag parsing changed)", "gopkg.in/yaml.v3 v3.0.1: held (held entirely)"} {
		if !strings.Contains(all, want) {
			t.Errorf("skipped lacks %q:\n%s", want, all)
		}
	}
}

func TestUvUpdateServerHolds(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	before := map[string]string{"app": "0.1.0", "fastapi": "0.115.0", "httpx": "0.27.0", "pydantic": "2.8.0", "starlette": "0.38.0", "typer": "0.12.0", "pytest": "8.3.0"}
	write(t, root, map[string]string{"pyproject.toml": pyproject, "uv.lock": uvLock(before)})
	var relaxed string
	f := &fakeRunner{fn: func(dir string, args []string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "uv lock --upgrade --no-progress":
			relaxed = read(t, filepath.Join(dir, "pyproject.toml"))
			after := map[string]string{"app": "0.1.0", "fastapi": "0.115.0", "httpx": "0.27.2", "pydantic": "2.9.2", "starlette": "0.38.0", "typer": "0.12.0", "pytest": "8.3.5"}
			return nil, os.WriteFile(filepath.Join(dir, "uv.lock"), []byte(uvLock(after)), 0o644)
		case "uv lock --no-progress":
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected %v", args)
	}}
	hold := NewHold("uv", nil, nil)
	hold.HoldBack(ServerHold{Name: "Pydantic", Below: "2.10", Reason: "v2.10 breaks the settings"})
	hold.HoldBack(ServerHold{Name: "pytest", Below: "9", Reason: "plugins lag"})
	hold.HoldBack(ServerHold{Name: "fastapi", Below: "0.100", Reason: "already past it"})
	hold.HoldBack(ServerHold{Name: "rich", Below: "14", Reason: "no version to cap"})
	hold.HoldBack(ServerHold{Name: "typer", Reason: "held entirely"})
	changes, skipped, err := (&Uv{Run: f, PyPI: "http://127.0.0.1:1"}).Update(context.Background(), root, "", false, hold)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"pydantic[email]>=2.8.0,<2.10 ; python_version >= '3.12'"`, // capped by the hold
		`"pytest>=8.3.0,<9"`,    // the compatibility line and the ceiling are the same
		`"fastapi==0.115.0"`,    // locked past the ceiling: left as it is
		`"typer==0.12.0"`,       // held entirely
		`"httpx>=0.27,<0.28"`,   // not held
		`"rich",  # no version`, // cannot be capped (and not locked here)
	} {
		if !strings.Contains(relaxed, want) {
			t.Errorf("relaxed pyproject.toml lacks %s:\n%s", want, relaxed)
		}
	}
	final := read(t, filepath.Join(root, "pyproject.toml"))
	for _, want := range []string{`"pydantic[email]~=2.9.2 ; python_version >= '3.12'"`, `"pytest==8.3.5"`, `"fastapi==0.115.0"`, `"typer==0.12.0"`} {
		if !strings.Contains(final, want) {
			t.Errorf("pyproject.toml lacks %s:\n%s", want, final)
		}
	}
	all := strings.Join(skipped, "\n")
	for _, want := range []string{
		"pydantic 2.8.0: held below 2.10 (v2.10 breaks the settings)",
		"fastapi 0.115.0: held below 0.100 (already past it); the locked version is not under it, left as it is",
		`rich: held below 14 (no version to cap); requirement "rich" cannot be capped, left as it is`,
		"typer 0.12.0: held (held entirely)",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("skipped lacks %q:\n%s", want, all)
		}
	}
	for _, c := range changes {
		if c.Name == "fastapi" || c.Name == "typer" {
			t.Fatalf("a held package changed: %+v", c)
		}
	}
	if got := (Requirement{Name: "x", Op: ">=", Low: "1.2"}).RelaxedBelow(true, "1.5"); got != "x>=1.2,<1.5" {
		t.Fatalf("RelaxedBelow with major versions: %s", got)
	}
	if got := (Requirement{Name: "x", Op: ">=", Low: "1.2"}).RelaxedBelow(false, "3"); got != "x>=1.2,<2" {
		t.Fatalf("RelaxedBelow within the line: %s", got)
	}
}
