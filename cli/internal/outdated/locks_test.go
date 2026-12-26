package outdated

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const packageJSON = `{"dependencies":{"left-pad":"^1.0.0","@scope/pkg":"~2.0.0"},"devDependencies":{"vitest":"3"},"peerDependencies":{"missing":"1"}}`

const lockV3 = `{"lockfileVersion":3,"packages":{
 "":{"name":"app"},
 "node_modules/left-pad":{"version":"1.1.0"},
 "node_modules/@scope/pkg":{"version":"2.0.3"},
 "node_modules/vitest":{"version":"3.0.1"},
 "node_modules/vitest/node_modules/nested":{"version":"9.9.9"},
 "node_modules/transitive":{"version":"0.1.0"}}}`

const lockV1 = `{"lockfileVersion":1,"dependencies":{
 "left-pad":{"version":"1.0.0"},
 "@scope/pkg":{"version":"2.0.1"},
 "vitest":{"version":"3.0.0"},
 "transitive":{"version":"0.0.1"}}}`

func TestNPMLocked(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		lock       string
		wantDirect map[string]string
		wantAll    int
	}{
		{"lockfile v3", lockV3, map[string]string{"left-pad": "1.1.0", "@scope/pkg": "2.0.3", "vitest": "3.0.1"}, 4},
		{"lockfile v1", lockV1, map[string]string{"left-pad": "1.0.0", "@scope/pkg": "2.0.1", "vitest": "3.0.0"}, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			direct, all, err := NPMLocked([]byte(packageJSON), []byte(tt.lock))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(direct, tt.wantDirect) {
				t.Fatalf("direct = %v, want %v", direct, tt.wantDirect)
			}
			if len(all) != tt.wantAll {
				t.Fatalf("all = %v", all)
			}
		})
	}
	if _, _, err := NPMLocked([]byte("{"), []byte(lockV3)); err == nil {
		t.Fatal("invalid package.json must fail")
	}
}

const uvLock = `version = 1
requires-python = ">=3.12"

[[package]]
name = "my-app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "fastapi" },
    { name = "Pydantic_Core" },
]

[package.optional-dependencies]
pdf = [
    { name = "pypdf" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "fastapi"
version = "0.115.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "starlette" },
]

[[package]]
name = "pydantic-core"
version = "2.27.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pypdf"
version = "5.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.3.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "starlette"
version = "0.41.3"
source = { registry = "https://pypi.org/simple" }
`

func TestUVLocked(t *testing.T) {
	t.Parallel()
	direct, all, err := UVLocked([]byte(uvLock))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"fastapi": "0.115.0", "pydantic-core": "2.27.1", "pypdf": "5.1.0", "pytest": "8.3.4"}
	if !reflect.DeepEqual(direct, want) {
		t.Fatalf("direct = %v, want %v", direct, want)
	}
	if _, ok := all["my-app"]; ok || all["starlette"] != "0.41.3" || len(all) != 5 {
		t.Fatalf("all = %v", all)
	}
	if _, _, err := UVLocked([]byte("[[package]\n")); err == nil {
		t.Fatal("invalid TOML must fail")
	}
}

const goMod = `module example.com/app

go 1.27

require github.com/spf13/cobra v1.10.2

require (
	github.com/BurntSushi/toml v1.6.0
	golang.org/x/text v0.44.0 // indirect
)

replace example.com/x => ../x
`

func TestGoLocked(t *testing.T) {
	t.Parallel()
	direct, all := GoLocked(goMod)
	want := map[string]string{"github.com/spf13/cobra": "v1.10.2", "github.com/BurntSushi/toml": "v1.6.0"}
	if !reflect.DeepEqual(direct, want) {
		t.Fatalf("direct = %v", direct)
	}
	if all["golang.org/x/text"] != "v0.44.0" || len(all) != 3 {
		t.Fatalf("all = %v", all)
	}
}

func TestLocked(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFile(t, root, "web/package.json", packageJSON)
	writeFile(t, root, "web/package-lock.json", lockV3)
	writeFile(t, root, "nolock/package.json", packageJSON)             // no lock: skipped
	writeFile(t, root, "web/node_modules/x/package.json", packageJSON) // vendored: skipped
	writeFile(t, root, "web/node_modules/x/package-lock.json", lockV3)
	writeFile(t, root, ".hidden/package.json", packageJSON) // hidden: skipped
	writeFile(t, root, ".hidden/package-lock.json", lockV3)
	writeFile(t, root, "pyproject.toml", "[project]\nname='my-app'\n")
	writeFile(t, root, "uv.lock", uvLock)
	writeFile(t, root, "svc/pyproject.toml", "[project]\nname='svc'\n") // no uv.lock: skipped
	writeFile(t, root, "go.mod", goMod)
	writeFile(t, root, "broken/package.json", "{")
	writeFile(t, root, "broken/package-lock.json", lockV3)

	deps, warns, err := Locked(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "broken/package.json") {
		t.Fatalf("warnings = %v", warns)
	}
	var got []string
	for _, d := range deps {
		got = append(got, d.Ecosystem+" "+d.Manifest+" "+d.Name+" "+d.Current)
	}
	want := []string{
		"go go.mod github.com/BurntSushi/toml v1.6.0",
		"go go.mod github.com/spf13/cobra v1.10.2",
		"npm web/package.json @scope/pkg 2.0.3",
		"npm web/package.json left-pad 1.1.0",
		"npm web/package.json vitest 3.0.1",
		"pypi pyproject.toml fastapi 0.115.0",
		"pypi pyproject.toml pydantic-core 2.27.1",
		"pypi pyproject.toml pypdf 5.1.0",
		"pypi pyproject.toml pytest 8.3.4",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("deps =\n%v\nwant\n%v", got, want)
	}
}

func TestLockedManifestCap(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for i := range MaxManifests + 2 {
		writeFile(t, root, filepath.Join("m", string(rune('a'+i)), "go.mod"), goMod)
	}
	deps, warns, err := Locked(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 1 || len(deps) != 2*MaxManifests {
		t.Fatalf("warns %v, %d deps", warns, len(deps))
	}
}

func TestVersionKey(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want []int
	}{
		{"plain", "1.2.3", []int{1, 2, 3}},
		{"go", "v0.44.0", []int{0, 44, 0}},
		{"pre-release", "2.0.0-rc.1", []int{2, 0, 0}},
		{"post", "1.0.post2", []int{1, 0}},
		{"none", "latest", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := VersionKey(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("VersionKey(%q) = %v", tt.in, got)
			}
		})
	}
	if compareKeys([]int{1, 2}, []int{1, 2, 0}) >= 0 || compareKeys([]int{1, 10}, []int{1, 9}) <= 0 {
		t.Fatal("compareKeys order")
	}
}
