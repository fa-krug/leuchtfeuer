// Package outdated finds the repository's direct dependencies in its lock files and asks the public
// package indexes whether a newer stable release exists (the daily dependency check of
// `leuchtfeuer daily`).
//
// Supported projects: npm (package.json with package-lock.json), uv (pyproject.toml with uv.lock,
// ecosystem "pypi") and Go modules (go.mod). Only the versions the lock files pin are compared, so
// the result does not depend on the ranges a manifest allows.
package outdated

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Ecosystems.
const (
	NPM  = "npm"
	PyPI = "pypi"
	Go   = "go"
)

// Limits of the lock file search.
const (
	// MaxManifests is the most projects of one ecosystem that are read.
	MaxManifests = 20
	// MaxFileSize is the largest manifest or lock file that is read.
	MaxFileSize = 20 << 20
)

// skipDirs are never searched for manifests (vendored or generated code). Directories whose name
// starts with a dot are skipped as well.
var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "dist": true, "build": true, "third_party": true,
	"venv": true, "__pycache__": true,
}

// Dependency is a direct dependency locked in the repository.
type Dependency struct {
	// Ecosystem is "npm", "pypi" or "go".
	Ecosystem string
	Name      string
	// Current is the locked version.
	Current string
	// Manifest is the repository-relative, slash-separated path of the project's package.json,
	// pyproject.toml or go.mod.
	Manifest string
}

// project is one manifest of an ecosystem with the lock file it needs.
type project struct {
	ecosystem string
	manifest  string // slash-separated, relative to the root
	lock      string // "" for Go
}

// Locked finds the projects below root and returns their direct dependencies at their locked
// versions, sorted by ecosystem, manifest and name. Projects whose files cannot be read or parsed
// are reported as warnings.
func Locked(root string) ([]Dependency, []string, error) {
	projects, warns, err := findProjects(root)
	if err != nil {
		return nil, nil, err
	}
	var out []Dependency
	for _, p := range projects {
		direct, err := readProject(root, p)
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s: %v", p.manifest, err))
			continue
		}
		for name, version := range direct {
			out = append(out, Dependency{Ecosystem: p.ecosystem, Name: name, Current: version, Manifest: p.manifest})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Manifest != b.Manifest {
			return a.Manifest < b.Manifest
		}
		return a.Name < b.Name
	})
	return out, warns, nil
}

func findProjects(root string) ([]project, []string, error) {
	files := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		switch d.Name() {
		case "package.json", "package-lock.json", "pyproject.toml", "uv.lock", "go.mod":
			rel, err := filepath.Rel(root, p)
			if err == nil {
				files[filepath.ToSlash(rel)] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("search lock files: %w", err)
	}
	type kind struct{ eco, manifest, lock string }
	kinds := []kind{{NPM, "package.json", "package-lock.json"}, {PyPI, "pyproject.toml", "uv.lock"}, {Go, "go.mod", ""}}
	names := make([]string, 0, len(files))
	for f := range files {
		names = append(names, f)
	}
	sort.Strings(names)
	var out []project
	var warns []string
	for _, k := range kinds {
		var found []project
		for _, f := range names {
			if path.Base(f) != k.manifest {
				continue
			}
			p := project{ecosystem: k.eco, manifest: f}
			if k.lock != "" {
				p.lock = path.Join(path.Dir(f), k.lock)
				if !files[p.lock] {
					continue
				}
			}
			found = append(found, p)
		}
		if len(found) > MaxManifests {
			warns = append(warns, fmt.Sprintf("%d %s projects found, only the first %d are checked", len(found), k.eco, MaxManifests))
			found = found[:MaxManifests]
		}
		out = append(out, found...)
	}
	return out, warns, nil
}

func readFile(root, rel string) ([]byte, error) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Size() > MaxFileSize {
		return nil, fmt.Errorf("%s is larger than %d MB", rel, MaxFileSize>>20)
	}
	return os.ReadFile(p)
}

func readProject(root string, p project) (map[string]string, error) {
	switch p.ecosystem {
	case NPM:
		manifest, err := readFile(root, p.manifest)
		if err != nil {
			return nil, err
		}
		lock, err := readFile(root, p.lock)
		if err != nil {
			return nil, err
		}
		direct, _, err := NPMLocked(manifest, lock)
		return direct, err
	case PyPI:
		lock, err := readFile(root, p.lock)
		if err != nil {
			return nil, err
		}
		direct, _, err := UVLocked(lock)
		return direct, err
	case Go:
		mod, err := readFile(root, p.manifest)
		if err != nil {
			return nil, err
		}
		direct, _ := GoLocked(string(mod))
		return direct, nil
	}
	return nil, fmt.Errorf("unknown ecosystem %q", p.ecosystem)
}

var topLevel = regexp.MustCompile(`^node_modules/((?:@[^/]+/)?[^/]+)$`)

// NPMLocked returns the locked versions of a package.json's direct dependencies (dependencies,
// devDependencies, optionalDependencies, peerDependencies) and of every package at the top of
// node_modules (package-lock.json versions 1 to 3).
func NPMLocked(packageJSON, lock []byte) (direct, all map[string]string, err error) {
	var manifest map[string]any
	if err := json.Unmarshal(packageJSON, &manifest); err != nil {
		return nil, nil, fmt.Errorf("package.json: %w", err)
	}
	var locked map[string]any
	if err := json.Unmarshal(lock, &locked); err != nil {
		return nil, nil, fmt.Errorf("package-lock.json: %w", err)
	}
	if manifest == nil || locked == nil {
		return nil, nil, errors.New("package.json or package-lock.json is not an object")
	}
	names := map[string]bool{}
	for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		if m, ok := manifest[section].(map[string]any); ok {
			for n := range m {
				names[n] = true
			}
		}
	}
	all = map[string]string{}
	packages, _ := locked["packages"].(map[string]any)
	for key, entry := range packages {
		m := topLevel.FindStringSubmatch(key)
		e, ok := entry.(map[string]any)
		if m == nil || !ok {
			continue
		}
		if v, ok := e["version"].(string); ok {
			all[m[1]] = v
		}
	}
	if len(packages) == 0 {
		old, _ := locked["dependencies"].(map[string]any)
		for name, entry := range old {
			if e, ok := entry.(map[string]any); ok {
				if v, ok := e["version"].(string); ok {
					all[name] = v
				}
			}
		}
	}
	direct = map[string]string{}
	for n := range names {
		if v, ok := all[n]; ok {
			direct[n] = v
		}
	}
	return direct, all, nil
}

var pyNameSep = regexp.MustCompile(`[-_.]+`)

// normalizePyPI is a Python package's normalized name (PEP 503).
func normalizePyPI(name string) string {
	return strings.ToLower(pyNameSep.ReplaceAllString(name, "-"))
}

// UVLocked returns the locked versions of the dependencies of the project(s) in a uv.lock (the
// editable or virtual root packages: their dependencies, optional dependencies and dev groups) and
// of every other package. Names are normalized (PEP 503).
func UVLocked(lock []byte) (direct, all map[string]string, err error) {
	var data map[string]any
	if _, err := toml.Decode(string(lock), &data); err != nil {
		return nil, nil, fmt.Errorf("uv.lock: %w", err)
	}
	list, _ := data["package"].([]map[string]any)
	if list == nil {
		if raw, ok := data["package"].([]any); ok {
			for _, x := range raw {
				if m, ok := x.(map[string]any); ok {
					list = append(list, m)
				}
			}
		}
	}
	versions := map[string]string{}
	roots := map[string]bool{}
	names := map[string]bool{}
	for _, p := range list {
		name, _ := p["name"].(string)
		if name == "" {
			continue
		}
		n := normalizePyPI(name)
		version, _ := p["version"].(string)
		versions[n] = version
		src, _ := p["source"].(map[string]any)
		_, editable := src["editable"]
		_, virtual := src["virtual"]
		if !editable && !virtual {
			continue
		}
		roots[n] = true
		groups := []any{p["dependencies"]}
		for _, key := range []string{"optional-dependencies", "dev-dependencies"} {
			if extra, ok := p[key].(map[string]any); ok {
				for _, g := range extra {
					groups = append(groups, g)
				}
			}
		}
		for _, g := range groups {
			for _, dep := range asMaps(g) {
				if dn, ok := dep["name"].(string); ok && dn != "" {
					names[normalizePyPI(dn)] = true
				}
			}
		}
	}
	all = map[string]string{}
	for n, v := range versions {
		if v != "" && !roots[n] {
			all[n] = v
		}
	}
	direct = map[string]string{}
	for n := range names {
		if v, ok := all[n]; ok {
			direct[n] = v
		}
	}
	return direct, all, nil
}

// asMaps reads a TOML array of tables, whichever Go type the decoder chose for it.
func asMaps(v any) []map[string]any {
	switch x := v.(type) {
	case []map[string]any:
		return x
	case []any:
		var out []map[string]any
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

var requireLine = regexp.MustCompile(`^\s*([^\s/][^\s]*)\s+(v[^\s]+)(.*)$`)

// GoLocked returns the requirements of a go.mod without `// indirect` and all of them.
func GoLocked(goMod string) (direct, all map[string]string) {
	direct, all = map[string]string{}, map[string]string{}
	block := false
	for _, raw := range strings.Split(goMod, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "require (") {
			block = true
			continue
		}
		if block && strings.HasPrefix(line, ")") {
			block = false
			continue
		}
		if !block {
			rest, ok := strings.CutPrefix(line, "require ")
			if !ok {
				continue
			}
			line = rest
		}
		m := requireLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		all[m[1]] = m[2]
		if !strings.Contains(m[3], "// indirect") {
			direct[m[1]] = m[2]
		}
	}
	return direct, all
}

var versionNumbers = regexp.MustCompile(`\d+(?:\.\d+)*`)

// VersionKey is the numeric part of a version ("v1.2.3-rc1" → [1 2 3]); nil when it has none.
func VersionKey(v string) []int {
	m := versionNumbers.FindString(v)
	if m == "" {
		return nil
	}
	parts := strings.Split(m, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// compareKeys orders version keys like tuples: element by element, a shorter prefix first.
func compareKeys(a, b []int) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// comparePadded orders version keys numerically with missing parts counting as 0 (7 equals 7.0.0).
func comparePadded(a, b []int) int {
	for i := range max(len(a), len(b)) {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
