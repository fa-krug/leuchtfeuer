// Package detect finds the technology stack of a repository.
//
// The marker list below is the contract with the server's stack detection (detected_stack): keep
// both in sync. Language names are the ones used in contracts/tool-catalog.json.
package detect

import (
	"bufio"
	"bytes"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
)

// Languages detected (catalog names). "generic" is always present.
const (
	Python     = "python"
	JavaScript = "javascript"
	TypeScript = "typescript"
	Go         = "go"
	Dockerfile = "dockerfile"
	Helm       = "helm"
	Terraform  = "terraform"
	Kubernetes = "kubernetes"
	Shell      = "shell"
	CSS        = "css"
	SCSS       = "scss"
	Swift      = "swift"
	ObjectiveC = "objective-c"
	Generic    = "generic"
)

// Marker is a file that indicates a language or ecosystem.
type Marker struct {
	// Pattern is matched against the base name (path.Match syntax).
	Pattern string
	// Language the marker implies.
	Language string
	// Manifest markers are reported in Result.Markers; source files only count.
	Manifest bool
}

// Markers is the authoritative marker list (base-name patterns, first match wins).
var Markers = []Marker{
	// Python
	{"pyproject.toml", Python, true},
	{"setup.py", Python, true},
	{"setup.cfg", Python, true},
	{"requirements*.txt", Python, true},
	{"Pipfile", Python, true},
	{"*.py", Python, false},
	// JavaScript / TypeScript
	{"package.json", JavaScript, true},
	{"tsconfig.json", TypeScript, true},
	{"tsconfig.*.json", TypeScript, true},
	{"*.ts", TypeScript, false},
	{"*.tsx", TypeScript, false},
	{"*.mts", TypeScript, false},
	{"*.cts", TypeScript, false},
	{"*.js", JavaScript, false},
	{"*.jsx", JavaScript, false},
	{"*.mjs", JavaScript, false},
	{"*.cjs", JavaScript, false},
	// Go
	{"go.mod", Go, true},
	{"*.go", Go, false},
	// Swift (SwiftUI is Swift) and Objective-C; *.h is left out because C and C++ use it as well.
	{"Package.swift", Swift, true},
	{"*.swift", Swift, false},
	{"*.m", ObjectiveC, false},
	{"*.mm", ObjectiveC, false},
	// Containers
	{"Dockerfile", Dockerfile, true},
	{"Dockerfile.*", Dockerfile, true},
	{"*.Dockerfile", Dockerfile, true},
	{"*.dockerfile", Dockerfile, true},
	{"Containerfile", Dockerfile, true},
	// Helm
	{"Chart.yaml", Helm, true},
	// Terraform
	{"*.tf", Terraform, true},
	// Shell
	{"*.sh", Shell, false},
	{"*.bash", Shell, false},
	// Styles
	{"*.css", CSS, false},
	{"*.scss", SCSS, false},
}

// Kubernetes manifests are YAML files (outside Helm charts' templates/) whose top level has
// both `apiVersion:` and `kind:`.
var (
	k8sAPIVersion = regexp.MustCompile(`(?m)^apiVersion:\s*\S+`)
	k8sKind       = regexp.MustCompile(`(?m)^kind:\s*[A-Z]\w*`)
)

// SkipDirs are never descended into (nor are hidden directories such as .github or .idea).
var SkipDirs = map[string]bool{
	".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
	".tox": true, ".mypy_cache": true, ".ruff_cache": true, ".pytest_cache": true,
	".terraform": true, ".leuchtfeuer": true, "vendor": true, ".idea": true, ".vscode": true,
	"Pods": true, "Carthage": true,
}

// ESLintConfigs are the file names that mark a project-owned ESLint configuration.
var ESLintConfigs = []string{
	"eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", "eslint.config.mts", "eslint.config.cts",
	".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml",
}

// StylelintConfigs mark a project-owned Stylelint configuration.
var StylelintConfigs = []string{
	".stylelintrc", ".stylelintrc.json", ".stylelintrc.yml", ".stylelintrc.yaml", ".stylelintrc.js", ".stylelintrc.cjs", ".stylelintrc.mjs",
	"stylelint.config.js", "stylelint.config.cjs", "stylelint.config.mjs", "stylelint.config.ts",
}

// Result is the detected stack. Languages maps language → number of matching files.
type Result struct {
	Languages map[string]int `json:"languages"`
	Markers   []string       `json:"markers"`
	// Tools proposed for this stack: catalog tools enabled by default whose languages match.
	Tools []string `json:"tools"`
	// Files lists the repository-relative files per language (not serialized).
	Files map[string][]string `json:"-"`
	// Stats over all detected source files.
	Stats Stats `json:"stats"`
}

// Stats counts source files and non-blank lines.
type Stats struct {
	Files int `json:"files"`
	LOC   int `json:"loc"`
}

// Has reports whether a language was detected ("generic" is always true).
func (r *Result) Has(lang string) bool { return lang == Generic || r.Languages[lang] > 0 }

// FilesFor returns the files of a language.
func (r *Result) FilesFor(lang string) []string { return r.Files[lang] }

// Options tune detection.
type Options struct {
	// Exclude are doublestar patterns relative to the root; matched files are ignored.
	Exclude func(rel string) bool
	// CountLines enables LOC statistics (reads every source file).
	CountLines bool
}

// Detect walks root and returns the detected stack.
func Detect(root string, opts Options) (*Result, error) {
	res := &Result{Languages: map[string]int{}, Files: map[string][]string{}}
	markers := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil // unreadable entries are skipped
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (SkipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".") || (opts.Exclude != nil && opts.Exclude(rel))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || (opts.Exclude != nil && opts.Exclude(rel)) {
			return nil
		}
		res.add(p, rel, markers, opts)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res.finish(markers), nil
}

// DetectFiles classifies only the given files (relative to root), e.g. the staged files of a
// commit, with the same rules as Detect: files below hidden or skipped directories, excluded,
// missing and non-regular files are ignored.
func DetectFiles(root string, files []string, opts Options) *Result {
	res := &Result{Languages: map[string]int{}, Files: map[string][]string{}}
	markers := map[string]bool{}
	for _, rel := range files {
		rel = path.Clean(filepath.ToSlash(rel))
		if skippedDir(rel) || (opts.Exclude != nil && opts.Exclude(rel)) {
			continue
		}
		p := filepath.Join(root, filepath.FromSlash(rel))
		if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
			continue
		}
		res.add(p, rel, markers, opts)
	}
	return res.finish(markers)
}

// skippedDir reports whether one of the parent directories of rel is never descended into.
func skippedDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, d := range parts[:len(parts)-1] {
		if SkipDirs[d] || strings.HasPrefix(d, ".") {
			return true
		}
	}
	return false
}

// add classifies one file (absolute path p, relative path rel).
func (res *Result) add(p, rel string, markers map[string]bool, opts Options) {
	name := path.Base(rel)
	lang, manifest := classify(name)
	if lang == "" && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) && !inHelmTemplates(rel) {
		if isKubernetesManifest(p) {
			lang, manifest = Kubernetes, true
		}
	}
	if lang == "" {
		return
	}
	res.Languages[lang]++
	res.Files[lang] = append(res.Files[lang], rel)
	if manifest {
		markers[rel] = true
	}
	res.Stats.Files++
	if opts.CountLines {
		res.Stats.LOC += countLOC(p)
	}
}

// finish sorts markers and files and proposes tools.
func (res *Result) finish(markers map[string]bool) *Result {
	for m := range markers {
		res.Markers = append(res.Markers, m)
	}
	sort.Strings(res.Markers)
	if res.Markers == nil {
		res.Markers = []string{}
	}
	for _, files := range res.Files {
		sort.Strings(files)
	}
	res.Tools = ProposedTools(res, catalog.Default())
	return res
}

func classify(name string) (lang string, manifest bool) {
	if strings.HasSuffix(name, ".dockerignore") {
		return "", false
	}
	for _, m := range Markers {
		if ok, _ := path.Match(m.Pattern, name); ok {
			return m.Language, m.Manifest
		}
	}
	return "", false
}

func inHelmTemplates(rel string) bool {
	return strings.Contains("/"+rel, "/templates/")
}

func isKubernetesManifest(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	head, _ := io.ReadAll(io.LimitReader(f, 64<<10))
	return k8sAPIVersion.Match(head) && k8sKind.Match(head)
}

func countLOC(p string) int {
	f, err := os.Open(p)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) > 0 {
			n++
		}
	}
	return n
}

// ProposedTools lists catalog tools that are enabled by default and apply to the stack. Only
// tools the CLI runs from the repository are considered (no server-side tools).
func ProposedTools(r *Result, c *catalog.Catalog) []string {
	var out []string
	for _, t := range c.Tools {
		if !t.DefaultEnabled || ServerSide[t.ID] {
			continue
		}
		for _, l := range t.Languages {
			if r.Has(l) {
				out = append(out, t.ID)
				break
			}
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// ServerSide are catalog tools that `leuchtfeuer run` never runs: the match of the release images' SBOMs and
// the dynamic tests of a staging target, which have CI jobs of their own.
var ServerSide = map[string]bool{
	"grype-image": true,
	"zap":         true, "nuclei": true, "leuchtfeuer-authcheck": true,
}

// HasAny reports whether one of the file names exists in root.
func HasAny(root string, names []string) string {
	for _, n := range names {
		if st, err := os.Stat(filepath.Join(root, n)); err == nil && !st.IsDir() {
			return n
		}
	}
	return ""
}
