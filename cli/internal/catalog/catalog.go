// Package catalog embeds the default Leuchtfeuer tool catalog (contracts/tool-catalog.json).
//
// The JSON file next to this source is a committed copy of the contract; refresh it with
// `go generate ./...` after the contract changes. A test makes sure both stay identical.
package catalog

//go:generate cp ../../../contracts/tool-catalog.json tool-catalog.json

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
)

//go:embed tool-catalog.json
var raw []byte

// Raw returns the embedded catalog bytes.
func Raw() []byte { return raw }

// Tool is one catalog entry.
type Tool struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Category  string   `json:"category"`
	KPI       string   `json:"kpi"`
	Languages []string `json:"languages"`
	Version   string   `json:"version"`
	// VersionPolicy is "project" for tools that use the repository's own installation when it has one
	// (ESLint, tsc: they must match the project's plugins and config); the catalog version is then a
	// fallback and not enforced. Empty means the catalog version is pinned.
	VersionPolicy  string `json:"version_policy,omitempty"`
	SARIF          string `json:"sarif"`
	DefaultEnabled bool   `json:"default_enabled"`
	License        string `json:"license"`
	Homepage       string `json:"homepage"`
	Notes          string `json:"notes,omitempty"`
	CI             *CI    `json:"ci,omitempty"`
	// Release is the official release a machine without the tool downloads (Gitleaks for the
	// committed pre-commit hook, which pins the same assets and sums).
	Release *Release `json:"release,omitempty"`
}

// Release is a tool's official release: its download URL (the directory of the assets) and one
// asset per "<os>-<arch>" with its sha256.
type Release struct {
	URL    string                  `json:"url"`
	Assets map[string]ReleaseAsset `json:"assets"`
}

// ReleaseAsset is one file of a Release.
type ReleaseAsset struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// CI is the tool's place in generated pipelines.
type CI struct {
	// Image and Script are the pipeline step; Job groups the steps of tools that share an image.
	Image  string   `json:"image,omitempty"`
	Job    string   `json:"job,omitempty"`
	Script []string `json:"script,omitempty"`
	// Version is a command whose output names the version the step ran; the step writes it to
	// <reports dir>/<tool>.version.
	Version string `json:"version,omitempty"`
	// UploadJob tools run inside the leuchtfeuer job itself (the CLI runs them, it imports no report).
	UploadJob bool `json:"upload_job,omitempty"`
}

// InUploadJob reports whether the CLI runs the tool itself in the pipeline's upload job.
func (t Tool) InUploadJob() bool { return t.CI != nil && t.CI.UploadJob }

// Version statuses: how the version a tool ran compares with the catalog.
const (
	VersionPinned  = "pinned"  // the catalog's version
	VersionDrift   = "drift"   // another version
	VersionProject = "project" // the repository's own installation (version_policy "project"), not enforced
	VersionUnknown = "unknown" // the version could not be determined
)

// VersionStatus compares the version a tool ran with the catalog's. Build metadata ("+…") and a
// leading "v" are ignored. Tools without a pinned version (builtin) have no status.
func (t Tool) VersionStatus(ran string) string {
	if t.Version == "" || t.Version == "builtin" {
		return ""
	}
	ran = normVersion(ran)
	switch {
	case t.VersionPolicy == "project":
		return VersionProject
	case ran == "":
		return VersionUnknown
	case ran == normVersion(t.Version):
		return VersionPinned
	default:
		return VersionDrift
	}
}

func normVersion(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	return v
}

// HasLanguage reports whether the tool applies to the language.
func (t Tool) HasLanguage(lang string) bool {
	for _, l := range t.Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Generic reports whether the tool is language independent.
func (t Tool) Generic() bool { return t.HasLanguage("generic") }

// Precommit is the bundle of tools `leuchtfeuer precommit` runs before every commit.
type Precommit struct {
	Description string   `json:"description"`
	Tools       []string `json:"tools"`
}

// Catalog is the parsed catalog.
type Catalog struct {
	CatalogVersion string    `json:"catalog_version"`
	Description    string    `json:"description"`
	Precommit      Precommit `json:"precommit"`
	Tests          Tests     `json:"tests"`
	Tools          []Tool    `json:"tools"`
}

// Tests holds where Leuchtfeuer test jobs leave their reports and their result.
type Tests struct {
	ReportsDir string `json:"reports_dir"`
}

var (
	once   sync.Once
	parsed *Catalog
	errP   error
)

// Default returns the embedded catalog. It panics if the embedded file is invalid,
// which is caught by the unit tests.
func Default() *Catalog {
	once.Do(func() { parsed, errP = Parse(raw) })
	if errP != nil {
		panic(fmt.Sprintf("embedded tool catalog is invalid: %v", errP))
	}
	return parsed
}

// Parse decodes a catalog document.
func Parse(data []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if c.CatalogVersion == "" {
		return nil, fmt.Errorf("catalog_version missing")
	}
	seen := map[string]bool{}
	for _, t := range c.Tools {
		if t.ID == "" || seen[t.ID] {
			return nil, fmt.Errorf("empty or duplicate tool id %q", t.ID)
		}
		seen[t.ID] = true
	}
	for _, t := range c.Tools {
		if t.VersionPolicy != "" && t.VersionPolicy != "project" {
			return nil, fmt.Errorf("tool %q: unknown version_policy %q", t.ID, t.VersionPolicy)
		}
	}
	for _, id := range c.Precommit.Tools {
		if !seen[id] {
			return nil, fmt.Errorf("pre-commit bundle names unknown tool %q", id)
		}
	}
	return &c, nil
}

// Version returns the catalog version.
func Version() string { return Default().CatalogVersion }

// Get returns the tool with the given id.
func (c *Catalog) Get(id string) (Tool, bool) {
	for _, t := range c.Tools {
		if t.ID == id {
			return t, true
		}
	}
	return Tool{}, false
}

// InPrecommit reports whether the tool belongs to the pre-commit bundle.
func (c *Catalog) InPrecommit(id string) bool {
	return slices.Contains(c.Precommit.Tools, id)
}

// IDs returns all tool ids sorted.
func (c *Catalog) IDs() []string {
	ids := make([]string, 0, len(c.Tools))
	for _, t := range c.Tools {
		ids = append(ids, t.ID)
	}
	sort.Strings(ids)
	return ids
}
