package dast

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/authcheck"
	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/dynamic"
)

// Tool ids of the catalog.
const (
	toolZAP       = "zap"
	toolNuclei    = "nuclei"
	toolAuthcheck = authcheck.Tool
)

const versionTimeout = 90 * time.Second

var (
	nucleiVersionPattern = regexp.MustCompile(`(?i)version:?\s*v?(\d+\.\d+\.\d+)`)
	zapVersionPattern    = regexp.MustCompile(`(?m)^\s*(?:ZAP\s+)?v?(\d+\.\d+\.\d+)\s*$`)
	anyVersionPattern    = regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)
)

// detectVersions asks the installed tools for their versions ("missing" when a tool is not installed,
// "unknown" when it does not say).
func (s *Engine) detectVersions() map[string]string {
	return map[string]string{
		toolZAP:    s.toolVersion(s.cfg.ZAP, []string{"-cmd", "-version"}, zapVersionPattern),
		toolNuclei: s.toolVersion(s.cfg.Nuclei, []string{"-version", "-disable-update-check"}, nucleiVersionPattern),
	}
}

func (s *Engine) toolVersion(path string, args []string, pattern *regexp.Regexp) string {
	if !toolPresent(path) {
		return "missing"
	}
	home, err := os.MkdirTemp("", "leuchtfeuer-dast-version-")
	if err != nil {
		return "unknown"
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	out := newTailBuffer(64 << 10)
	_ = s.cfg.Exec(ctx, Command{Path: path, Args: args, Dir: home, Env: toolEnv(home, ""), Stdout: out, Stderr: out})
	text := out.String()
	if m := pattern.FindAllStringSubmatch(text, -1); len(m) > 0 {
		return m[len(m)-1][1]
	}
	if m := anyVersionPattern.FindAllStringSubmatch(text, -1); len(m) > 0 {
		return m[len(m)-1][1]
	}
	return "unknown"
}

// Present reports whether ZAP or Nuclei is installed (the DAST image has both).
func (s *Engine) Present() bool { return toolPresent(s.cfg.ZAP) || toolPresent(s.cfg.Nuclei) }

// toolPresent reports whether a tool's binary exists: a path as given, a bare name on PATH.
func toolPresent(path string) bool {
	if !strings.Contains(path, "/") {
		_, err := exec.LookPath(path)
		return err == nil
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

// toolOptions are a tool's driver fields for dynamic.Build: its catalog name, version and homepage, the
// installed version when known.
func (s *Engine) toolOptions(tool string) dynamic.Options {
	opts := dynamic.Options{Tool: tool, ToolName: tool, Category: dynamic.CategoryDAST}
	if t, ok := catalog.Default().Get(tool); ok {
		opts.ToolName, opts.ToolVersion, opts.InfoURI = t.Name, t.Version, t.Homepage
	}
	if tool == toolZAP || tool == toolNuclei {
		if v := s.versions()[tool]; v != "missing" && v != "unknown" && v != "" {
			opts.ToolVersion = v
		}
	}
	return opts
}

// nucleiLists are Nuclei's curated options from the catalog (dast.nuclei).
type nucleiLists struct {
	ExcludeTags      []string `json:"exclude_tags"`
	ExcludeProtocols []string `json:"exclude_protocols"`
	Severities       []string `json:"severities"`
}

// defaultNucleiLists apply when the catalog has no dast.nuclei section.
var defaultNucleiLists = nucleiLists{
	ExcludeTags:      []string{"dos", "intrusive", "fuzz-heavy"},
	ExcludeProtocols: []string{"code", "headless", "javascript", "file"},
	Severities:       []string{"critical", "high", "medium", "low"},
}

func catalogNucleiLists() nucleiLists {
	var doc struct {
		DAST struct {
			Nuclei nucleiLists `json:"nuclei"`
		} `json:"dast"`
	}
	if err := json.Unmarshal(catalog.Raw(), &doc); err != nil {
		return defaultNucleiLists
	}
	l := doc.DAST.Nuclei
	if len(l.ExcludeTags) == 0 {
		l.ExcludeTags = defaultNucleiLists.ExcludeTags
	}
	if len(l.ExcludeProtocols) == 0 {
		l.ExcludeProtocols = defaultNucleiLists.ExcludeProtocols
	}
	if len(l.Severities) == 0 {
		l.Severities = defaultNucleiLists.Severities
	}
	return l
}
