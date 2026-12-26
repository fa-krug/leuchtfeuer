package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
)

// Go updates the direct requirements of go.mod to their newest minor or patch version
// (`go get module@version`, then `go mod tidy`). A new major version of a Go module is a new module
// path whose imports change, so it is never updated here.
type Go struct {
	Run Runner
}

// Version implements Updater.
func (g *Go) Version(ctx context.Context) string {
	out, err := g.Run.Run(ctx, "", nil, "go", "version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Files implements Updater.
func (g *Go) Files(dir string) []string {
	return []string{join(dir, "go.mod"), join(dir, "go.sum")}
}

// Module is one entry of `go list -m -u -json all` (Versions: of `go list -m -versions -json`).
type Module struct {
	Path     string   `json:"Path"`
	Version  string   `json:"Version"`
	Main     bool     `json:"Main"`
	Indirect bool     `json:"Indirect"`
	Update   *Module  `json:"Update"`
	Versions []string `json:"Versions"`
}

// ParseModules reads the concatenated JSON objects `go list -m -json` prints.
func ParseModules(out []byte) ([]Module, error) {
	dec := json.NewDecoder(bytes.NewReader(out))
	var mods []Module
	for {
		var m Module
		err := dec.Decode(&m)
		if errors.Is(err, io.EOF) {
			return mods, nil
		}
		if err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		mods = append(mods, m)
	}
}

// goTarget checks the version a module is to be updated to instead of the newest: a stable version of
// the same major version (a new major version is a new module path), not older than the current one.
func goTarget(m Module, target string, hold *Hold) (string, bool) {
	if !strings.HasPrefix(target, "v") {
		target = "v" + target
	}
	reason, same := CheckTarget(m.Version, target, true)
	if same {
		return "", false
	}
	cur, t := parseVersion(m.Version), parseVersion(target)
	if reason == "" && cur.major != t.major && max(cur.major, t.major) >= 2 {
		reason = fmt.Sprintf("target %s is a new major version, which is a new module path in Go", target)
	}
	if reason != "" {
		hold.Refuse("%s: %s", m.Path, reason)
		return "", false
	}
	return target, true
}

// Update implements Updater.
func (g *Go) Update(ctx context.Context, root, dir string, _ bool, hold *Hold) ([]Change, []string, error) {
	abs := filepath.Join(root, filepath.FromSlash(dir))
	out, err := g.Run.Run(ctx, abs, nil, "go", "list", "-m", "-u", "-json", "all")
	if err != nil {
		return nil, nil, err
	}
	mods, err := ParseModules(out)
	if err != nil {
		return nil, nil, err
	}
	skipped := []string{"Go modules stay on their major version (a new major version is a new module path)"}
	var targets []Module
	for _, m := range mods {
		if m.Main || m.Indirect || !safeName(m.Path) {
			continue
		}
		if hold.Excluded(m.Path) {
			skipped = append(skipped, hold.ExcludedNote(m.Path, m.Version))
			continue
		}
		if target, ok := hold.Target(m.Path); ok {
			if to, ok := goTarget(m, target, hold); ok {
				targets = append(targets, Module{Path: m.Path, Version: m.Version, Update: &Module{Path: m.Path, Version: to}})
			}
			continue
		}
		if m.Update == nil || m.Update.Version == "" {
			continue
		}
		if below, ok := hold.Ceiling(m.Path); ok {
			skipped = append(skipped, hold.HeldNote(m.Path, m.Version))
			if !BelowCeiling(m.Update.Version, below) {
				to, err := g.newestUnder(ctx, abs, m, below)
				if err != nil {
					return nil, skipped, err
				}
				if to == "" {
					continue
				}
				m = Module{Path: m.Path, Version: m.Version, Update: &Module{Path: m.Path, Version: to}}
			}
		}
		targets = append(targets, m)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Path < targets[j].Path })
	if len(targets) == 0 {
		return nil, skipped, nil
	}
	args := []string{"get"}
	for _, m := range targets {
		args = append(args, m.Path+"@"+m.Update.Version)
	}
	if _, err := g.Run.Run(ctx, abs, nil, "go", args...); err != nil {
		return nil, skipped, err
	}
	if _, err := g.Run.Run(ctx, abs, nil, "go", "mod", "tidy"); err != nil {
		return nil, skipped, err
	}
	changes := make([]Change, 0, len(targets))
	for _, m := range targets {
		c := Change{
			Manifest: join(dir, "go.mod"),
			Name:     m.Path,
			From:     m.Version,
			To:       m.Update.Version,
			Type:     UpdateType(m.Version, m.Update.Version),
			Direct:   true,
		}
		if strings.HasPrefix(m.Path, "github.com/") {
			if parts := strings.Split(m.Path, "/"); len(parts) >= 3 {
				c.SourceURL = "https://" + strings.Join(parts[:3], "/")
			}
		}
		changes = append(changes, c)
	}
	return changes, skipped, nil
}

// newestUnder returns the newest stable version of a module (same module path, so same major
// version) newer than its current one and under the exclusive ceiling below; "" if there is none.
func (g *Go) newestUnder(ctx context.Context, abs string, m Module, below string) (string, error) {
	out, err := g.Run.Run(ctx, abs, nil, "go", "list", "-m", "-versions", "-json", m.Path)
	if err != nil {
		return "", err
	}
	mods, err := ParseModules(out)
	if err != nil {
		return "", err
	}
	var versions []string
	for _, mod := range mods {
		if mod.Path == m.Path {
			versions = append(versions, mod.Versions...)
		}
	}
	cur := parseVersion(m.Version)
	best := ""
	for _, v := range UnderCeiling(versions, below) {
		p := parseVersion(v)
		newPath := p.major != cur.major && max(p.major, cur.major) >= 2
		if !p.ok || p.pre != "" || strings.Contains(v, "+") || newPath || !cur.less(p) {
			continue
		}
		if best == "" || parseVersion(best).less(p) {
			best = v
		}
	}
	return best, nil
}
