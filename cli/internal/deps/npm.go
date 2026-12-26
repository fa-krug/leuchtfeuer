package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Npm updates package.json dependencies and regenerates package-lock.json with
// `npm install --package-lock-only --ignore-scripts`: nothing is installed and no install script runs.
type Npm struct {
	Run Runner
	// Parallel is the number of concurrent `npm view` calls (default 8).
	Parallel int
}

var (
	npmSections = []string{"dependencies", "devDependencies", "optionalDependencies"}
	// Only plain versions are updated (exact, ^ or ~); ranges, tags, URLs, workspaces and aliases stay.
	npmSpecRe = regexp.MustCompile(`^([~^]?)(\d+\.\d+\.\d+)$`)
)

// Version implements Updater.
func (n *Npm) Version(ctx context.Context) string {
	out, err := n.Run.Run(ctx, "", nil, "npm", "--version")
	if err != nil {
		return ""
	}
	return "npm " + strings.TrimSpace(string(out))
}

// Files implements Updater.
func (n *Npm) Files(dir string) []string {
	return []string{join(dir, "package.json"), join(dir, "package-lock.json"), join(dir, "npm-shrinkwrap.json")}
}

type npmDep struct {
	section, name, spec, prefix, current string
}

type npmInfo struct {
	versions []string
	repo     string
}

// parseNpmView reads `npm view <name> versions repository --json`; npm prints a bare value when only
// one of the fields exists.
func parseNpmView(out []byte) (npmInfo, error) {
	var info npmInfo
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return info, fmt.Errorf("empty answer")
	}
	readVersions := func(raw json.RawMessage) {
		var list []string
		if json.Unmarshal(raw, &list) == nil {
			info.versions = list
			return
		}
		var one string
		if json.Unmarshal(raw, &one) == nil {
			info.versions = []string{one}
		}
	}
	if !strings.HasPrefix(trimmed, "{") {
		readVersions(json.RawMessage(trimmed))
		return info, nil
	}
	var obj struct {
		Versions   json.RawMessage `json:"versions"`
		Repository json.RawMessage `json:"repository"`
	}
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
		return info, err
	}
	if len(obj.Versions) > 0 {
		readVersions(obj.Versions)
	}
	var repo struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(obj.Repository, &repo) == nil && repo.URL != "" {
		info.repo = repo.URL
	} else {
		_ = json.Unmarshal(obj.Repository, &info.repo)
	}
	return info, nil
}

// lockVersions are the installed versions of the top-level packages in a lock file (v1 to v3).
func lockVersions(data []byte) map[string]string {
	out := map[string]string{}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(data, &lock) != nil {
		return out
	}
	for name, d := range lock.Dependencies {
		out[name] = d.Version
	}
	for key, p := range lock.Packages {
		name, ok := strings.CutPrefix(key, "node_modules/")
		if ok && !strings.Contains(name, "/node_modules/") {
			out[name] = p.Version
		}
	}
	return out
}

// npmDeps lists the dependencies of package.json that can be updated.
func npmDeps(manifest []byte, locked map[string]string) ([]npmDep, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(manifest, &doc); err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	var deps []npmDep
	for _, section := range npmSections {
		var m map[string]string
		if raw, ok := doc[section]; !ok || json.Unmarshal(raw, &m) != nil {
			continue
		}
		for name, spec := range m {
			sm := npmSpecRe.FindStringSubmatch(spec)
			if sm == nil || !safeName(name) {
				continue
			}
			current := locked[name]
			if current == "" {
				current = sm[2]
			}
			deps = append(deps, npmDep{section: section, name: name, spec: spec, prefix: sm[1], current: current})
		}
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].section+deps[i].name < deps[j].section+deps[j].name })
	return deps, nil
}

type npmTarget struct {
	dep    npmDep
	to     string
	major  bool
	source string
}

// Update implements Updater.
func (n *Npm) Update(ctx context.Context, root, dir string, allowMajor bool, hold *Hold) ([]Change, []string, error) {
	abs := filepath.Join(root, filepath.FromSlash(dir))
	manifestPath := filepath.Join(abs, "package.json")
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, nil, err
	}
	lockName := "package-lock.json"
	lock, err := os.ReadFile(filepath.Join(abs, lockName))
	if err != nil {
		lockName = "npm-shrinkwrap.json"
		if lock, err = os.ReadFile(filepath.Join(abs, lockName)); err != nil {
			return nil, nil, fmt.Errorf("no package-lock.json")
		}
	}
	deps, err := npmDeps(manifest, lockVersions(lock))
	if err != nil {
		return nil, nil, err
	}
	infos := n.view(ctx, abs, deps)
	var targets []npmTarget
	var skipped []string
	for _, d := range deps {
		if hold.Excluded(d.name) {
			skipped = append(skipped, hold.ExcludedNote(d.name, d.current))
			continue
		}
		info, ok := infos[d.name]
		if !ok {
			skipped = append(skipped, fmt.Sprintf("%s: the registry did not answer", d.name))
			continue
		}
		if target, ok := hold.Target(d.name); ok {
			to, ok := npmTargetVersion(d, target, info.versions, allowMajor, hold)
			if ok {
				targets = append(targets, npmTarget{dep: d, to: to, major: UpdateType(d.current, to) == "major", source: info.repo})
			}
			continue
		}
		versions := info.versions
		if below, ok := hold.Ceiling(d.name); ok {
			versions = UnderCeiling(versions, below)
			skipped = append(skipped, hold.HeldNote(d.name, d.current))
		}
		to := Newest(d.current, versions, allowMajor)
		if !allowMajor {
			if newest := Newest(d.current, versions, true); newest != "" && newest != to {
				skipped = append(skipped, fmt.Sprintf("%s %s: major update not allowed by the project", d.name, newest))
			}
		}
		if to == "" {
			continue
		}
		targets = append(targets, npmTarget{dep: d, to: to, major: UpdateType(d.current, to) == "major", source: info.repo})
	}
	if len(targets) == 0 {
		return nil, skipped, nil
	}
	lockPath := filepath.Join(abs, lockName)
	run := func(ts []npmTarget, lockData []byte) error {
		text := string(manifest)
		for _, t := range ts {
			text = replaceSpec(text, t.dep.name, t.dep.spec, t.dep.prefix+t.to)
		}
		if err := os.WriteFile(manifestPath, []byte(text), 0o644); err != nil { //nolint:gosec // package.json is not secret
			return err
		}
		if err := os.WriteFile(lockPath, lockData, 0o644); err != nil { //nolint:gosec // the lock file is not secret
			return err
		}
		_, err := n.Run.Run(ctx, abs, nil, "npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund")
		return err
	}
	// install keeps the lock file as it is first (fewest changes). npm resolves the bumped packages
	// against their locked versions one by one, so a family with exact peer dependencies (Angular:
	// @angular/core 22.3.0 wants @angular/compiler 22.3.0) fails although its new versions fit
	// together: then the lock entries of the bumped packages are dropped, and npm resolves them anew,
	// together, keeping every other locked package.
	install := func(ts []npmTarget) error {
		err := run(ts, lock)
		if err == nil {
			return nil
		}
		names := make([]string, 0, len(ts))
		for _, t := range ts {
			names = append(names, t.dep.name)
		}
		pruned, perr := pruneLock(lock, names)
		if perr != nil {
			return err
		}
		return run(ts, pruned)
	}
	used := targets
	if err := install(used); err != nil {
		var minor []npmTarget
		var majors []string
		for _, t := range targets {
			if t.major {
				majors = append(majors, fmt.Sprintf("%s %s", t.dep.name, t.to))
			} else {
				minor = append(minor, t)
			}
		}
		if len(majors) == 0 || len(minor) == 0 {
			return nil, skipped, err
		}
		// Peer dependency conflicts come from major updates nearly always: try again without them.
		if err2 := install(minor); err2 != nil {
			return nil, skipped, err2
		}
		used = minor
		for _, m := range majors {
			skipped = append(skipped, fmt.Sprintf("%s: major update left out, the lock file could not be resolved with it", m))
		}
	}
	after, _ := os.ReadFile(filepath.Join(abs, lockName))
	resolved := lockVersions(after)
	changes := make([]Change, 0, len(used))
	for _, t := range used {
		to := resolved[t.dep.name]
		if to == "" {
			to = t.to
		}
		changes = append(changes, Change{
			Manifest:  join(dir, "package.json"),
			Name:      t.dep.name,
			From:      t.dep.current,
			To:        to,
			Type:      UpdateType(t.dep.current, to),
			Direct:    true,
			SourceURL: t.source,
		})
	}
	return changes, skipped, nil
}

// pruneLock removes the entries of the named packages from a lock file (v1 to v3): the top-level
// ones and everything installed below them, so npm resolves those packages anew.
func pruneLock(data []byte, names []string) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("lock file: %w", err)
	}
	for _, section := range []string{"packages", "dependencies"} {
		raw, ok := doc[section]
		if !ok {
			continue
		}
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("lock file %s: %w", section, err)
		}
		for key := range entries {
			for _, name := range names {
				top := name
				if section == "packages" {
					top = "node_modules/" + name
				}
				if key == top || strings.HasPrefix(key, top+"/node_modules/") {
					delete(entries, key)
				}
			}
		}
		b, err := marshalJSON(entries)
		if err != nil {
			return nil, err
		}
		doc[section] = b
	}
	return marshalJSON(doc)
}

// marshalJSON encodes like json.Marshal, without escaping <, > and & (npm writes them as they are).
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// npmTargetVersion checks the version a dependency is to be updated to instead of the newest: a
// published, stable version not older than the current one (refusals are recorded on hold).
func npmTargetVersion(d npmDep, target string, published []string, allowMajor bool, hold *Hold) (string, bool) {
	target = strings.TrimPrefix(target, "v")
	if reason, same := CheckTarget(d.current, target, allowMajor); reason != "" || same {
		if reason != "" {
			hold.Refuse("%s: %s", d.name, reason)
		}
		return "", false
	}
	for _, v := range published {
		if v == target {
			return target, true
		}
	}
	hold.Refuse("%s: target %s is not a published version", d.name, target)
	return "", false
}

// replaceSpec replaces the version spec of one dependency in package.json, keeping its formatting.
func replaceSpec(text, name, oldSpec, newSpec string) string {
	re := regexp.MustCompile(`("` + regexp.QuoteMeta(name) + `"\s*:\s*")` + regexp.QuoteMeta(oldSpec) + `"`)
	return re.ReplaceAllString(text, "${1}"+strings.ReplaceAll(newSpec, "$", "$$")+`"`)
}

// view asks the registry for the versions of every dependency, a few at a time.
func (n *Npm) view(ctx context.Context, dir string, deps []npmDep) map[string]npmInfo {
	parallel := n.Parallel
	if parallel <= 0 {
		parallel = 8
	}
	names := map[string]bool{}
	for _, d := range deps {
		names[d.name] = true
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out = map[string]npmInfo{}
		sem = make(chan struct{}, parallel)
	)
	for name := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			raw, err := n.Run.Run(ctx, dir, nil, "npm", "view", name, "versions", "repository", "--json")
			if err != nil {
				return
			}
			info, err := parseNpmView(raw)
			if err != nil {
				return
			}
			mu.Lock()
			out[name] = info
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}
