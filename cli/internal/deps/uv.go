package deps

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Uv updates the requirements of pyproject.toml and regenerates uv.lock with uv itself: the
// constraints are relaxed for `uv lock --upgrade` (resolving against the project's own indexes),
// then written back with the resolved versions and locked again.
type Uv struct {
	Run Runner
	// HTTP looks up source repositories on PyPI for the release notes (nil: http.DefaultClient).
	HTTP *http.Client
	// PyPI is the JSON API base (default https://pypi.org/pypi).
	PyPI string
}

const pypiSimple = "https://pypi.org/simple"

// Version implements Updater.
func (u *Uv) Version(ctx context.Context) string {
	out, err := u.Run.Run(ctx, "", nil, "uv", "--version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// Files implements Updater.
func (u *Uv) Files(dir string) []string {
	return []string{join(dir, "pyproject.toml"), join(dir, "uv.lock")}
}

// Requirement is one PEP 508 requirement of pyproject.toml whose version can be updated.
type Requirement struct {
	Raw    string // the string as written
	Name   string
	Extras string
	Op     string // == | ~= | >= (with Upper: >=X,<Upper)
	Low    string
	Upper  string
	Marker string // "; python_version < '3.13'" including the separator and its spacing
}

var (
	tomlTableRe = regexp.MustCompile(`^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(?:#.*)?$`)
	tomlKeyRe   = regexp.MustCompile(`^\s*("?[\w.-]+"?)\s*=\s*\[`)
	reqRe       = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;]*?)\s*(;.*)?$`)
	clauseRe    = regexp.MustCompile(`^(==|~=|>=|<)\s*([0-9][0-9A-Za-z.+-]*)$`)
	normRe      = regexp.MustCompile(`[-_.]+`)
)

func normName(n string) string { return strings.ToLower(normRe.ReplaceAllString(n, "-")) }

// dependencyArray reports whether key in table holds requirements uv locks.
func dependencyArray(table, key string) bool {
	key = strings.Trim(key, `"`)
	switch table {
	case "project":
		return key == "dependencies"
	case "project.optional-dependencies", "dependency-groups":
		return true
	case "tool.uv":
		return key == "dev-dependencies"
	}
	return false
}

// PyprojectRequirements returns the requirement strings of the dependency arrays of pyproject.toml.
func PyprojectRequirements(text string) []string {
	var out []string
	table := ""
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if m := tomlTableRe.FindStringSubmatch(line); m != nil && !strings.Contains(line, "=") {
			table = strings.ReplaceAll(m[1], " ", "")
			continue
		}
		m := tomlKeyRe.FindStringSubmatch(line)
		if m == nil || !dependencyArray(table, m[1]) {
			continue
		}
		// Collect the strings of the array, which may span lines; brackets inside strings do not count.
		rest := line[strings.Index(line, "[")+1:]
		for {
			strs, closed := scanArray(rest)
			out = append(out, strs...)
			if closed || i+1 >= len(lines) {
				break
			}
			i++
			rest = lines[i]
		}
	}
	return out
}

// scanArray reads the quoted strings of one line of a TOML array until its closing bracket.
func scanArray(s string) (strs []string, closed bool) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '#':
			return strs, false
		case ']':
			return strs, true
		case '"', '\'':
			end := strings.IndexByte(s[i+1:], c)
			if end < 0 {
				return strs, false
			}
			strs = append(strs, s[i+1:i+1+end])
			i += end + 1
		}
	}
	return strs, false
}

// ParseRequirement parses the specifiers Leuchtfeuer updates: ==X, ~=X, >=X and >=X,<Y.
func ParseRequirement(raw string) (Requirement, bool) {
	m := reqRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil || !safeName(m[1]) {
		return Requirement{}, false
	}
	r := Requirement{Raw: raw, Name: m[1], Extras: m[2], Marker: m[4]}
	if m[4] != "" {
		// keep the spacing before the marker as written
		idx := strings.Index(raw, ";")
		r.Marker = raw[strings.LastIndexFunc(raw[:idx], func(c rune) bool { return c != ' ' })+1:]
	}
	for _, clause := range strings.Split(m[3], ",") {
		cm := clauseRe.FindStringSubmatch(strings.TrimSpace(clause))
		if cm == nil {
			return Requirement{}, false
		}
		switch cm[1] {
		case "<":
			r.Upper = cm[2]
		default:
			if r.Op != "" {
				return Requirement{}, false
			}
			r.Op, r.Low = cm[1], cm[2]
		}
	}
	if r.Op == "" || (r.Upper != "" && r.Op != ">=") {
		return Requirement{}, false
	}
	return r, true
}

// nextLine is the first version outside v's compatibility line (2.0 for 1.4.2, 0.5 for 0.4.1).
func nextLine(v string) string {
	p := parseVersion(v)
	if p.major == 0 {
		return "0." + strconv.Itoa(p.minor+1)
	}
	return strconv.Itoa(p.major + 1)
}

func (r Requirement) render(spec string) string {
	return r.Name + r.Extras + spec + r.Marker
}

// Relaxed is the requirement uv may upgrade within.
func (r Requirement) Relaxed(allowMajor bool) string {
	if allowMajor {
		return r.render(">=" + r.Low)
	}
	return r.render(">=" + r.Low + ",<" + nextLine(r.Low))
}

// RelaxedBelow is Relaxed capped by an exclusive ceiling below ("" for none): uv upgrades at most to
// the newest version under it.
func (r Requirement) RelaxedBelow(allowMajor bool, below string) string {
	if below == "" {
		return r.Relaxed(allowMajor)
	}
	upper := below
	if !allowMajor {
		if line := nextLine(r.Low); BelowCeiling(line, below) {
			upper = line
		}
	}
	return r.render(">=" + r.Low + ",<" + upper)
}

// Final writes the resolved version back in the style of the original requirement.
func (r Requirement) Final(resolved string) string {
	switch r.Op {
	case "==":
		return r.render("==" + resolved)
	case "~=":
		parts := strings.Split(resolved, ".")
		n := len(strings.Split(r.Low, "."))
		if n > len(parts) {
			n = len(parts)
		}
		return r.render("~=" + strings.Join(parts[:n], "."))
	}
	if r.Upper != "" && !parseVersion(resolved).less(parseVersion(r.Upper)) {
		return r.render(">=" + r.Low + ",<" + nextLine(resolved))
	}
	return r.Raw
}

// lockPackage is one [[package]] of uv.lock.
type lockPackage struct {
	name, version string
	pypi          bool
}

// UvLock reads the packages of uv.lock.
func UvLock(text string) map[string]lockPackage {
	out := map[string]lockPackage{}
	var cur *lockPackage
	flush := func() {
		if cur != nil && cur.name != "" {
			out[normName(cur.name)] = *cur
		}
	}
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "[[package]]":
			flush()
			cur = &lockPackage{}
		case strings.HasPrefix(t, "["):
			flush()
			cur = nil
		case cur == nil:
		case strings.HasPrefix(t, "name = "):
			cur.name = strings.Trim(strings.TrimPrefix(t, "name = "), `"`)
		case strings.HasPrefix(t, "version = "):
			cur.version = strings.Trim(strings.TrimPrefix(t, "version = "), `"`)
		case strings.HasPrefix(t, "source = "):
			cur.pypi = strings.Contains(t, `"`+pypiSimple)
		}
	}
	flush()
	return out
}

// Update implements Updater.
func (u *Uv) Update(ctx context.Context, root, dir string, allowMajor bool, hold *Hold) ([]Change, []string, error) {
	abs := filepath.Join(root, filepath.FromSlash(dir))
	manifestPath := filepath.Join(abs, "pyproject.toml")
	orig, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, nil, err
	}
	lockBefore, err := os.ReadFile(filepath.Join(abs, "uv.lock"))
	if err != nil {
		return nil, nil, fmt.Errorf("no uv.lock")
	}
	before := UvLock(string(lockBefore))
	var reqs []Requirement
	var skipped []string
	direct := map[string]bool{}
	// held: requirements pinned for `uv lock --upgrade` (excluded ones to their locked version, targeted
	// ones to their target); kept: the excluded ones, written back as they were; ceilings: the
	// exclusive version ceiling of requirements held below a version on the server.
	held, kept, ceilings := map[string]string{}, map[string]bool{}, map[string]string{}
	for _, raw := range PyprojectRequirements(string(orig)) {
		m := reqRe.FindStringSubmatch(strings.TrimSpace(raw))
		if m == nil {
			continue
		}
		name := normName(m[1])
		direct[name] = true
		locked := before[name].version
		if hold.Excluded(m[1]) {
			kept[raw] = true
			if locked != "" {
				held[raw] = pinned(m, locked)
			}
			skipped = append(skipped, hold.ExcludedNote(m[1], locked))
			continue
		}
		if below, ok := hold.Ceiling(m[1]); ok {
			// The ceiling caps the requirement uv upgrades within. A requirement Leuchtfeuer cannot
			// rewrite, or a locked version not under the ceiling, stays as it is (never pinned back).
			r, parsed := ParseRequirement(raw)
			switch {
			case !parsed || locked == "":
				skipped = append(skipped, hold.HeldNote(m[1], locked)+fmt.Sprintf("; requirement %q cannot be capped, left as it is", raw))
			case !BelowCeiling(locked, below):
				skipped = append(skipped, hold.HeldNote(m[1], locked)+"; the locked version is not under it, left as it is")
			default:
				skipped = append(skipped, hold.HeldNote(m[1], locked))
				ceilings[raw] = below
				reqs = append(reqs, r)
				continue
			}
			kept[raw] = true
			if locked != "" {
				held[raw] = pinned(m, locked)
			}
			continue
		}
		if target, ok := hold.Target(m[1]); ok {
			reason, same := CheckTarget(locked, target, allowMajor)
			switch {
			case reason != "":
				hold.Refuse("%s: %s", m[1], reason)
				kept[raw] = true
				if locked != "" {
					held[raw] = pinned(m, locked)
				}
				continue
			case same:
				kept[raw] = true
				held[raw] = pinned(m, locked)
				continue
			}
			held[raw] = pinned(m, target)
		}
		if r, ok := ParseRequirement(raw); ok {
			reqs = append(reqs, r)
		}
	}
	text := string(orig)
	for raw, pin := range held {
		text = replaceQuoted(text, raw, pin)
	}
	for _, r := range reqs {
		if _, ok := held[r.Raw]; !ok {
			text = replaceQuoted(text, r.Raw, r.RelaxedBelow(allowMajor, ceilings[r.Raw]))
		}
	}
	if err := os.WriteFile(manifestPath, []byte(text), 0o644); err != nil { //nolint:gosec // pyproject.toml is not secret
		return nil, nil, err
	}
	if _, err := u.Run.Run(ctx, abs, nil, "uv", "lock", "--upgrade", "--no-progress"); err != nil {
		return nil, nil, err
	}
	lockMid, err := os.ReadFile(filepath.Join(abs, "uv.lock"))
	if err != nil {
		return nil, nil, err
	}
	resolved := UvLock(string(lockMid))
	text = string(orig)
	for _, r := range reqs {
		if p, ok := resolved[normName(r.Name)]; ok && p.version != "" {
			text = replaceQuoted(text, r.Raw, r.Final(p.version))
		}
	}
	if err := os.WriteFile(manifestPath, []byte(text), 0o644); err != nil { //nolint:gosec // pyproject.toml is not secret
		return nil, nil, err
	}
	// The lock records the requirements: lock again so it matches the final pyproject.toml.
	if _, err := u.Run.Run(ctx, abs, nil, "uv", "lock", "--no-progress"); err != nil {
		return nil, nil, err
	}
	lockAfter, err := os.ReadFile(filepath.Join(abs, "uv.lock"))
	if err != nil {
		return nil, nil, err
	}
	after := UvLock(string(lockAfter))
	var changes []Change
	names := make([]string, 0, len(after))
	for n := range after {
		names = append(names, n)
	}
	sort.Strings(names)
	lookups := 0
	for _, n := range names {
		a, b := after[n], before[n]
		if b.version == "" || a.version == b.version {
			continue
		}
		c := Change{
			Manifest: join(dir, "pyproject.toml"),
			Name:     a.name,
			From:     b.version,
			To:       a.version,
			Type:     UpdateType(b.version, a.version),
			Direct:   direct[n],
		}
		// Only packages from PyPI are looked up there: names from a private index are never sent to PyPI.
		if c.Direct && a.pypi && (c.Type == "major" || c.Type == "minor") && lookups < 10 {
			lookups++
			c.SourceURL = u.sourceURL(ctx, a.name)
		}
		changes = append(changes, c)
	}
	if !allowMajor {
		skipped = append(skipped, "major versions are not allowed by the project; requirements stay in their line")
	}
	return changes, skipped, nil
}

// pinned is a requirement (matched by reqRe) pinned to one version, with its extras and marker.
func pinned(m []string, version string) string {
	out := m[1] + m[2] + "==" + version
	if m[4] != "" {
		out += " " + m[4]
	}
	return out
}

// replaceQuoted replaces a requirement string, in double or single quotes, everywhere in the file.
func replaceQuoted(text, old, repl string) string {
	if old == repl {
		return text
	}
	text = strings.ReplaceAll(text, `"`+old+`"`, `"`+repl+`"`)
	return strings.ReplaceAll(text, `'`+old+`'`, `'`+repl+`'`)
}

// sourceURL is the source repository PyPI lists for a package (best effort, for release notes).
func (u *Uv) sourceURL(ctx context.Context, name string) string {
	client := u.HTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	base := u.PyPI
	if base == "" {
		base = "https://pypi.org/pypi"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+url.PathEscape(name)+"/json", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var doc struct {
		Info struct {
			ProjectURLs map[string]string `json:"project_urls"`
			HomePage    string            `json:"home_page"`
		} `json:"info"`
	}
	if json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 4<<20)).Decode(&doc) != nil {
		return ""
	}
	keys := make([]string, 0, len(doc.Info.ProjectURLs))
	for k := range doc.Info.ProjectURLs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, want := range []string{"source", "repository", "code", "github", "homepage"} {
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k), want) && strings.Contains(doc.Info.ProjectURLs[k], "github.com/") {
				return doc.Info.ProjectURLs[k]
			}
		}
	}
	if strings.Contains(doc.Info.HomePage, "github.com/") {
		return doc.Info.HomePage
	}
	return ""
}
