// Package deps updates the dependencies of a repository in place (`leuchtfeuer deps update`): it bumps
// the manifests, lets the package manager regenerate the lock files (lock only, no install scripts) and
// leaves the changed files for the caller to review and commit. It never talks to the server or to Git.
package deps

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Request says which projects to update: Manifests maps an ecosystem to its project directories,
// relative to the repository root ("" is the root). Exclude and Targets hold direct dependencies of
// the ecosystem back: excluded ones stay as they are, targeted ones are updated to that version
// instead of the newest allowed one (never to an older one). Holds are the dependency holds
// recorded on the server for the ecosystem; Exclude and Targets win over a hold of the same package.
type Request struct {
	Manifests  map[string][]string
	AllowMajor bool
	Exclude    []string
	Targets    map[string]string
	Holds      []ServerHold
}

// ServerHold is a dependency hold recorded on the server (leuchtfeuer deps hold): without Below the
// dependency stays as it is, with Below it is updated at most to the newest version under it
// (exclusive; compared numerically, missing parts count as 0).
type ServerHold struct {
	Name   string `json:"name"`
	Below  string `json:"below,omitempty"`
	Reason string `json:"reason"`
}

// Change is one updated package.
type Change struct {
	Manifest  string `json:"manifest"`
	Name      string `json:"name"`
	From      string `json:"from"`
	To        string `json:"to"`
	Type      string `json:"type"`
	Direct    bool   `json:"direct"`
	SourceURL string `json:"source_url,omitempty"`
}

// Result is what an update of one ecosystem did. Files are the manifest and lock files it changed,
// relative to the repository root with forward slashes; their new content is on disk.
type Result struct {
	Ecosystem   string   `json:"ecosystem"`
	Updates     []Change `json:"updates"`
	Files       []string `json:"files"`
	Errors      []string `json:"errors"`
	Skipped     []string `json:"skipped"`
	ToolVersion string   `json:"tool_version"`
}

// Runner runs a program in a directory and returns its standard output; an error carries the end of
// its output.
type Runner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error)
}

// ExecRunner runs programs with os/exec.
type ExecRunner struct {
	Timeout time.Duration
}

// Run implements Runner.
func (r ExecRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed package manager commands, arguments from the manifests
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, tail(stderr.String()+stdout.String(), 1200))
	}
	return stdout.Bytes(), nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

// Updater updates the project of one ecosystem in dir (relative to root).
type Updater interface {
	// Version is the package manager's version line.
	Version(ctx context.Context) string
	// Update bumps the manifest in root/dir, regenerates its lock file and reports what changed; hold
	// (nil: none) names the packages it leaves alone or takes to a chosen version.
	Update(ctx context.Context, root, dir string, allowMajor bool, hold *Hold) (changes []Change, skipped []string, err error)
	// Files are the manifest and lock files of a project in dir that are reported when they changed.
	Files(dir string) []string
}

// For returns the updater of an ecosystem.
func For(ecosystem string, r Runner) (Updater, error) {
	switch ecosystem {
	case "npm":
		return &Npm{Run: r}, nil
	case "uv":
		return &Uv{Run: r}, nil
	case "go":
		return &Go{Run: r}, nil
	}
	return nil, fmt.Errorf("unknown ecosystem %q (npm, uv, go)", ecosystem)
}

// Update runs the updater for every project directory of the ecosystem in the request, in place, and
// collects the paths of the changed files. A failing directory is reported as an error and its files
// are restored; the others still count.
func Update(ctx context.Context, root, ecosystem string, req *Request, u Updater) *Result {
	res := &Result{Ecosystem: ecosystem, Updates: []Change{}, Files: []string{}, Errors: []string{}, Skipped: []string{}}
	res.ToolVersion = u.Version(ctx)
	hold := NewHold(ecosystem, req.Exclude, req.Targets)
	for _, h := range req.Holds {
		hold.HoldBack(h)
	}
	for _, dir := range req.Manifests[ecosystem] {
		if !safeDir(dir) {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: not a directory inside the repository", dir))
			continue
		}
		paths := u.Files(dir)
		before := map[string][]byte{}
		for _, p := range paths {
			if b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p))); err == nil {
				before[p] = b
			}
		}
		changes, skipped, err := u.Update(ctx, root, dir, req.AllowMajor, hold)
		res.Skipped = append(res.Skipped, skipped...)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", label(dir), err))
			restore(root, before)
			continue
		}
		res.Updates = append(res.Updates, changes...)
		for _, p := range paths {
			after, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
			if err != nil || bytes.Equal(after, before[p]) {
				continue
			}
			res.Files = append(res.Files, p)
		}
	}
	res.Errors = append(res.Errors, hold.refused...)
	res.Skipped = append(res.Skipped, hold.unused()...)
	return res
}

// --- holding packages back -------------------------------------------------------------------------

// Hold names the direct dependencies an update leaves alone (excluded, or held on the server without
// a ceiling), updates to a chosen version instead of the newest allowed one (targets) or updates at
// most to the newest version under a ceiling (held on the server below a version), by their names
// compared the ecosystem's way (Python normalizes them). It records which names it met and which
// targets were refused, for the result. A nil Hold holds nothing.
type Hold struct {
	norm    func(string) string
	exclude map[string]string // normalized → as given
	targets map[string]string // normalized → version
	names   map[string]string // normalized → as given, of the targets
	held    map[string]ServerHold
	used    map[string]bool
	refused []string
}

// NewHold builds the Hold of one ecosystem's update.
func NewHold(ecosystem string, exclude []string, targets map[string]string) *Hold {
	norm := func(s string) string { return s }
	if ecosystem == "uv" {
		norm = normName
	}
	h := &Hold{norm: norm, exclude: map[string]string{}, targets: map[string]string{}, names: map[string]string{},
		held: map[string]ServerHold{}, used: map[string]bool{}}
	for _, n := range exclude {
		if n = strings.TrimSpace(n); n != "" {
			h.exclude[norm(n)] = n
		}
	}
	for n, v := range targets {
		if n = strings.TrimSpace(n); n != "" {
			h.targets[norm(n)], h.names[norm(n)] = strings.TrimSpace(v), n
		}
	}
	return h
}

// HoldBack adds a hold recorded on the server. A package excluded or targeted already keeps that:
// the flags win over the server's holds.
func (h *Hold) HoldBack(s ServerHold) {
	k := h.norm(strings.TrimSpace(s.Name))
	if k == "" {
		return
	}
	if _, ok := h.exclude[k]; ok {
		return
	}
	if _, ok := h.targets[k]; ok {
		return
	}
	s.Below = strings.TrimSpace(s.Below)
	h.held[k] = s
}

// Excluded reports whether the dependency stays as it is: excluded, or held on the server without a
// ceiling.
func (h *Hold) Excluded(name string) bool {
	if h == nil {
		return false
	}
	k := h.norm(name)
	_, ok := h.exclude[k]
	if s, held := h.held[k]; held && s.Below == "" {
		ok = true
	}
	if ok {
		h.used[k] = true
	}
	return ok
}

// ExcludedNote is the "skipped" line of an excluded dependency at version current.
func (h *Hold) ExcludedNote(name, current string) string {
	if s, ok := h.server(name); ok {
		return fmt.Sprintf("%s: held%s", withVersion(name, current), reasonNote(s.Reason))
	}
	return fmt.Sprintf("%s: excluded, left as it is", withVersion(name, current))
}

// Ceiling returns the exclusive version ceiling of a dependency held on the server below a version.
func (h *Hold) Ceiling(name string) (string, bool) {
	s, ok := h.server(name)
	if !ok || s.Below == "" {
		return "", false
	}
	h.used[h.norm(name)] = true
	return s.Below, true
}

// HeldNote is the "skipped" line of a dependency held below a version, at version current.
func (h *Hold) HeldNote(name, current string) string {
	s, _ := h.server(name)
	return fmt.Sprintf("%s: held below %s%s", withVersion(name, current), s.Below, reasonNote(s.Reason))
}

// withVersion is "name version", or the name alone when the version is unknown.
func withVersion(name, version string) string {
	if version == "" {
		return name
	}
	return name + " " + version
}

func (h *Hold) server(name string) (ServerHold, bool) {
	if h == nil {
		return ServerHold{}, false
	}
	s, ok := h.held[h.norm(name)]
	return s, ok
}

func reasonNote(reason string) string {
	reason = strings.Join(strings.Fields(reason), " ")
	if reason == "" {
		return ""
	}
	if r := []rune(reason); len(r) > 200 {
		reason = string(r[:199]) + "…"
	}
	return " (" + reason + ")"
}

// Target returns the version a dependency is to be updated to instead of the newest, if one was given.
func (h *Hold) Target(name string) (string, bool) {
	if h == nil {
		return "", false
	}
	v, ok := h.targets[h.norm(name)]
	if ok {
		h.used[h.norm(name)] = true
	}
	return v, ok
}

// Refuse records why a target was not applied.
func (h *Hold) Refuse(format string, args ...any) {
	if h != nil {
		h.refused = append(h.refused, fmt.Sprintf(format, args...))
	}
}

// unused lists the names that matched no direct dependency of any project.
func (h *Hold) unused() []string {
	var out []string
	for k, n := range h.exclude {
		if !h.used[k] {
			out = append(out, n+": no direct dependency of that name; --exclude has no effect")
		}
	}
	for k, n := range h.names {
		if !h.used[k] {
			out = append(out, n+": no direct dependency of that name; --target has no effect")
		}
	}
	sort.Strings(out)
	return out
}

// CheckTarget says whether a dependency at current may be updated to target: a stable version, not
// older than current (a dependency is never pinned back), in current's compatibility line unless
// allowMajor. The reason is empty when it may; same reports that it is at target already.
func CheckTarget(current, target string, allowMajor bool) (reason string, same bool) {
	cur, t := parseVersion(current), parseVersion(target)
	switch {
	case !t.ok:
		return fmt.Sprintf("target %q is not a version", target), false
	case t.pre != "":
		return fmt.Sprintf("target %s is a pre-release", target), false
	case !cur.ok:
		return fmt.Sprintf("the current version %q is unknown, so target %s cannot be checked", current, target), false
	case t.less(cur):
		return fmt.Sprintf("target %s is older than the current version %s: a dependency is never pinned back", target, current), false
	case !cur.less(t):
		return "", true
	case !allowMajor && !sameLine(cur, t):
		return fmt.Sprintf("target %s is a major update, which the project does not allow", target), false
	}
	return "", false
}

// restore puts the files of a failed directory back, so a half-written manifest is never reported.
func restore(root string, files map[string][]byte) {
	for p, b := range files {
		_ = os.WriteFile(filepath.Join(root, filepath.FromSlash(p)), b, 0o644) //nolint:gosec // restores a file the update read
	}
}

func label(dir string) string {
	if dir == "" {
		return "(root)"
	}
	return dir
}

// safeDir accepts "" (the root) and clean relative paths that stay inside the repository.
func safeDir(dir string) bool {
	if dir == "" {
		return true
	}
	return filepath.IsLocal(dir) && filepath.ToSlash(filepath.Clean(dir)) == dir
}

// safeName rejects package names a package manager could read as an option.
func safeName(name string) bool {
	return name != "" && !strings.HasPrefix(name, "-") && !strings.ContainsAny(name, " \t\n")
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// --- versions -------------------------------------------------------------------------------------

var semverRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

// version is a parsed x.y.z version; pre is the pre-release part (build metadata does not count).
type version struct {
	major, minor, patch int
	pre                 string
	ok                  bool
}

func parseVersion(s string) version {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return version{}
	}
	n := func(x string) int { v, _ := strconv.Atoi(x); return v }
	return version{major: n(m[1]), minor: n(m[2]), patch: n(m[3]), pre: m[4], ok: true}
}

// less compares versions; a pre-release sorts before its release.
func (a version) less(b version) bool {
	if a.major != b.major {
		return a.major < b.major
	}
	if a.minor != b.minor {
		return a.minor < b.minor
	}
	if a.patch != b.patch {
		return a.patch < b.patch
	}
	return a.pre != "" && b.pre == ""
}

// UpdateType is major, minor or patch for an update from a to b ("other" if unknown).
func UpdateType(from, to string) string {
	a, b := parseVersion(from), parseVersion(to)
	switch {
	case !a.ok || !b.ok:
		return "other"
	case a.major != b.major:
		return "major"
	case a.minor != b.minor:
		return "minor"
	case a.patch != b.patch:
		return "patch"
	}
	return "other"
}

// sameLine reports whether b stays in a's compatibility line: same major, and for 0.x the same minor.
func sameLine(a, b version) bool {
	if a.major != b.major {
		return false
	}
	return a.major != 0 || a.minor == b.minor
}

// UnderCeiling keeps the versions under the exclusive ceiling below: compared numerically, missing
// parts count as 0 (below 7 keeps 6.9.9, not 7.0.0); a pre-release counts by its numbers.
func UnderCeiling(versions []string, below string) []string {
	ceiling := numbers(below)
	if len(ceiling) == 0 {
		return nil
	}
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		if n := numbers(v); len(n) > 0 && comparePadded(n, ceiling) < 0 {
			out = append(out, v)
		}
	}
	return out
}

// BelowCeiling reports whether version is under the exclusive ceiling below (see UnderCeiling).
func BelowCeiling(version, below string) bool {
	return len(UnderCeiling([]string{version}, below)) == 1
}

var numbersRe = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)

// numbers are the leading dot-separated numbers of a version (nil: none).
func numbers(v string) []int {
	m := numbersRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return nil
	}
	parts := strings.Split(m[1], ".")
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

// comparePadded orders number lists with missing parts counting as 0.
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

// Newest returns the newest stable version of candidates above current; without allowMajor it stays
// in current's compatibility line. Empty if there is none.
func Newest(current string, candidates []string, allowMajor bool) string {
	cur := parseVersion(current)
	if !cur.ok {
		return ""
	}
	best, bestV := "", cur
	for _, c := range candidates {
		v := parseVersion(c)
		if !v.ok || v.pre != "" || !bestV.less(v) {
			continue
		}
		if !allowMajor && !sameLine(cur, v) {
			continue
		}
		best, bestV = c, v
	}
	return best
}
