package outdated

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultCooldown is how old a release must be before it is proposed: fresh releases are where
// hijacked packages show up first.
const DefaultCooldown = 72 * time.Hour

// Lookup limits.
const (
	// MaxResponseSize is the largest index answer that is read (npm's biggest package documents
	// are a few MB).
	MaxResponseSize = 20 << 20
	// GoInfoTries is how many of a Go module's newest candidates have their date read.
	GoInfoTries = 5
	// concurrency is how many lookups run at once.
	concurrency = 8
)

// DefaultBaseURLs are the public package indexes.
var DefaultBaseURLs = map[string]string{
	NPM:  "https://registry.npmjs.org",
	PyPI: "https://pypi.org",
	Go:   "https://proxy.golang.org",
}

var (
	stable     = regexp.MustCompile(`^v?\d+(?:\.\d+)*$`)
	pypiStable = regexp.MustCompile(`^\d+(?:\.\d+)*(?:\.post\d+)?$`)
)

// Package is one outdated dependency, an item of the body of POST /api/v1/ci/dependencies.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Manifest  string `json:"manifest"`
}

// Client asks the package indexes for newer releases.
type Client struct {
	// HTTP is the client of the lookups; nil uses one with a 10 s timeout that follows no redirects.
	HTTP *http.Client
	// UserAgent is sent with every request.
	UserAgent string
	// Cooldown is the minimum age of a proposed release (0: DefaultCooldown).
	Cooldown time.Duration
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// BaseURLs overrides DefaultBaseURLs per ecosystem.
	BaseURLs map[string]string
	// Ecosystems limits the lookups to these ecosystems; nil looks up all.
	Ecosystems map[string]bool
	// Holds are the repository's active dependency holds (GET /api/v1/ci/config dependency_holds).
	Holds []Hold
}

// Hold is an active dependency hold: the package is held back entirely (Below "") or below that
// version (exclusive; compared numerically, missing parts count as 0, so "7" holds 7.0.0).
type Hold struct {
	Ecosystem string
	Name      string
	Below     string
}

// HoldKey is the key a hold and a dependency are matched by: the ecosystem and the name, a pypi
// name normalized (PEP 503).
func HoldKey(ecosystem, name string) string {
	if ecosystem == PyPI {
		name = normalizePyPI(name)
	}
	return ecosystem + "\x00" + name
}

// Below reports whether version is under the exclusive ceiling below (numerically, missing parts
// count as 0). A version or ceiling without numbers is never under it.
func Below(version, below string) bool {
	v, b := VersionKey(version), VersionKey(below)
	if len(v) == 0 || len(b) == 0 {
		return false
	}
	return comparePadded(v, b) < 0
}

// newer is a newer release: its version and when it was published.
type newer struct {
	version   string
	published time.Time
}

// found is what a lookup found: the newest release past the cooldown (nil: none) and, for a package
// held below a version, the newest one under that ceiling.
type found struct {
	newest, under *newer
}

// errNotFound is an index's 404: a private or removed package, not a failure worth a warning.
var errNotFound = errors.New("not found")

// Check looks every dependency up (each ecosystem/name once) and returns the outdated ones and the
// held ones, each sorted by ecosystem, manifest and name. A lookup that fails counts as up to date;
// each ecosystem with failures yields one warning.
//
// A package with a hold (Holds) is never outdated past it: held entirely, it is held when a newer
// release exists; held below a version, the newest release under the ceiling makes it outdated, and
// a newer release at or above the ceiling also makes it held (Latest: the newest release). So one
// package can be in both lists.
func (c *Client) Check(ctx context.Context, deps []Dependency) (outdated, held []Package, warns []string) {
	type key struct{ eco, name, current string }
	type result struct {
		f   found
		err error
	}
	holds := make(map[string]Hold, len(c.Holds))
	for _, h := range c.Holds {
		holds[HoldKey(h.Ecosystem, h.Name)] = h
	}
	keys := map[key]bool{}
	for _, d := range deps {
		if d.Name == "" || d.Current == "" || (c.Ecosystems != nil && !c.Ecosystems[d.Ecosystem]) {
			continue
		}
		if _, ok := DefaultBaseURLs[d.Ecosystem]; !ok {
			continue
		}
		keys[key{d.Ecosystem, d.Name, d.Current}] = true
	}
	httpc := c.client()
	results := make(map[key]result, len(keys))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)
	for k := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				mu.Lock()
				results[k] = result{err: ctx.Err()}
				mu.Unlock()
				return
			}
			defer func() { <-sem }()
			f, err := c.newer(ctx, httpc, k.eco, k.name, k.current, holds[HoldKey(k.eco, k.name)].Below)
			mu.Lock()
			results[k] = result{f, err}
			mu.Unlock()
		}()
	}
	wg.Wait()

	for _, d := range deps {
		r, ok := results[key{d.Ecosystem, d.Name, d.Current}]
		if !ok || r.err != nil {
			continue
		}
		pkg := func(n *newer) Package {
			return Package{Ecosystem: d.Ecosystem, Name: d.Name, Current: d.Current, Latest: n.version, Manifest: d.Manifest}
		}
		h, isHeld := holds[HoldKey(d.Ecosystem, d.Name)]
		switch {
		case !isHeld:
			if r.f.newest != nil {
				outdated = append(outdated, pkg(r.f.newest))
			}
		case h.Below == "":
			if r.f.newest != nil {
				held = append(held, pkg(r.f.newest))
			}
		default:
			if r.f.under != nil {
				outdated = append(outdated, pkg(r.f.under))
			}
			if r.f.newest != nil && !Below(r.f.newest.version, h.Below) {
				held = append(held, pkg(r.f.newest))
			}
		}
	}
	failed := map[string]int{}
	for k, r := range results {
		if r.err != nil && !errors.Is(r.err, errNotFound) {
			failed[k.eco]++
		}
	}
	sortPackages(outdated)
	sortPackages(held)
	for eco, n := range failed {
		warns = append(warns, fmt.Sprintf("%s: the package index %s could not be read for %d package(s); they count as up to date", eco, c.base(eco), n))
	}
	sort.Strings(warns)
	return outdated, held, warns
}

// sortPackages orders packages by ecosystem, manifest and name.
func sortPackages(pkgs []Package) {
	sort.Slice(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Manifest != b.Manifest {
			return a.Manifest < b.Manifest
		}
		return a.Name < b.Name
	})
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Client) base(eco string) string {
	if u := c.BaseURLs[eco]; u != "" {
		return strings.TrimRight(u, "/")
	}
	return DefaultBaseURLs[eco]
}

func (c *Client) cutoff() time.Time {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	cool := c.Cooldown
	if cool <= 0 {
		cool = DefaultCooldown
	}
	return now().Add(-cool)
}

// newer looks one package up: its newest release past the cooldown and, with below (a hold's
// exclusive ceiling, "" for none), the newest one under the ceiling.
func (c *Client) newer(ctx context.Context, httpc *http.Client, eco, name, current, below string) (found, error) {
	base := c.base(eco)
	var releases map[string]time.Time
	latest := ""
	switch eco {
	case NPM:
		var doc any
		if err := c.getJSON(ctx, httpc, base+"/"+url.PathEscape(name), &doc); err != nil {
			return found{}, err
		}
		releases, latest = npmReleases(doc)
	case PyPI:
		var doc any
		if err := c.getJSON(ctx, httpc, base+"/pypi/"+url.PathEscape(name)+"/json", &doc); err != nil {
			return found{}, err
		}
		releases = pypiReleases(doc)
	case Go:
		return c.goNewer(ctx, httpc, base, name, current, below)
	default:
		return found{}, fmt.Errorf("unknown ecosystem %q", eco)
	}
	f := found{newest: pick(current, releases, c.cutoff(), latest, "")}
	if below != "" {
		f.under = pick(current, releases, c.cutoff(), latest, below)
	}
	return f, nil
}

func (c *Client) get(ctx context.Context, httpc *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxResponseSize {
		return nil, fmt.Errorf("answer larger than %d MB", MaxResponseSize>>20)
	}
	return b, nil
}

func (c *Client) getJSON(ctx context.Context, httpc *http.Client, u string, out any) error {
	b, err := c.get(ctx, httpc, u)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("decode %s: %w", u, err)
	}
	return nil
}

// goNewer reads a module's versions from the module proxy and the date of its newest candidates on
// the current major version (a new major version is a new module path); with below also the newest
// candidate under that ceiling.
func (c *Client) goNewer(ctx context.Context, httpc *http.Client, base, module, current, below string) (found, error) {
	prefix := base + "/" + goEscapePath(module) + "/@v"
	b, err := c.get(ctx, httpc, prefix+"/list")
	if err != nil {
		return found{}, err
	}
	nowKey := VersionKey(current)
	if len(nowKey) == 0 {
		return found{}, nil
	}
	seen := map[string]bool{}
	var candidates []string
	for _, line := range strings.Split(string(b), "\n") {
		v := strings.TrimSpace(line)
		if v == "" || seen[v] || !stable.MatchString(v) || !strings.HasPrefix(v, "v") {
			continue
		}
		k := VersionKey(v)
		if len(k) == 0 || k[0] != nowKey[0] || compareKeys(k, nowKey) <= 0 {
			continue
		}
		seen[v] = true
		candidates = append(candidates, v)
	}
	sort.Slice(candidates, func(i, j int) bool { return compareKeys(VersionKey(candidates[i]), VersionKey(candidates[j])) > 0 })
	cutoff := c.cutoff()
	// dates caches the publication times read (zero: unknown), so a version is asked for once.
	dates := map[string]time.Time{}
	// first returns the newest of list (sorted, newest first) published before the cutoff, trying
	// at most GoInfoTries of them.
	first := func(list []string) (*newer, error) {
		if len(list) > GoInfoTries {
			list = list[:GoInfoTries]
		}
		for _, v := range list {
			t, seen := dates[v]
			if !seen {
				var info struct {
					Time string `json:"Time"`
				}
				if err := c.getJSON(ctx, httpc, prefix+"/"+url.PathEscape(v)+".info", &info); err != nil && !errors.Is(err, errNotFound) {
					return nil, err
				}
				t, _ = parseTime(info.Time)
				dates[v] = t
			}
			if !t.IsZero() && !t.After(cutoff) {
				return &newer{version: v, published: t}, nil
			}
		}
		return nil, nil
	}
	var f found
	if f.newest, err = first(candidates); err != nil {
		return found{}, err
	}
	if below != "" {
		var under []string
		for _, v := range candidates {
			if Below(v, below) {
				under = append(under, v)
			}
		}
		if f.under, err = first(under); err != nil {
			return found{}, err
		}
	}
	return f, nil
}

// pick returns the newest of releases newer than current, published on or before cutoff, not newer
// than ceiling (inclusive: npm's latest dist-tag; "" for none) and under below (exclusive: a hold's
// ceiling, see Below; "" for none), or nil.
func pick(current string, releases map[string]time.Time, cutoff time.Time, ceiling, below string) *newer {
	nowKey := VersionKey(current)
	var top []int
	if ceiling != "" {
		top = VersionKey(ceiling)
	}
	var best *newer
	var bestKey []int
	for version, published := range releases {
		k := VersionKey(version)
		if len(k) == 0 || compareKeys(k, nowKey) <= 0 || published.After(cutoff) {
			continue
		}
		if top != nil && compareKeys(k, top) > 0 {
			continue
		}
		if below != "" && !Below(version, below) {
			continue
		}
		if best == nil || compareKeys(k, bestKey) > 0 || (compareKeys(k, bestKey) == 0 && version < best.version) {
			best, bestKey = &newer{version: version, published: published}, k
		}
	}
	return best
}

// npmReleases reads the stable versions with their publication time and the latest dist-tag of an
// npm package document.
func npmReleases(doc any) (map[string]time.Time, string) {
	m, ok := doc.(map[string]any)
	if !ok {
		return nil, ""
	}
	out := map[string]time.Time{}
	times, _ := m["time"].(map[string]any)
	for version, value := range times {
		s, ok := value.(string)
		if !ok || !stable.MatchString(version) {
			continue
		}
		if t, ok := parseTime(s); ok {
			out[version] = t
		}
	}
	tags, _ := m["dist-tags"].(map[string]any)
	latest, _ := tags["latest"].(string)
	return out, latest
}

// pypiReleases reads the stable, not yanked versions of a PyPI JSON document with the time of each
// one's oldest upload.
func pypiReleases(doc any) map[string]time.Time {
	m, ok := doc.(map[string]any)
	if !ok {
		return nil
	}
	releases, _ := m["releases"].(map[string]any)
	out := map[string]time.Time{}
	for version, files := range releases {
		list, ok := files.([]any)
		if !ok || !pypiStable.MatchString(version) {
			continue
		}
		var oldest time.Time
		for _, f := range list {
			file, ok := f.(map[string]any)
			if !ok {
				continue
			}
			if y, _ := file["yanked"].(bool); y {
				continue
			}
			s, _ := file["upload_time_iso_8601"].(string)
			if s == "" {
				s, _ = file["upload_time"].(string)
			}
			t, ok := parseTime(s)
			if !ok {
				continue
			}
			if oldest.IsZero() || t.Before(oldest) {
				oldest = t
			}
		}
		if !oldest.IsZero() {
			out[version] = oldest
		}
	}
	return out
}

// parseTime reads an index's timestamp (RFC 3339, or without a zone meaning UTC).
func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// GoEscape is the module proxy's case encoding of a module path: an upper-case letter becomes "!"
// and its lower case.
func GoEscape(module string) string {
	var b strings.Builder
	for _, r := range module {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// goEscapePath is GoEscape with every path segment percent-encoded; the "!" of the case encoding
// stays as it is.
func goEscapePath(module string) string {
	parts := strings.Split(GoEscape(module), "/")
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(url.PathEscape(p), "%21", "!")
	}
	return strings.Join(parts, "/")
}
