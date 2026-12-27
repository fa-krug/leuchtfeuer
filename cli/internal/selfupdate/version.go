// Package selfupdate replaces the running CLI with the build its Leuchtfeuer server serves
// (/api/v1/downloads/cli/<os>/<arch>, checked against /api/v1/downloads/cli/SHA256SUMS), and
// compares versions to tell whether the server runs a newer one. The server and the CLI it serves
// come from the same image, so the server's build (GET /api/health) is the one to have.
package selfupdate

import (
	"regexp"
	"strconv"
	"strings"
)

// DevVersion is the version of a CLI built without a release version (go build).
const DevVersion = "0.0.0-dev"

// Build identifies a build of the CLI or the server.
type Build struct {
	// Version is a release (0.5.0) or a name that stays the same from build to build (main).
	Version string
	// Revision is the Git commit it was built from ("" when unknown).
	Revision string
}

var (
	commitID = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	// localVersion is what git describe names a build of a working tree (make cli-build): a commit,
	// commits after a tag, or uncommitted changes.
	localVersion = regexp.MustCompile(`^[0-9a-f]{7,40}$|-\d+-g[0-9a-f]{7,40}$|-dirty$`)
)

// IsLocal reports whether v is the version of a build somebody made from their working tree.
func IsLocal(v string) bool {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	return v == "" || v == DevVersion || localVersion.MatchString(v)
}

// Short is the abbreviated revision, "" when it is unknown.
func (b Build) Short() string {
	r := b.commit()
	return r[:min(len(r), 12)]
}

// commit is the revision when it is a commit id, else "" (a server built without one says "unknown").
func (b Build) commit() string {
	r := strings.ToLower(strings.TrimSpace(b.Revision))
	if !commitID.MatchString(r) {
		return ""
	}
	return r
}

// SameRevision reports whether both were built from one commit; known is false when either is unknown.
func SameRevision(a, b Build) (same, known bool) {
	x, y := a.commit(), b.commit()
	if x == "" || y == "" {
		return false, false
	}
	return strings.HasPrefix(x, y) || strings.HasPrefix(y, x), true
}

// Behind reports whether the CLI should be replaced by the build its server serves. Two releases
// compare by version. Any other version is only a name (a server that follows a branch reports
// "main" for every build), so there the commits decide: the server's is the one to have. A local
// build is never behind: only update --force replaces it.
func Behind(cli, server Build) bool {
	if IsLocal(cli.Version) {
		return false
	}
	if IsRelease(cli.Version) && IsRelease(server.Version) {
		return Newer(cli.Version, server.Version)
	}
	same, known := SameRevision(cli, server)
	return known && !same
}

type semver struct {
	core [3]int
	pre  []string
}

// parse reads a semantic version: MAJOR.MINOR.PATCH with an optional leading "v", pre-release
// (-rc.1) and build metadata (+meta, ignored).
func parse(v string) (semver, bool) {
	var s semver
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		if i == len(v)-1 {
			return s, false
		}
		s.pre = strings.Split(v[i+1:], ".")
		for _, p := range s.pre {
			if p == "" {
				return s, false
			}
		}
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || (len(p) > 1 && p[0] == '0') {
			return s, false
		}
		s.core[i] = n
	}
	return s, true
}

// Compare compares two semantic versions: -1 when a is older than b, 0 when equal, 1 when newer.
// ok is false when either is no semantic version (e.g. "main").
func Compare(a, b string) (cmp int, ok bool) {
	x, okA := parse(a)
	y, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range x.core {
		if c := compareInt(x.core[i], y.core[i]); c != 0 {
			return c, true
		}
	}
	return comparePre(x.pre, y.pre), true
}

// IsRelease reports whether v is a semantic version other than the development build.
func IsRelease(v string) bool {
	_, ok := parse(v)
	return ok && strings.TrimPrefix(strings.TrimSpace(v), "v") != DevVersion
}

// Newer reports whether latest is a newer release than current; false when either is no release.
func Newer(current, latest string) bool {
	if !IsRelease(current) || !IsRelease(latest) {
		return false
	}
	c, ok := Compare(current, latest)
	return ok && c < 0
}

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// comparePre orders pre-releases as semantic versioning does: none is newer than any; numeric
// identifiers compare as numbers and before alphanumeric ones; a longer list wins a tie.
func comparePre(a, b []string) int {
	switch {
	case len(a) == 0 && len(b) == 0:
		return 0
	case len(a) == 0:
		return 1
	case len(b) == 0:
		return -1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		na, errA := strconv.Atoi(a[i])
		nb, errB := strconv.Atoi(b[i])
		switch {
		case errA == nil && errB == nil:
			if c := compareInt(na, nb); c != 0 {
				return c
			}
		case errA == nil:
			return -1
		case errB == nil:
			return 1
		default:
			if c := strings.Compare(a[i], b[i]); c != 0 {
				return c
			}
		}
	}
	return compareInt(len(a), len(b))
}
