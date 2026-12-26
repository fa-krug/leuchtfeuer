package baseimage

import (
	"regexp"
	"strconv"
	"strings"
)

// tagPattern is a version tag: an optional v, numbers separated by dots, and an optional variant
// after a dash (3.12.7-slim, 22.11.0-alpine3.20, v1.4.2). 3.13.0rc1 is not one.
var tagPattern = regexp.MustCompile(`^(v?)(\d+(?:\.\d+)*)(-[A-Za-z0-9][A-Za-z0-9._-]*)?$`)

// prerelease marks a variant that is a pre-release (3.14.0-rc1, 2.0.0-beta.1-alpine).
var prerelease = regexp.MustCompile(`(?i)(^|[-._])(alpha|beta|rc|pre|preview|dev|snapshot|nightly|canary|edge)(\d|[-._]|$)`)

// MinPrecision is the fewest version numbers a tag needs to be checked: patch-style tags
// (3.12.7). A tag with fewer (24-alpine, 3.12-slim, 22.04) follows its line by itself or would
// need a new major or minor version, so it is left alone.
const MinPrecision = 3

// tagVersion is a parsed version tag.
type tagVersion struct {
	prefix  string // "" or "v"
	numbers []int
	variant string // "" or "-slim", "-alpine3.20" …
}

// parseTag reads a version tag; ok is false for other tags (latest, bookworm, 3.13.0rc1).
func parseTag(tag string) (tagVersion, bool) {
	m := tagPattern.FindStringSubmatch(tag)
	if m == nil {
		return tagVersion{}, false
	}
	parts := strings.Split(m[2], ".")
	nums := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || len(p) > 9 {
			return tagVersion{}, false
		}
		nums = append(nums, n)
	}
	return tagVersion{prefix: m[1], numbers: nums, variant: m[3]}, true
}

// Checked reports whether a tag is one the check looks for updates of: a patch-style version tag
// (at least MinPrecision numbers) that is not a pre-release.
func Checked(tag string) bool {
	v, ok := parseTag(tag)
	return ok && len(v.numbers) >= MinPrecision && !prerelease.MatchString(v.variant)
}

// sameLine reports whether candidate is a tag of current's line: the same prefix, the same number
// of version numbers, the same major and minor version and the same variant.
func sameLine(current, candidate tagVersion) bool {
	if candidate.prefix != current.prefix || candidate.variant != current.variant ||
		len(candidate.numbers) != len(current.numbers) {
		return false
	}
	return candidate.numbers[0] == current.numbers[0] && candidate.numbers[1] == current.numbers[1]
}

// compareNumbers compares two version number lists of the same length.
func compareNumbers(a, b []int) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return len(a) - len(b)
}

// Newer returns the newest tag of tags on current's line that is newer than current (see
// sameLine), or "" when there is none or current is not checked. With below (a hold's exclusive
// ceiling, "" for none) only tags under it count.
func Newer(current string, tags []string, below string) string {
	if !Checked(current) {
		return ""
	}
	cur, _ := parseTag(current)
	var ceiling []int
	if below != "" {
		if b, ok := parseTag(below); ok {
			ceiling = b.numbers
		} else {
			return ""
		}
	}
	best := ""
	var bestNums []int
	for _, t := range tags {
		v, ok := parseTag(t)
		if !ok || !sameLine(cur, v) || compareNumbers(v.numbers, cur.numbers) <= 0 {
			continue
		}
		if ceiling != nil && comparePadded(v.numbers, ceiling) >= 0 {
			continue
		}
		c := compareNumbers(v.numbers, bestNums)
		if best == "" || c > 0 || (c == 0 && t < best) {
			best, bestNums = t, v.numbers
		}
	}
	return best
}

// comparePadded compares version numbers, missing parts counting as 0 (7 is 7.0.0).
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
