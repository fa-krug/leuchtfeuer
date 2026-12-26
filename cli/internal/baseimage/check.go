package baseimage

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/fa-krug/leuchtfeuer/cli/internal/outdated"
)

// Ecosystem is the ecosystem outdated base images are reported under.
const Ecosystem = "docker"

// MaxImages is the most distinct images whose tags are listed in one check.
const MaxImages = 50

// Result is what a check found.
type Result struct {
	// Outdated and Held are reported as POST /ci/dependencies packages and held packages
	// (ecosystem docker, name: the image as written, current and latest: tags, manifest: the
	// Dockerfile).
	Outdated, Held []outdated.Package
	// Checked is the number of FROM lines with a patch-style tag that were looked up.
	Checked int
	// Warnings name registries that could not be read and what was left out.
	Warnings []string
}

// Check looks the base images up (each image once) and returns those with a newer tag of their
// line (see Newer). A lookup that fails counts as up to date; each registry with failures yields
// one warning. Holds work as for packages: held entirely, a newer tag makes the image held;
// held below a version, the newest tag under it makes it outdated and a newer one at or above
// it held.
func (r *Registries) Check(ctx context.Context, refs []Ref, mirror string, holds []outdated.Hold) Result {
	res := Result{Outdated: []outdated.Package{}, Held: []outdated.Package{}}
	byKey := make(map[string]outdated.Hold, len(holds))
	for _, h := range holds {
		if h.Ecosystem == Ecosystem {
			byKey[outdated.HoldKey(Ecosystem, h.Name)] = h
		}
	}
	type lookup struct {
		tags []string
		err  error
	}
	looked := map[Location]*lookup{}
	failed := map[string]int{}
	skipped := 0
	for _, ref := range refs {
		if !Checked(ref.Tag) {
			continue
		}
		res.Checked++
		loc := Locate(ref.Image, mirror)
		l, ok := looked[loc]
		if !ok {
			if len(looked) >= MaxImages || ctx.Err() != nil {
				skipped++
				continue
			}
			tags, err := r.Tags(ctx, loc)
			l = &lookup{tags: tags, err: err}
			looked[loc] = l
			if err != nil && !errors.Is(err, errNotFound) {
				failed[loc.Host]++
			}
		}
		if l.err != nil {
			continue
		}
		pkg := func(latest string) outdated.Package {
			return outdated.Package{Ecosystem: Ecosystem, Name: ref.Image, Current: ref.Tag, Latest: latest, Manifest: ref.Dockerfile}
		}
		newest := Newer(ref.Tag, l.tags, "")
		h, held := byKey[outdated.HoldKey(Ecosystem, ref.Image)]
		switch {
		case !held:
			if newest != "" {
				res.Outdated = append(res.Outdated, pkg(newest))
			}
		case h.Below == "":
			if newest != "" {
				res.Held = append(res.Held, pkg(newest))
			}
		default:
			if under := Newer(ref.Tag, l.tags, h.Below); under != "" {
				res.Outdated = append(res.Outdated, pkg(under))
			}
			if newest != "" && !outdated.Below(newest, h.Below) {
				res.Held = append(res.Held, pkg(newest))
			}
		}
	}
	hosts := make([]string, 0, len(failed))
	for h := range failed {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		res.Warnings = append(res.Warnings, fmt.Sprintf("docker: the registry %s could not be read for %d image(s); they count as up to date", h, failed[h]))
	}
	if skipped > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("docker: %d base image(s) not looked up (at most %d images per check, or time ran out)", skipped, MaxImages))
	}
	return res
}
