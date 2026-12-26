// Package baseimage finds the base images of a repository's Dockerfiles and asks their registries
// for newer tags of the same line (the daily check's base-image updates).
package baseimage

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Limits of the Dockerfile search.
const (
	// MaxDockerfiles is the most Dockerfiles that are read.
	MaxDockerfiles = 200
	// MaxDockerfileSize is the largest Dockerfile that is read.
	MaxDockerfileSize = 1 << 20
)

// skipDirs are never searched (vendored or generated code); directories whose name starts with a
// dot are skipped as well.
var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "dist": true, "build": true, "third_party": true,
	"venv": true, "__pycache__": true,
}

// Ref is a base image of a FROM line: the image as written (without tag or digest) and its tag.
type Ref struct {
	// Image is the reference as written, without tag and digest (python, ghcr.io/owner/app).
	Image string
	// Tag is the tag the line pins.
	Tag string
	// Dockerfile is the file's path relative to the repository root, with forward slashes.
	Dockerfile string
	// Line is the line the FROM instruction starts on.
	Line int
}

// IsDockerfile reports whether a file name is a Dockerfile: Dockerfile, <name>.Dockerfile or
// Dockerfile.<name>.
func IsDockerfile(name string) bool {
	return name == "Dockerfile" || strings.HasSuffix(name, ".Dockerfile") || strings.HasPrefix(name, "Dockerfile.")
}

// Find reads the base images of every Dockerfile below root, sorted by Dockerfile and line; the
// same image and tag in one Dockerfile counts once. Warnings name what was left out.
func Find(root string) ([]Ref, []string, error) {
	var files []string
	var warns []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			return nil // an unreadable directory is skipped
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (strings.HasPrefix(name, ".") || skipDirs[name]) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !IsDockerfile(d.Name()) {
			return nil
		}
		if len(files) >= MaxDockerfiles {
			return fs.SkipAll
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("search Dockerfiles: %w", err)
	}
	if len(files) >= MaxDockerfiles {
		warns = append(warns, fmt.Sprintf("only the first %d Dockerfiles were read", MaxDockerfiles))
	}
	refs := []Ref{}
	for _, path := range files {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		b, err := readSmall(path)
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s: %v", rel, err))
			continue
		}
		seen := map[string]bool{}
		for _, r := range Parse(b) {
			key := r.Image + ":" + r.Tag
			if seen[key] {
				continue
			}
			seen[key] = true
			r.Dockerfile = rel
			refs = append(refs, r)
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Dockerfile != refs[j].Dockerfile {
			return refs[i].Dockerfile < refs[j].Dockerfile
		}
		return refs[i].Line < refs[j].Line
	})
	return refs, warns, nil
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxDockerfileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDockerfileSize {
		return nil, fmt.Errorf("larger than %d kB", MaxDockerfileSize>>10)
	}
	return b, nil
}

// instruction is a Dockerfile instruction with its continuation lines joined.
type instruction struct {
	text string
	line int
}

// instructions joins continuation lines (the escape character at the end of a line, `\` or the
// one of an `# escape=` directive) and drops comments and empty lines.
func instructions(b []byte) []instruction {
	escape := byte('\\')
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), MaxDockerfileSize)
	var out []instruction
	var cur strings.Builder
	start, n := 0, 0
	directives := true
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if directives {
			if d, ok := strings.CutPrefix(trimmed, "#"); ok {
				key, value, found := strings.Cut(strings.TrimSpace(d), "=")
				if found && strings.EqualFold(strings.TrimSpace(key), "escape") {
					if v := strings.TrimSpace(value); len(v) == 1 && (v == "`" || v == "\\") {
						escape = v[0]
					}
				}
				continue
			}
			directives = false
		}
		if strings.HasPrefix(trimmed, "#") || (trimmed == "" && cur.Len() == 0) {
			continue
		}
		if cur.Len() == 0 {
			start = n
		}
		if strings.HasSuffix(trimmed, string(escape)) {
			cur.WriteString(strings.TrimSuffix(trimmed, string(escape)))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(trimmed)
		out = append(out, instruction{text: cur.String(), line: start})
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, instruction{text: cur.String(), line: start})
	}
	return out
}

// Parse reads the base images of a Dockerfile's FROM lines. Left out: scratch, references to an
// earlier stage, references built from build arguments ($VAR), references without a tag (pinned
// by digest only, or the implicit latest) and tags that are not versions.
func Parse(b []byte) []Ref {
	stages := map[string]bool{}
	refs := []Ref{}
	for _, ins := range instructions(b) {
		fields := strings.Fields(ins.text)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		args := fields[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			args = args[1:] // --platform=…
		}
		if len(args) == 0 {
			continue
		}
		image := args[0]
		if r, ok := parseRef(image, stages); ok {
			r.Line = ins.line
			refs = append(refs, r)
		}
		// an alias counts from the next FROM on
		if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
			stages[strings.ToLower(args[2])] = true
		}
	}
	return refs
}

// parseRef splits an image reference into image and tag; ok is false for what is left out.
func parseRef(image string, stages map[string]bool) (Ref, bool) {
	if image == "" || strings.Contains(image, "$") || strings.EqualFold(image, "scratch") || stages[strings.ToLower(image)] {
		return Ref{}, false
	}
	name, _, _ := strings.Cut(image, "@") // a digest next to a tag: the tag is checked
	slash := strings.LastIndex(name, "/")
	colon := strings.LastIndex(name, ":")
	if colon <= slash {
		return Ref{}, false // no tag: pinned by digest only, or latest
	}
	tag := name[colon+1:]
	name = name[:colon]
	if name == "" || tag == "" {
		return Ref{}, false
	}
	if _, ok := parseTag(tag); !ok {
		return Ref{}, false
	}
	return Ref{Image: name, Tag: tag}, true
}
