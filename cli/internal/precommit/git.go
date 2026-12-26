// Package precommit runs the catalog's pre-commit bundle on the staged changes of a Git
// repository and manages the Git hook that calls it (`leuchtfeuer precommit`,
// `leuchtfeuer hook install|uninstall`).
//
// Only findings on changed lines count, like the quality gate only judges new findings: a commit
// is never blocked by problems that were already in the file. Gitleaks is the exception, it
// scans exactly the staged diff, so every secret it finds would be committed.
package precommit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
)

// gitTimeout bounds every Git call; a hook must never hang a commit.
const gitTimeout = time.Minute

// ErrNotGitRepo means a directory is outside every Git work tree.
var ErrNotGitRepo = errors.New("not inside a git repository")

// Repo is a Git work tree.
type Repo struct {
	// Root is the absolute top-level directory of the work tree.
	Root string
}

// Open returns the work tree that contains dir.
func Open(ctx context.Context, dir string) (*Repo, error) {
	out, err := git(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not a git repository") {
			return nil, fmt.Errorf("%s: %w (run it in a clone, or pass -C <dir>)", dir, ErrNotGitRepo)
		}
		return nil, fmt.Errorf("%s is not inside a Git work tree: %w", dir, err)
	}
	root := strings.TrimSpace(string(out))
	if root == "" {
		return nil, errors.New("git rev-parse --show-toplevel returned nothing (bare repository?)")
	}
	return &Repo{Root: filepath.Clean(root)}, nil
}

// git runs git in dir and returns stdout unchanged.
func git(ctx context.Context, dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// splitZ splits NUL-separated Git output into sorted, non-empty paths.
func splitZ(b []byte) []string {
	var out []string
	for _, p := range strings.Split(string(b), "\x00") {
		if p != "" {
			out = append(out, filepath.ToSlash(p))
		}
	}
	sort.Strings(out)
	return out
}

// StagedFiles returns the files the next commit adds, copies, modifies or renames, relative to
// the root. Deleted files are left out: there is nothing left to check.
func (r *Repo) StagedFiles(ctx context.Context) ([]string, error) {
	out, err := git(ctx, r.Root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "--no-renames", "-z")
	if err != nil {
		return nil, err
	}
	return splitZ(out), nil
}

// PartiallyStaged returns the files of staged that also have unstaged changes. Scanners read the
// work tree, so for these files they see more than the commit will contain.
func (r *Repo) PartiallyStaged(ctx context.Context, staged []string) ([]string, error) {
	out, err := git(ctx, r.Root, "diff", "--name-only", "--no-renames", "-z")
	if err != nil {
		return nil, err
	}
	unstaged := map[string]bool{}
	for _, f := range splitZ(out) {
		unstaged[f] = true
	}
	var both []string
	for _, f := range staged {
		if unstaged[f] {
			both = append(both, f)
		}
	}
	return both, nil
}

// ChangedLines returns the added or modified line ranges per file of the work tree compared with
// HEAD (with the empty tree before the first commit). The line numbers match what scanners report
// for the work-tree files; for fully staged files they are exactly the staged lines.
func (r *Repo) ChangedLines(ctx context.Context) (map[string][][2]int, error) {
	base := "HEAD"
	if _, err := git(ctx, r.Root, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err != nil {
		out, err := git(ctx, r.Root, "hash-object", "-t", "tree", "/dev/null")
		if err != nil {
			return nil, err
		}
		base = strings.TrimSpace(string(out))
	}
	return ci.Git{Dir: r.Root}.ChangedLines(ctx, base)
}

// OnChangedLines reports whether the lines start..end overlap one of the ranges.
func OnChangedLines(start, end int, ranges [][2]int) bool {
	if start <= 0 {
		return false
	}
	if end < start {
		end = start
	}
	for _, rg := range ranges {
		if start <= rg[1] && end >= rg[0] {
			return true
		}
	}
	return false
}
