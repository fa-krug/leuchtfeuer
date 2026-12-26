package precommit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Hook file names and markers.
const (
	HookName = "pre-commit"
	// BackupSuffix names the backup of a foreign hook that `hook install --force` replaced. The
	// Leuchtfeuer hook runs the backup after its own check; uninstall restores it.
	BackupSuffix = ".leuchtfeuer-backup"
	// marker identifies a hook written by this package.
	marker = "# leuchtfeuer-hook v1"
)

// ErrForeignHook means another pre-commit hook exists and --force was not given.
var ErrForeignHook = errors.New("another pre-commit hook is installed")

// ErrHooksPath means core.hooksPath points somewhere a hook manager probably owns.
var ErrHooksPath = errors.New("core.hooksPath is set")

// HooksDir returns the absolute hooks directory (core.hooksPath or <git-dir>/hooks) and whether it
// comes from core.hooksPath.
func (r *Repo) HooksDir(ctx context.Context) (dir string, custom bool, err error) {
	out, err := git(ctx, r.Root, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", false, err
	}
	dir = strings.TrimSpace(string(out))
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(r.Root, dir)
	}
	// `git config` exits 1 when the key is unset.
	cfg, _ := git(ctx, r.Root, "config", "--get", "core.hooksPath")
	return filepath.Clean(dir), strings.TrimSpace(string(cfg)) != "", nil
}

// Script renders the hook. bin is the absolute path of the CLI at install time; the hook falls back
// to `leuchtfeuer` or `lfr` on PATH when the binary moved. A missing CLI blocks the commit (with
// a hint), because a security check that silently passes is worse than one that is skipped on
// purpose with --no-verify.
func Script(bin, cliVersion string) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString(marker + ": installed by `leuchtfeuer hook install` (CLI " + cliVersion + ").\n")
	b.WriteString("# Runs the Leuchtfeuer pre-commit bundle on the staged changes; nothing is uploaded.\n")
	b.WriteString("# Skip once: git commit --no-verify. Remove: leuchtfeuer hook uninstall.\n")
	b.WriteString("lf=" + shellQuote(bin) + "\n")
	b.WriteString(`[ -x "$lf" ] || lf=$(command -v leuchtfeuer || command -v lfr) || {` + "\n")
	b.WriteString(`	echo "leuchtfeuer: CLI not found; install it from your Leuchtfeuer server or skip the check once with: git commit --no-verify" >&2` + "\n")
	b.WriteString("\texit 1\n}\n")
	b.WriteString(`"$lf" precommit || exit $?` + "\n")
	b.WriteString(`backup="$(dirname "$0")/` + HookName + BackupSuffix + `"` + "\n")
	b.WriteString(`if [ -x "$backup" ]; then exec "$backup" "$@"; fi` + "\n")
	return b.String()
}

// shellQuote quotes s for POSIX sh.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// IsOurs reports whether the hook content was written by this package.
func IsOurs(content []byte) bool {
	return bytes.Contains(content, []byte(marker))
}

// InstallOptions configure Install.
type InstallOptions struct {
	// Bin is the absolute path of the CLI the hook calls.
	Bin string
	// Version is the CLI version written into the hook header.
	Version string
	// Force replaces a foreign hook (kept as <hook>.leuchtfeuer-backup and run after the check) and
	// accepts a core.hooksPath directory.
	Force bool
}

// InstallResult says what Install did.
type InstallResult struct {
	Path string
	// Backup is the path of the foreign hook that was moved aside ("" if none).
	Backup string
	// Updated is true when an existing Leuchtfeuer hook was rewritten.
	Updated bool
	// Committed is true when the hook runs the repository's committed .githooks/pre-commit.
	Committed bool
}

// Install writes the pre-commit hook. When the work tree has a committed Leuchtfeuer hook, the
// installed hook is the wrapper that runs it (so pulls update the check); otherwise it calls this
// CLI directly.
func (r *Repo) Install(ctx context.Context, o InstallOptions) (*InstallResult, error) {
	dir, custom, err := r.HooksDir(ctx)
	if err != nil {
		return nil, err
	}
	if custom && !o.Force {
		return nil, fmt.Errorf("%w (hooks live in %s, usually managed by a tool such as husky or lefthook): call `leuchtfeuer precommit` from that tool's pre-commit hook, or use --force to write the hook there", ErrHooksPath, dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	res := &InstallResult{Path: filepath.Join(dir, HookName)}
	existing, err := os.ReadFile(res.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case IsOurs(existing):
		res.Updated = true
	case !o.Force:
		hint := ""
		if _, statErr := os.Stat(filepath.Join(r.Root, ".pre-commit-config.yaml")); statErr == nil {
			hint = "; this repository uses the pre-commit framework: add the `leuchtfeuer` hook to .pre-commit-config.yaml instead"
		}
		return nil, fmt.Errorf("%w at %s; use --force to keep it as %s and run it after the Leuchtfeuer check%s", ErrForeignHook, res.Path, HookName+BackupSuffix, hint)
	default:
		res.Backup = res.Path + BackupSuffix
		if _, err := os.Lstat(res.Backup); err == nil {
			return nil, fmt.Errorf("%s already exists; move it away first", res.Backup)
		}
		if err := os.Rename(res.Path, res.Backup); err != nil {
			return nil, err
		}
	}
	// Write to a temp file and rename, so a commit running concurrently never sees half a hook.
	tmp, err := os.CreateTemp(dir, "."+HookName+"-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	content := Script(o.Bin, o.Version)
	if r.HasCommittedHook() {
		content, res.Committed = CommittedWrapper(), true
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Hooks must be executable; 0755 like the samples Git installs.
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), res.Path); err != nil {
		return nil, err
	}
	return res, nil
}

// UninstallResult says what Uninstall did.
type UninstallResult struct {
	Path string
	// Removed is false when no Leuchtfeuer hook was installed.
	Removed bool
	// Restored is the foreign hook moved back into place ("" if none).
	Restored string
}

// Uninstall removes the Leuchtfeuer hook and restores a backed-up foreign hook. A foreign hook is
// never touched.
func (r *Repo) Uninstall(ctx context.Context) (*UninstallResult, error) {
	dir, _, err := r.HooksDir(ctx)
	if err != nil {
		return nil, err
	}
	res := &UninstallResult{Path: filepath.Join(dir, HookName)}
	content, err := os.ReadFile(res.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return res, nil
	}
	if err != nil {
		return nil, err
	}
	if !IsOurs(content) {
		return nil, fmt.Errorf("%s was not installed by Leuchtfeuer; leaving it alone", res.Path)
	}
	if err := os.Remove(res.Path); err != nil {
		return nil, err
	}
	res.Removed = true
	backup := res.Path + BackupSuffix
	if _, err := os.Lstat(backup); err == nil {
		if err := os.Rename(backup, res.Path); err != nil {
			return nil, err
		}
		res.Restored = res.Path
	}
	return res, nil
}
