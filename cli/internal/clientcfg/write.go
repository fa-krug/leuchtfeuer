package clientcfg

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// Change sets one key of the config file; an empty Value removes the key.
type Change struct {
	Key, Value string
}

// topLevelKey matches a top-level `key = …` line and captures the key.
var topLevelKey = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=`)

// tableHeader matches a `[table]` line: keys below it are no longer top level.
var tableHeader = regexp.MustCompile(`^\s*\[`)

// Update writes the changes into the config file at path and keeps every other line (other keys,
// comments, tables). A missing file is created with mode 0600 and a missing directory with 0700;
// the file is replaced atomically and always ends up with mode 0600. The result must still be
// valid TOML.
func Update(path string, changes ...Change) error {
	if path == "" {
		return errors.New("no config file: set " + EnvConfig + " or HOME")
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("config file %s: %w", path, err)
	}
	if len(old) > maxFileBytes {
		return fmt.Errorf("config file %s is larger than %d kB", path, maxFileBytes>>10)
	}
	text := apply(string(old), changes)
	var f map[string]any
	if _, err := toml.Decode(text, &f); err != nil {
		return fmt.Errorf("config file %s would not be valid TOML (%w): fix it by hand", path, err)
	}
	return writePrivate(path, []byte(text))
}

// apply edits the file's text: a changed key replaces its top-level line (the first one; later
// duplicates go), a new key goes before the first table, a removed key loses its lines.
func apply(text string, changes []Change) string {
	var lines []string
	if text != "" {
		lines = strings.Split(strings.TrimRight(text, "\n"), "\n")
	}
	for _, ch := range changes {
		var out []string
		done, inTable := false, false
		for _, line := range lines {
			if tableHeader.MatchString(line) {
				if !done && ch.Value != "" {
					out = append(out, ch.Key+" = "+quote(ch.Value))
					done = true
				}
				inTable = true
			}
			if m := topLevelKey.FindStringSubmatch(line); !inTable && m != nil && m[1] == ch.Key {
				if !done && ch.Value != "" {
					out = append(out, ch.Key+" = "+quote(ch.Value))
					done = true
				}
				continue
			}
			out = append(out, line)
		}
		if !done && ch.Value != "" {
			out = append(out, ch.Key+" = "+quote(ch.Value))
		}
		lines = out
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// quote writes s as a TOML basic string.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// writePrivate replaces path with content, readable by its owner only.
func writePrivate(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return fmt.Errorf("config file %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config file %s: %w", path, err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config file %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config file %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("config file %s: %w", path, err)
	}
	return nil
}
