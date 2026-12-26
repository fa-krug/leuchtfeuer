// Package clientcfg resolves where the CLI talks to and with which token. Every command resolves
// through Resolve, in one documented order:
//
//   - people and agent commands (status, inbox, …): the URL from LEUCHTFEUER_URL, else the config
//     file's url; the token from LEUCHTFEUER_TOKEN, else the config file's token. `server:` of
//     .leuchtfeuer.yml is never used: it comes with whatever repository is checked out, and a
//     changed one must not receive a personal token. The file's token is only sent to the file's
//     url (login saves them together): another URL is refused (Settings.CheckToken).
//   - CI commands (run, daily, …; Options.CI): the URL from LEUCHTFEUER_URL, else `server:` of
//     .leuchtfeuer.yml; the token from LEUCHTFEUER_TOKEN only (the repository's CI token). The
//     config file is not read.
//
// The config file is ~/.config/leuchtfeuer/config.toml, or $XDG_CONFIG_HOME/leuchtfeuer/config.toml,
// or the file LEUCHTFEUER_CONFIG names:
//
//	url      = "https://leuchtfeuer.example.com"
//	token    = "lfp_…"
//	username = "jane"       # the user logged in last (login offers it)
//	actor    = "jane"       # optional: the person behind the token, recorded with every change
//
// `leuchtfeuer login` writes it (Update). The file holds a token, so it must be readable by its
// owner only (0600); a looser file is used with a warning. Every URL is normalized (NormalizeURL)
// wherever it comes from.
package clientcfg

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Environment variables.
const (
	EnvURL    = "LEUCHTFEUER_URL"
	EnvToken  = "LEUCHTFEUER_TOKEN"
	EnvActor  = "LEUCHTFEUER_ACTOR"
	EnvConfig = "LEUCHTFEUER_CONFIG"
)

// Sources of a value.
const (
	SourceEnv  = "env"
	SourceFile = "config"
	SourceFlag = "flag"
	// SourceYAML is `server:` in .leuchtfeuer.yml.
	SourceYAML   = ".leuchtfeuer.yml"
	SourceNone   = ""
	maxFileBytes = 64 << 10
)

// File is the content of the config file.
type File struct {
	URL      string `toml:"url"`
	Token    string `toml:"token"`
	Username string `toml:"username"`
	Actor    string `toml:"actor"`
}

// Settings are the resolved values and where each came from.
type Settings struct {
	URL, Token, Actor                   string
	URLSource, TokenSource, ActorSource string
	// Username is the file's username: the user `leuchtfeuer login` logged in last.
	Username string
	// Path is the config file looked at ("" when no home directory is known), FileFound whether it
	// exists.
	Path      string
	FileFound bool
	// Warnings about the file (permissions).
	Warnings []string
	// FileURL and FileToken are the config file's url (normalized when valid) and whether it holds
	// a token: CheckToken compares them with the URL in use.
	FileURL      string
	FileHasToken bool
	// ServerFile is the .leuchtfeuer.yml whose `server:` was looked at ("" when none).
	ServerFile string
	// URLErr is set when the chosen URL is invalid (URL then holds it as given); it names the
	// source. Commands that talk to the server refuse to start with it.
	URLErr error
}

// Options says what Resolve looks at besides the environment and the config file.
type Options struct {
	// Env looks up environment variables (nil: os.Getenv).
	Env Env
	// Server is `server:` of .leuchtfeuer.yml ("" when none), ServerFile that file. Only CI
	// resolves the URL from it.
	Server, ServerFile string
	// CI resolves for the CI commands: LEUCHTFEUER_URL, else Server; the token from
	// LEUCHTFEUER_TOKEN only; the config file is not read.
	CI bool
}

// NormalizeURL checks a server URL (http or https, a host, no credentials, query or fragment),
// lowercases scheme and host, drops the default port (:443 for https, :80 for http) and a trailing
// slash. Without a scheme it is https://, or http:// for a loopback host (localhost:8000,
// 127.0.0.1:8000).
func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.Trim(raw, "/") == "" {
		return "", errors.New("empty server URL")
	}
	if !strings.Contains(raw, "://") {
		scheme := "https://"
		if u, err := url.Parse("http://" + raw); err == nil && isLoopback(u.Hostname()) {
			scheme = "http://"
		}
		raw = scheme + raw
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "":
		return "", fmt.Errorf("invalid server URL %q: want https://host[:port][/path]", raw)
	case u.Scheme != "https" && u.Scheme != "http":
		return "", fmt.Errorf("invalid server URL %q: want http or https", raw)
	case u.User != nil:
		return "", errors.New("the server URL must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return "", fmt.Errorf("invalid server URL %q: no query or fragment", raw)
	}
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid server URL %q: port %s is out of range", raw, port)
		}
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case port != "":
		u.Host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		u.Host = "[" + host + "]" // IPv6
	default:
		u.Host = host
	}
	return u.String(), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SourceName names where a value came from for messages: "LEUCHTFEUER_URL", "the config file
// <path>", "<path to .leuchtfeuer.yml>".
func (s *Settings) SourceName(source string) string {
	switch source {
	case SourceEnv:
		return "the environment"
	case SourceFile:
		return "the config file " + s.Path
	case SourceYAML:
		if s.ServerFile != "" {
			return s.ServerFile
		}
		return ".leuchtfeuer.yml"
	case SourceFlag:
		return "the command line"
	}
	return "nowhere"
}

// URLSourceName names where the URL came from: "LEUCHTFEUER_URL", "url in the config file <path>",
// "server: in <path>".
func (s *Settings) URLSourceName() string {
	switch s.URLSource {
	case SourceEnv:
		return EnvURL
	case SourceFile:
		return "url in " + s.Path
	case SourceYAML:
		return "server: in " + s.SourceName(SourceYAML)
	}
	return EnvURL
}

// CheckToken checks that the token may go to the URL. The config file's token belongs to the
// file's url: sent to another URL (one from LEUCHTFEUER_URL) it is refused. A file token without
// a url in the file goes out with a warning. URLs are compared normalized (NormalizeURL).
func (s *Settings) CheckToken() (warning string, err error) {
	if s.TokenSource != SourceFile || s.URLSource == SourceFile || s.URL == "" {
		return "", nil
	}
	if s.FileURL == "" {
		return fmt.Sprintf("the token from %s is sent to %s (from %s)", s.Path, s.URL, s.URLSourceName()), nil
	}
	if !SameURL(s.FileURL, s.URL) {
		return "", fmt.Errorf("the token in %s was saved for %s, not for %s (from %s): run leuchtfeuer login --url %s, set %s, or unset %s",
			s.Path, s.FileURL, s.URL, s.URLSourceName(), s.URL, EnvToken, EnvURL)
	}
	return "", nil
}

// SameURL reports whether two server URLs name the same server once normalized (NormalizeURL);
// an invalid one equals only itself.
func SameURL(a, b string) bool {
	na, errA := NormalizeURL(a)
	nb, errB := NormalizeURL(b)
	if errA != nil || errB != nil {
		return strings.TrimRight(strings.TrimSpace(a), "/") == strings.TrimRight(strings.TrimSpace(b), "/")
	}
	return na == nb
}

// Env looks up an environment variable.
type Env func(string) string

// Path returns the config file's path: LEUCHTFEUER_CONFIG, else $XDG_CONFIG_HOME/leuchtfeuer/
// config.toml, else ~/.config/leuchtfeuer/config.toml.
func Path(env Env) string {
	if p := env(EnvConfig); p != "" {
		return p
	}
	if x := env("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "leuchtfeuer", "config.toml")
	}
	home := env("HOME")
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "leuchtfeuer", "config.toml")
}

// Load resolves the settings of the people and agent commands from env and the config file (no
// .leuchtfeuer.yml); see Resolve.
func Load(env Env) (*Settings, error) { return Resolve(Options{Env: env}) }

// Resolve resolves URL, token and actor in the documented order (package doc). A missing config
// file is fine; an unreadable or invalid one is an error. An invalid URL is no error here: it is
// kept in URLErr, naming its source, so that login can still replace it.
func Resolve(o Options) (*Settings, error) {
	env := o.Env
	if env == nil {
		env = os.Getenv
	}
	s := &Settings{ServerFile: o.ServerFile}
	var f File
	if !o.CI {
		s.Path = Path(env)
		if s.Path != "" {
			found, warns, err := read(s.Path, &f)
			if err != nil {
				return nil, err
			}
			s.FileFound, s.Warnings = found, warns
		}
	}
	s.FileHasToken = strings.TrimSpace(f.Token) != ""
	if raw := strings.TrimSpace(f.URL); raw != "" {
		s.FileURL = strings.TrimRight(raw, "/")
		if n, err := NormalizeURL(raw); err == nil {
			s.FileURL = n
		}
	}
	type candidate struct{ value, source string }
	// People and agent commands never take the URL from .leuchtfeuer.yml (package doc).
	urls := []candidate{{env(EnvURL), SourceEnv}, {f.URL, SourceFile}}
	if o.CI {
		urls = []candidate{{env(EnvURL), SourceEnv}, {o.Server, SourceYAML}}
	}
	for _, c := range urls {
		if strings.TrimSpace(c.value) != "" {
			s.URL, s.URLSource = strings.TrimRight(strings.TrimSpace(c.value), "/"), c.source
			break
		}
	}
	if s.URL != "" {
		n, err := NormalizeURL(s.URL)
		if err != nil {
			s.URLErr = fmt.Errorf("%s (from %s)", err, s.URLSourceName())
		} else {
			s.URL = n
		}
	}
	if o.CI {
		s.Token, s.TokenSource = pick(env(EnvToken), "")
	} else {
		s.Token, s.TokenSource = pick(env(EnvToken), f.Token)
	}
	s.Actor, s.ActorSource = pick(env(EnvActor), f.Actor)
	s.Token = strings.TrimSpace(s.Token)
	s.Actor = strings.TrimSpace(s.Actor)
	s.Username = strings.TrimSpace(f.Username)
	return s, nil
}

func pick(fromEnv, fromFile string) (string, string) {
	if strings.TrimSpace(fromEnv) != "" {
		return fromEnv, SourceEnv
	}
	if strings.TrimSpace(fromFile) != "" {
		return fromFile, SourceFile
	}
	return "", SourceNone
}

func read(path string, f *File) (bool, []string, error) {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, fmt.Errorf("config file %s: %w", path, err)
	}
	if st.IsDir() {
		return false, nil, fmt.Errorf("config file %s is a directory", path)
	}
	if st.Size() > maxFileBytes {
		return false, nil, fmt.Errorf("config file %s is larger than %d kB", path, maxFileBytes>>10)
	}
	var warns []string
	b, err := os.ReadFile(path)
	if err != nil {
		return false, nil, fmt.Errorf("config file %s: %w", path, err)
	}
	md, err := toml.Decode(string(b), f)
	if err != nil {
		return true, warns, fmt.Errorf("config file %s: %w", path, err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 && strings.TrimSpace(f.Token) != "" {
		warns = append(warns, fmt.Sprintf("%s holds a token but other users may read it (mode %04o): chmod 600 %s", path, st.Mode().Perm(), path))
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		warns = append(warns, fmt.Sprintf("%s: unknown keys ignored: %s (known: url, token, username, actor)", path, strings.Join(keys, ", ")))
	}
	return true, warns, nil
}

// TokenKind names a token by its prefix: personal (lfp_), ci (lfci_), ingest (lfi_), or "other"
// (the admin token has no fixed prefix).
func TokenKind(token string) string {
	switch {
	case token == "":
		return ""
	case strings.HasPrefix(token, "lfci_"):
		return "ci"
	case strings.HasPrefix(token, "lfi_"):
		return "ingest"
	case strings.HasPrefix(token, "lfp_"):
		return "personal"
	default:
		return "other"
	}
}
