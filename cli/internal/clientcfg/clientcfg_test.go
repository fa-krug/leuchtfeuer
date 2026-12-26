package clientcfg

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func envOf(m map[string]string) Env { return func(k string) string { return m[k] } }

func TestPath(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"explicit", map[string]string{EnvConfig: "/x/lf.toml", "HOME": "/h"}, "/x/lf.toml"},
		{"xdg", map[string]string{"XDG_CONFIG_HOME": "/xdg", "HOME": "/h"}, filepath.Join("/xdg", "leuchtfeuer", "config.toml")},
		{"relative xdg is ignored", map[string]string{"XDG_CONFIG_HOME": "rel", "HOME": "/h"}, filepath.Join("/h", ".config", "leuchtfeuer", "config.toml")},
		{"home", map[string]string{"HOME": "/h"}, filepath.Join("/h", ".config", "leuchtfeuer", "config.toml")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Path(envOf(tt.env)); got != tt.want {
				t.Fatalf("%s, want %s", got, tt.want)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("url = \"https://lf.example/\"\ntoken = \"lfp_file\"\nusername = \" max \"\nactor = \"Max\"\ncolour = \"blue\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(envOf(map[string]string{EnvConfig: p}))
	if err != nil {
		t.Fatal(err)
	}
	if s.URL != "https://lf.example" || s.Token != "lfp_file" || s.Actor != "Max" || s.Username != "max" || s.URLSource != SourceFile || !s.FileFound {
		t.Fatalf("%+v", s)
	}
	if len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "colour") {
		t.Fatalf("warnings %v", s.Warnings)
	}
	s, err = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "https://env.example", EnvToken: "lfp_env"}))
	if err != nil || s.URL != "https://env.example" || s.Token != "lfp_env" || s.TokenSource != SourceEnv || s.Actor != "Max" {
		t.Fatalf("the environment must win: %+v %v", s, err)
	}

	if runtime.GOOS != "windows" {
		_ = os.Chmod(p, 0o644)
		s, _ = Load(envOf(map[string]string{EnvConfig: p}))
		if len(s.Warnings) == 0 || !strings.Contains(s.Warnings[0], "chmod 600") {
			t.Fatalf("a readable token file must warn: %v", s.Warnings)
		}
	}

	if s, err := Load(envOf(map[string]string{EnvConfig: filepath.Join(dir, "absent.toml")})); err != nil || s.FileFound || s.URL != "" {
		t.Fatalf("a missing file is fine: %+v %v", s, err)
	}
	_ = os.WriteFile(p, []byte("url = \n"), 0o600)
	if _, err := Load(envOf(map[string]string{EnvConfig: p})); err == nil {
		t.Fatal("an invalid file must fail")
	}
}

func TestTokenKind(t *testing.T) {
	for token, want := range map[string]string{"": "", "lfci_a": "ci", "lfi_a": "ingest", "lfp_a": "personal", "admin-secret": "other"} {
		if got := TokenKind(token); got != want {
			t.Errorf("%q: %q, want %q", token, got, want)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	tests := []struct{ in, want, err string }{
		{in: "https://lf.example/", want: "https://lf.example"},
		{in: " lf.example:8443/sub/ ", want: "https://lf.example:8443/sub"},
		{in: "localhost:8000", want: "http://localhost:8000"},
		{in: "127.0.0.1:1", want: "http://127.0.0.1:1"},
		{in: "[::1]:8000", want: "http://[::1]:8000"},
		{in: "http://lf.example", want: "http://lf.example"},
		// Scheme and host in lower case, default ports dropped; the path keeps its case.
		{in: "HTTPS://LF.Example.COM/Sub", want: "https://lf.example.com/Sub"},
		{in: "https://lf.example:443/", want: "https://lf.example"},
		{in: "http://lf.example:80", want: "http://lf.example"},
		{in: "http://lf.example:443", want: "http://lf.example:443"},
		{in: "https://lf.example:80", want: "https://lf.example:80"},
		{in: "https://[::1]:443", want: "https://[::1]"},
		{in: "Localhost:8000", want: "http://localhost:8000"},
		{in: "ftp://lf.example", err: "want http or https"},
		{in: "https://jane:pw@lf.example", err: "credentials"},
		{in: "https://lf.example/?x=1", err: "no query"},
		{in: "https://lf.example:99999", err: "out of range"},
		{in: "https://", err: "invalid server URL"},
		{in: "", err: "empty"},
	}
	for _, tt := range tests {
		got, err := NormalizeURL(tt.in)
		switch {
		case tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)):
			t.Errorf("%q: %q %v, want error %q", tt.in, got, err, tt.err)
		case tt.err == "" && (err != nil || got != tt.want):
			t.Errorf("%q: %q %v, want %q", tt.in, got, err, tt.want)
		}
	}
}

func TestResolveNormalizesEverySource(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("url = \"localhost:8000\"\ntoken = \"lfp_file\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(envOf(map[string]string{EnvConfig: p}))
	if err != nil || s.URL != "http://localhost:8000" || s.URLErr != nil || s.FileURL != "http://localhost:8000" {
		t.Fatalf("%+v %v", s, err)
	}
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "lf.example"}))
	if s.URL != "https://lf.example" || s.URLSource != SourceEnv {
		t.Fatalf("%+v", s)
	}
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "ftp://lf.example"}))
	if s.URLErr == nil || !strings.Contains(s.URLErr.Error(), "from LEUCHTFEUER_URL") {
		t.Fatalf("an invalid URL must name its source: %v", s.URLErr)
	}
	_ = os.WriteFile(p, []byte("url = \"https://a b\"\n"), 0o600)
	s, _ = Load(envOf(map[string]string{EnvConfig: p}))
	if s.URLErr == nil || !strings.Contains(s.URLErr.Error(), "url in "+p) {
		t.Fatalf("an invalid URL must name the file: %v", s.URLErr)
	}
	s, _ = Resolve(Options{Env: envOf(map[string]string{EnvConfig: filepath.Join(dir, "absent.toml")}), Server: "ftp://x", ServerFile: "/repo/.leuchtfeuer.yml", CI: true})
	if s.URLErr == nil || !strings.Contains(s.URLErr.Error(), "server: in /repo/.leuchtfeuer.yml") {
		t.Fatalf("an invalid yml server must name the yml: %v", s.URLErr)
	}
}

func TestResolveOrder(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("url = \"https://file.example\"\ntoken = \"lfp_file\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{EnvConfig: p}
	yml := Options{Env: envOf(env), Server: "https://yml.example", ServerFile: ".leuchtfeuer.yml"}
	// People: the file's url (with its token) wins over the yml.
	if s, _ := Resolve(yml); s.URL != "https://file.example" || s.Token != "lfp_file" {
		t.Fatalf("%+v", s)
	}
	// CI: the yml wins, the file's token is never used.
	ci := yml
	ci.CI = true
	if s, _ := Resolve(ci); s.URL != "https://yml.example" || s.Token != "" || s.URLSource != SourceYAML || s.FileFound {
		t.Fatalf("%+v", s)
	}
	// People commands never take the URL from the yml: a cloned or changed checkout must not
	// receive the personal token, neither the file's nor one from LEUCHTFEUER_TOKEN.
	_ = os.WriteFile(p, []byte("token = \"lfp_file\"\n"), 0o600)
	if s, _ := Resolve(yml); s.URL != "" || s.URLSource != SourceNone || s.Token != "lfp_file" {
		t.Fatalf("%+v", s)
	}
	env[EnvToken] = "lfp_env"
	if s, _ := Resolve(yml); s.URL != "" || s.Token != "lfp_env" {
		t.Fatalf("%+v", s)
	}
}

func TestSameURL(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"https://lf.example", "HTTPS://LF.EXAMPLE:443/", true},
		{"lf.example", "https://lf.example", true},
		{"http://lf.example:80", "http://lf.example", true},
		{"http://lf.example", "https://lf.example", false},
		{"https://lf.example/a", "https://lf.example/A", false},
		{"", "https://lf.example", false},
	}
	for _, tt := range tests {
		if got := SameURL(tt.a, tt.b); got != tt.want {
			t.Errorf("SameURL(%q, %q) = %v", tt.a, tt.b, got)
		}
	}
}

func TestCheckToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("url = \"https://file.example/\"\ntoken = \"lfp_file\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := Load(envOf(map[string]string{EnvConfig: p}))
	if w, err := s.CheckToken(); w != "" || err != nil {
		t.Fatalf("the file's own pair: %q %v", w, err)
	}
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "file.example"}))
	if w, err := s.CheckToken(); w != "" || err != nil {
		t.Fatalf("the same URL, spelled differently: %q %v", w, err)
	}
	for _, same := range []string{"HTTPS://File.Example", "https://file.example:443/", "FILE.EXAMPLE:443"} {
		s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: same}))
		if w, err := s.CheckToken(); w != "" || err != nil {
			t.Fatalf("%s is the same server: %q %v", same, w, err)
		}
	}
	// A file written by hand (or by an older CLI) with an unnormalized url still matches.
	_ = os.WriteFile(p, []byte("url = \"https://FILE.example:443\"\ntoken = \"lfp_file\"\n"), 0o600)
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "https://file.example"}))
	if w, err := s.CheckToken(); w != "" || err != nil {
		t.Fatalf("unnormalized file url: %q %v", w, err)
	}
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "https://file.example:8443"}))
	if _, err := s.CheckToken(); err == nil {
		t.Fatal("another port is another server")
	}
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "https://other.example"}))
	if _, err := s.CheckToken(); err == nil || !strings.Contains(err.Error(), "saved for https://file.example, not for https://other.example") {
		t.Fatalf("the file's token must not go to another server: %v", err)
	}
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "https://other.example", EnvToken: "lfp_env"}))
	if w, err := s.CheckToken(); w != "" || err != nil {
		t.Fatalf("an env token goes where env says: %q %v", w, err)
	}
	_ = os.WriteFile(p, []byte("token = \"lfp_file\"\n"), 0o600)
	s, _ = Load(envOf(map[string]string{EnvConfig: p, EnvURL: "https://other.example"}))
	if w, err := s.CheckToken(); err != nil || !strings.Contains(w, "the token from "+p+" is sent to https://other.example") {
		t.Fatalf("a token without url warns: %q %v", w, err)
	}
}
