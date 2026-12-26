package clientcfg

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestUpdate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "leuchtfeuer")
	p := filepath.Join(dir, "config.toml")
	if err := Update(p, Change{Key: "url", Value: "https://lf.example"}, Change{Key: "token", Value: `lfp_a"b\c`}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Fatalf("file mode %o", st.Mode().Perm())
		}
		if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %o", st.Mode().Perm())
		}
	}
	s, err := Load(envOf(map[string]string{EnvConfig: p}))
	if err != nil || s.URL != "https://lf.example" || s.Token != `lfp_a"b\c` {
		t.Fatalf("%+v %v", s, err)
	}

	// Other keys, comments and tables stay; a changed key keeps its place; a removed key goes.
	content := "# my settings\nactor = \"Max\"\ntoken = \"lfp_old\"\nurl = \"https://old.example\"\n\n[extra]\ntoken = \"not top level\"\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Update(p, Change{Key: "token", Value: "lfp_new"}, Change{Key: "url"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	want := "# my settings\nactor = \"Max\"\ntoken = \"lfp_new\"\n\n[extra]\ntoken = \"not top level\"\n"
	if string(b) != want {
		t.Fatalf("got\n%s\nwant\n%s", b, want)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Fatalf("a looser file must become 0600: %o", st.Mode().Perm())
		}
	}
	// A new key goes before the first table.
	if err := Update(p, Change{Key: "url", Value: "https://new.example"}); err != nil {
		t.Fatal(err)
	}
	if s, err := Load(envOf(map[string]string{EnvConfig: p})); err != nil || s.URL != "https://new.example" || s.Token != "lfp_new" || s.Actor != "Max" {
		t.Fatalf("%+v %v", s, err)
	}
	if err := Update(""); err == nil {
		t.Fatal("an empty path must fail")
	}
}
