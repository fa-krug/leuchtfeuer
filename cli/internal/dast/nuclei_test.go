package dast

import (
	"slices"
	"testing"
)

func TestNucleiArgs(t *testing.T) {
	t.Parallel()
	in := nucleiInput{
		Target: "https://staging.example.com/app", Templates: "/opt/nuclei-templates", Lists: defaultNucleiLists,
		Rate: 10.7, ProxyURL: "http://127.0.0.1:4321", Output: "/tmp/out.jsonl",
	}
	want := []string{"-jsonl", "-o", "/tmp/out.jsonl", "-u", "https://staging.example.com/app", "-t", "/opt/nuclei-templates",
		"-etags", "dos,intrusive,fuzz-heavy", "-ept", "code,headless,javascript,file", "-severity", "critical,high,medium,low",
		"-rl", "10", "-proxy", "http://127.0.0.1:4321", "-silent", "-disable-update-check", "-no-interactsh"}
	if got := nucleiArgs(in); !slices.Equal(got, want) {
		t.Fatalf("passive:\n got %v\nwant %v", got, want)
	}
	in.Active, in.List, in.HeaderFile, in.Rate = true, "/tmp/targets.txt", "/tmp/headers.txt", 0.5
	got := nucleiArgs(in)
	if !slices.Contains(got, "-dast") || argAfter(got, "-l") != "/tmp/targets.txt" || slices.Contains(got, "-u") ||
		argAfter(got, "-H") != "/tmp/headers.txt" || argAfter(got, "-rl") != "1" {
		t.Fatalf("active: %v", got)
	}
}

func TestCatalogNucleiLists(t *testing.T) {
	t.Parallel()
	l := catalogNucleiLists()
	if !slices.Contains(l.ExcludeTags, "dos") || !slices.Contains(l.ExcludeProtocols, "code") || !slices.Contains(l.Severities, "high") {
		t.Fatalf("catalog lists: %+v", l)
	}
}

func TestHeaderFile(t *testing.T) {
	t.Parallel()
	if got := headerFile(map[string]string{"X-B": "2", "Authorization": "Bearer x"}); got != "Authorization: Bearer x\nX-B: 2\n" {
		t.Fatalf("headerFile = %q", got)
	}
}
