package main

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

func TestWorkingTreeChangesCountUntrackedFilesWhole(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "Test")
	t.Setenv("GIT_COMMITTER_NAME", "Test")
	t.Setenv("GIT_AUTHOR_EMAIL", "test@example.com")
	t.Setenv("GIT_COMMITTER_EMAIL", "test@example.com")
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	writeFiles(t, dir, map[string]string{"big.swift": "a\nb\nc\nd\n"})
	gitIn(t, dir, "add", ".")
	gitIn(t, dir, "commit", "-qm", "base")
	// The working copy: a line changed in a tracked file, a new file nobody added (a file split).
	writeFiles(t, dir, map[string]string{"big.swift": "a\nB\nc\nd\n", "parts.swift": "x\ny\nz"})
	got, err := workingTreeChanges(context.Background(), dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][][2]int{"big.swift": {{2, 2}}, "parts.swift": {{1, 3}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("changed lines %v, want %v", got, want)
	}
}

func TestFindingsOnChangedLinesCarryTheirKeys(t *testing.T) {
	changed := map[string][][2]int{"parts.swift": {{1, 30}}}
	moved := sarif.NewResult("identifier_name", "warning", "short name", "parts.swift", 4, 0, 4, 0)
	moved.PartialFingerprints = map[string]string{normalize.FingerprintKey: "fp1", normalize.MovedKey: "m1"}
	old := sarif.NewResult("line_length", "warning", "long", "big.swift", 900, 0, 900, 0)
	old.PartialFingerprints = map[string]string{normalize.FingerprintKey: "fp2"}
	dup := sarif.NewResult("duplicate", "note", "copy", "other.swift", 1, 0, 9, 0)
	dup.PartialFingerprints = map[string]string{normalize.FingerprintKey: "fp3"}
	dup.RelatedLocations = append(dup.RelatedLocations, sarif.NewResult("x", "note", "m", "parts.swift", 10, 0, 19, 0).Locations[0])
	got := findingsOnChanged(map[string]*sarif.Run{
		"swiftlint": {Results: []*sarif.Result{moved, old}},
		"jscpd":     {Results: []*sarif.Result{dup}},
	}, changed)
	if len(got) != 2 || got[0].Fingerprint != "fp3" || got[1].Fingerprint != "fp1" {
		t.Fatalf("findings %+v", got)
	}
	if got[1].Continuity[normalize.MovedKey] != "m1" || got[1].Tool != "swiftlint" {
		t.Fatalf("keys of %+v", got[1])
	}
}
