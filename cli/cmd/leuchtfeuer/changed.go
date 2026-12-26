package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/fa-krug/leuchtfeuer/cli/internal/ci"
	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/report"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// ChangedFindingsFile is the file `run --no-upload --changed-against REF` writes in the output
// directory: the findings on the lines the working tree changed against REF, with the keys the
// server compares them by. It previews the quality gate locally: the server decides which of them are
// new against the baseline.
const ChangedFindingsFile = "changed-findings.json"

// changedFinding is one finding on the changed lines.
type changedFinding struct {
	Tool        string            `json:"tool"`
	RuleID      string            `json:"rule_id"`
	File        string            `json:"file"`
	StartLine   int               `json:"start_line,omitempty"`
	EndLine     int               `json:"end_line,omitempty"`
	Message     string            `json:"message"`
	Fingerprint string            `json:"fingerprint"`
	Continuity  map[string]string `json:"continuity,omitempty"`
	Suppressed  bool              `json:"suppressed,omitempty"`
}

// changedFindings is the content of ChangedFindingsFile.
type changedFindings struct {
	Against      string               `json:"against"`
	ChangedLines map[string][][2]int  `json:"changed_lines"`
	Tools        []report.ToolSummary `json:"tools"`
	Findings     []changedFinding     `json:"findings"`
	// Fingerprints are those of every result of the run, per tool, on changed lines or not: a
	// finding of the baseline missing from them is gone (its code may have moved).
	Fingerprints map[string][]string `json:"fingerprints"`
}

// workingTreeChanges are the lines the working tree changed against ref: what `git diff ref` shows,
// and every line of a file Git does not track yet (a new file nobody added).
func workingTreeChanges(ctx context.Context, root, ref string) (map[string][][2]int, error) {
	g := ci.Git{Dir: root}
	changed, err := g.ChangedLines(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("changed lines against %s: %w", ref, err)
	}
	out, err := g.Output(ctx, "-c", "core.quotepath=off", "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, fmt.Errorf("untracked files: %w", err)
	}
	for _, p := range bytes.Split([]byte(out), []byte{0}) {
		if len(p) == 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, string(p)))
		if err != nil || len(b) == 0 {
			continue
		}
		lines := bytes.Count(b, []byte{'\n'})
		if b[len(b)-1] != '\n' {
			lines++
		}
		changed[filepath.ToSlash(string(p))] = [][2]int{{1, lines}}
	}
	return changed, nil
}

// onChanged reports whether a location overlaps the changed lines, like the server's
// place_on_changed_lines: a location without lines counts when its file changed.
func onChanged(changed map[string][][2]int, loc *sarif.Location) bool {
	if loc == nil || loc.PhysicalLocation == nil || loc.PhysicalLocation.ArtifactLocation == nil {
		return false
	}
	ranges := changed[loc.PhysicalLocation.ArtifactLocation.URI]
	if len(ranges) == 0 {
		return false
	}
	r := loc.PhysicalLocation.Region
	if r == nil || r.StartLine < 1 {
		return true
	}
	end := max(r.EndLine, r.StartLine)
	for _, c := range ranges {
		if c[0] <= end && r.StartLine <= c[1] {
			return true
		}
	}
	return false
}

// findingsOnChanged lists the results of runs with a place (their own or a related one, such as
// another copy of a duplicated block) on the changed lines.
func findingsOnChanged(runs map[string]*sarif.Run, changed map[string][][2]int) []changedFinding {
	out := []changedFinding{}
	for tool, run := range runs {
		for _, res := range run.Results {
			hit := len(res.Locations) > 0 && onChanged(changed, res.Locations[0])
			for _, rel := range res.RelatedLocations {
				hit = hit || onChanged(changed, rel)
			}
			if !hit {
				continue
			}
			start, end := res.Lines()
			f := changedFinding{
				Tool: tool, RuleID: res.RuleID, File: res.URI(), StartLine: start, EndLine: end,
				Message:     res.Message.Text,
				Fingerprint: res.PartialFingerprints[normalize.FingerprintKey],
				Suppressed:  len(res.Suppressions) > 0,
			}
			for _, k := range []string{normalize.MovedKey, normalize.ScopeKey} {
				if v := res.PartialFingerprints[k]; v != "" {
					if f.Continuity == nil {
						f.Continuity = map[string]string{}
					}
					f.Continuity[k] = v
				}
			}
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		return a.Fingerprint < b.Fingerprint
	})
	return out
}

// writeChangedFindings writes ChangedFindingsFile into outDir.
func writeChangedFindings(outDir, ref string, changed map[string][][2]int, st *runState) error {
	runs := map[string]*sarif.Run{}
	for _, r := range st.runs {
		if r.SARIF != nil && len(r.SARIF.Runs) > 0 {
			runs[r.Tool] = r.SARIF.Runs[0]
		}
	}
	doc := changedFindings{
		Against: ref, ChangedLines: changed, Tools: st.tools, Findings: findingsOnChanged(runs, changed),
		Fingerprints: map[string][]string{},
	}
	for tool, run := range runs {
		fps := make([]string, 0, len(run.Results))
		for _, res := range run.Results {
			fps = append(fps, res.PartialFingerprints[normalize.FingerprintKey])
		}
		sort.Strings(fps)
		doc.Fingerprints[tool] = fps
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, ChangedFindingsFile), append(b, '\n'), 0o644)
}
