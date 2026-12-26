// Package report renders scan results: GitLab Code Quality JSON, GitHub workflow annotations,
// a human text summary and a machine-readable JSON report.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fa-krug/leuchtfeuer/cli/internal/normalize"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

// Severities in descending order.
var Severities = []string{"critical", "high", "medium", "low", "info"}

// Finding is a flattened, renderable result.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	Tool        string `json:"tool"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	File        string `json:"file"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	Suppressed  bool   `json:"suppressed"`
	New         bool   `json:"new"`
	URL         string `json:"url,omitempty"`
}

// LocalSeverity estimates a severity from SARIF data (the server's profile is authoritative):
// a CVSS-like "security-severity" property wins, otherwise the SARIF level, one step lower for
// quality categories (lint, typecheck, complexity) than for security categories.
func LocalSeverity(run *sarif.Run, res *sarif.Result, category string) string {
	if s, ok := securitySeverity(res.Properties); ok {
		return cvss(s)
	}
	if rule := run.Rule(res.RuleID); rule != nil {
		if s, ok := securitySeverity(rule.Properties); ok {
			return cvss(s)
		}
	}
	levels := []string{"high", "medium", "low", "info"}
	switch category {
	case "lint", "typecheck", "complexity", "coverage":
		levels = []string{"medium", "low", "info", "info"}
	}
	switch res.Level {
	case sarif.LevelError:
		return levels[0]
	case sarif.LevelWarning:
		return levels[1]
	case sarif.LevelNote:
		return levels[2]
	default:
		return levels[3]
	}
}

func securitySeverity(p map[string]any) (float64, bool) {
	v, ok := p["security-severity"]
	if !ok {
		return 0, false
	}
	switch t := v.(type) {
	case float64:
		return t, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	return 0, false
}

func cvss(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return "info"
}

// Collect flattens normalized runs into findings. Server results (if any) mark new findings and
// override severities by fingerprint.
func Collect(runs []upload.RunUpload, server *upload.ScanResult) []Finding {
	byFP := map[string]upload.Finding{}
	if server != nil {
		for _, f := range server.NewFindings {
			byFP[f.Fingerprint] = f
		}
	}
	var out []Finding
	for _, ru := range runs {
		if ru.SARIF == nil {
			continue
		}
		for _, run := range ru.SARIF.Runs {
			for _, res := range run.Results {
				start, end := res.Lines()
				f := Finding{
					Fingerprint: res.PartialFingerprints[normalize.FingerprintKey],
					Tool:        ru.Tool,
					RuleID:      res.RuleID,
					Severity:    LocalSeverity(run, res, ru.Category),
					Message:     res.Message.Text,
					File:        res.URI(),
					StartLine:   start,
					EndLine:     end,
					Suppressed:  len(res.Suppressions) > 0,
				}
				if sf, ok := byFP[f.Fingerprint]; ok {
					f.New = true
					if sf.Severity != "" {
						f.Severity = sf.Severity
					}
					f.URL = sf.URL
					// The server places a finding with several copies (duplicates) at the copy on
					// the changed lines, so the report points at the code the change touched.
					if sf.File != "" && sf.StartLine > 0 {
						f.File, f.StartLine, f.EndLine = sf.File, sf.StartLine, max(sf.EndLine, sf.StartLine)
					}
				}
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := rank(a.Severity), rank(b.Severity); ra != rb {
			return ra < rb
		}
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

func rank(sev string) int {
	for i, s := range Severities {
		if s == sev {
			return i
		}
	}
	return len(Severities)
}

// ---------------------------------------------------------------- GitLab Code Quality

// CodeQualityIssue is one entry of a GitLab Code Quality report.
type CodeQualityIssue struct {
	Description string              `json:"description"`
	CheckName   string              `json:"check_name"`
	Fingerprint string              `json:"fingerprint"`
	Severity    string              `json:"severity"`
	Location    CodeQualityLocation `json:"location"`
	Categories  []string            `json:"categories,omitempty"`
	EngineName  string              `json:"engine_name,omitempty"`
}

// CodeQualityLocation is path + lines.
type CodeQualityLocation struct {
	Path  string           `json:"path"`
	Lines CodeQualityLines `json:"lines"`
}

// CodeQualityLines is the line range.
type CodeQualityLines struct {
	Begin int `json:"begin"`
	End   int `json:"end,omitempty"`
}

// GitLabSeverity maps Leuchtfeuer severities to Code Quality severities.
func GitLabSeverity(sev string) string {
	switch sev {
	case "critical":
		return "blocker"
	case "high":
		return "critical"
	case "medium":
		return "major"
	case "low":
		return "minor"
	default:
		return "info"
	}
}

// GitLabCodeQuality builds the report from unsuppressed findings (all of them, so GitLab can
// compare head and base pipelines itself).
func GitLabCodeQuality(findings []Finding) []CodeQualityIssue {
	issues := []CodeQualityIssue{}
	for _, f := range findings {
		if f.Suppressed || f.File == "" {
			continue
		}
		begin := f.StartLine
		if begin < 1 {
			begin = 1
		}
		issues = append(issues, CodeQualityIssue{
			Description: fmt.Sprintf("[%s] %s", f.Tool, f.Message),
			CheckName:   f.Tool + ":" + f.RuleID,
			Fingerprint: f.Fingerprint,
			Severity:    GitLabSeverity(f.Severity),
			Location:    CodeQualityLocation{Path: f.File, Lines: CodeQualityLines{Begin: begin, End: f.EndLine}},
			EngineName:  "leuchtfeuer/" + f.Tool,
		})
	}
	return issues
}

// ---------------------------------------------------------------- GitHub annotations

func escapeData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	return strings.ReplaceAll(s, "\n", "%0A")
}

func escapeProperty(s string) string {
	s = escapeData(s)
	s = strings.ReplaceAll(s, ":", "%3A")
	return strings.ReplaceAll(s, ",", "%2C")
}

// GitHubLevel maps severities to workflow command levels.
func GitHubLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "notice"
	}
}

// GitHubAnnotations writes `::error file=…,line=…::message` workflow commands.
func GitHubAnnotations(w io.Writer, findings []Finding) {
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		props := []string{}
		if f.File != "" {
			props = append(props, "file="+escapeProperty(f.File))
			if f.StartLine > 0 {
				props = append(props, "line="+strconv.Itoa(f.StartLine))
				if f.EndLine > f.StartLine {
					props = append(props, "endLine="+strconv.Itoa(f.EndLine))
				}
			}
		}
		props = append(props, "title="+escapeProperty(fmt.Sprintf("%s %s (%s)", f.Tool, f.RuleID, f.Severity)))
		msg := f.Message
		if f.URL != "" {
			msg += "\n" + f.URL
		}
		fmt.Fprintf(w, "::%s %s::%s\n", GitHubLevel(f.Severity), strings.Join(props, ","), escapeData(msg))
	}
}

// ---------------------------------------------------------------- JSON and text

// ToolSummary is the per-tool line of the summary.
type ToolSummary struct {
	Tool     string `json:"tool"`
	Category string `json:"category"`
	Version  string `json:"version"`
	// PinnedVersion is the catalog's version; VersionStatus compares the one that ran with it
	// (pinned | drift | project | unknown; empty for builtin tools and imports).
	PinnedVersion string `json:"pinned_version,omitempty"`
	VersionStatus string `json:"version_status,omitempty"`
	Status        string `json:"status"` // ok | failed | skipped
	Results       int    `json:"results"`
	Suppressed    int    `json:"suppressed"`
	Message       string `json:"message,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
}

// Report is the machine-readable result (`--format json`).
type Report struct {
	CLIVersion     string             `json:"cli_version"`
	CatalogVersion string             `json:"catalog_version"`
	Provider       string             `json:"provider"`
	CommitSHA      string             `json:"commit_sha"`
	Branch         string             `json:"branch"`
	TargetBranch   *string            `json:"target_branch"`
	MergeBaseSHA   *string            `json:"merge_base_sha"`
	MRID           *string            `json:"mr_id"`
	SARIFHash      string             `json:"sarif_hash"`
	Uploaded       bool               `json:"uploaded"`
	Tools          []ToolSummary      `json:"tools"`
	Counts         map[string]int     `json:"counts"`
	Suppressed     int                `json:"suppressed"`
	Warnings       []string           `json:"warnings"`
	Findings       []Finding          `json:"findings"`
	Server         *upload.ScanResult `json:"server"`
	ScanURL        string             `json:"scan_url,omitempty"`
	// ScanID is the uploaded scan (leuchtfeuer daily reports the vulnerabilities of its SBOM).
	ScanID string `json:"scan_id,omitempty"`
	// Trigger is what started the pipeline; Events the events the upload raised.
	Trigger      string              `json:"trigger,omitempty"`
	Events       []string            `json:"events,omitempty"`
	ExitCode     int                 `json:"exit_code"`
	ChangedLines map[string][][2]int `json:"changed_lines,omitempty"`
}

// Counts returns unsuppressed findings per severity.
func Counts(findings []Finding) (map[string]int, int) {
	c := map[string]int{}
	for _, s := range Severities {
		c[s] = 0
	}
	sup := 0
	for _, f := range findings {
		if f.Suppressed {
			sup++
			continue
		}
		c[f.Severity]++
	}
	return c, sup
}

// Text writes the human summary.
func Text(w io.Writer, r *Report, maxFindings int) {
	short := r.CommitSHA
	if len(short) > 12 {
		short = short[:12]
	}
	fmt.Fprintf(w, "Leuchtfeuer %s · catalog %s\n", r.CLIVersion, r.CatalogVersion)
	line := fmt.Sprintf("Commit %s on %s", orDash(short), orDash(r.Branch))
	if r.TargetBranch != nil {
		line += " → " + *r.TargetBranch
	}
	if r.MRID != nil {
		line += " (MR/PR " + *r.MRID + ")"
	}
	fmt.Fprintln(w, line)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Tools")
	for _, t := range r.Tools {
		mark := "✓"
		detail := fmt.Sprintf("%d results", t.Results)
		if t.Suppressed > 0 {
			detail += fmt.Sprintf(", %d suppressed", t.Suppressed)
		}
		if t.Status == "ok" && t.Message != "" {
			detail = t.Message
		}
		switch t.Status {
		case "failed":
			mark, detail = "✗", "failed: "+firstLine(t.Message)
		case "skipped":
			mark, detail = "–", "skipped: "+t.Message
		}
		ver := t.Version
		if ver == "" {
			ver = "-"
		}
		if t.VersionStatus == "drift" {
			detail += " · catalog pins " + t.PinnedVersion
		}
		fmt.Fprintf(w, "  %s %-14s %-10s %s\n", mark, t.Tool, ver, detail)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Local findings: %s (suppressed %d)\n", countLine(r.Counts), r.Suppressed)
	fmt.Fprintf(w, "SARIF set hash: sha256:%s\n", r.SARIFHash)
	for _, wmsg := range r.Warnings {
		fmt.Fprintf(w, "! %s\n", wmsg)
	}
	if s := r.Server; s != nil {
		fmt.Fprintln(w)
		gate := strings.ToUpper(s.Gate.Status)
		if gate == "" {
			gate = strings.ToUpper(s.Status)
		}
		fmt.Fprintf(w, "Quality gate: %s\n", gate)
		for _, g := range s.Gate.Results {
			mark := "✓"
			switch {
			case g.NotEvaluated():
				mark = "–"
			case !g.Passed && g.Advisory:
				mark = "!"
			case !g.Passed:
				mark = "✗"
			}
			fmt.Fprintf(w, "  %s %s", mark, g.Name)
			switch {
			case g.NotEvaluated() && g.Message != "":
				fmt.Fprintf(w, ": not evaluated (%s)", g.Message)
			case g.NotEvaluated():
				fmt.Fprint(w, ": not evaluated")
			case g.Message != "":
				fmt.Fprintf(w, ": %s", g.Message)
			}
			if g.Advisory {
				fmt.Fprint(w, " (advisory)")
			}
			fmt.Fprintln(w)
		}
		n := s.Summary.New
		fmt.Fprintf(w, "New: critical %d, high %d, medium %d, low %d, info %d · fixed %d · open %d\n",
			n.Critical, n.High, n.Medium, n.Low, n.Info, s.Summary.Fixed, s.Summary.TotalOpen)
		if s.SARIFHash != "" && s.SARIFHash != r.SARIFHash {
			fmt.Fprintf(w, "Server SARIF hash: sha256:%s\n", s.SARIFHash)
		}
		var rows []findingRow
		for _, f := range s.NewFindings {
			if len(rows) == maxFindings {
				break
			}
			rows = append(rows, findingRow{f.Severity, f.File + ":" + strconv.Itoa(f.StartLine), f.Tool + " " + f.RuleID, f.Message})
		}
		writeFindingRows(w, rows)
		if len(rows) < len(s.NewFindings) {
			fmt.Fprintf(w, "  … %d more\n", len(s.NewFindings)-len(rows))
		}
		if s.URL != "" {
			fmt.Fprintf(w, "Details: %s\n", s.URL)
		}
	} else {
		var rows []findingRow
		more := false
		for _, f := range r.Findings {
			if f.Suppressed {
				continue
			}
			if len(rows) == maxFindings {
				more = true
				break
			}
			loc := f.File
			if f.StartLine > 0 {
				loc += ":" + strconv.Itoa(f.StartLine)
			}
			rows = append(rows, findingRow{f.Severity, loc, f.Tool + " " + f.RuleID, f.Message})
		}
		if len(rows) > 0 {
			fmt.Fprintln(w)
		}
		writeFindingRows(w, rows)
		if more {
			fmt.Fprintln(w, "  …")
		}
	}
}

// findingRow is one finding of the text summary.
type findingRow struct{ severity, location, rule, message string }

// maxColumn caps the width a long location or rule pads the others to.
const maxColumn = 60

// writeFindingRows writes the rows with aligned columns: severity, location, tool and rule,
// message.
func writeFindingRows(w io.Writer, rows []findingRow) {
	locW, ruleW := 0, 0
	for _, r := range rows {
		locW = max(locW, min(utf8.RuneCountInString(r.location), maxColumn))
		ruleW = max(ruleW, min(utf8.RuneCountInString(r.rule), maxColumn))
	}
	for _, r := range rows {
		fmt.Fprintf(w, "  %-8s %s  %s  %s\n", strings.ToUpper(r.severity), pad(r.location, locW), pad(r.rule, ruleW), firstLine(r.message))
	}
}

// pad fills s with spaces to n runes (longer strings stay as they are).
func pad(s string, n int) string {
	if k := utf8.RuneCountInString(s); k < n {
		return s + strings.Repeat(" ", n-k)
	}
	return s
}

func countLine(c map[string]int) string {
	parts := make([]string, 0, len(Severities))
	for _, s := range Severities {
		parts = append(parts, fmt.Sprintf("%s %d", s, c[s]))
	}
	return strings.Join(parts, ", ")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
