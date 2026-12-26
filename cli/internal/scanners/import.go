package scanners

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/sarif"
)

// DefaultReportsDir is where pipeline steps leave their raw reports: one file per tool, named
// "<tool id>.<ext>" (for example ruff.sarif, mypy.json, lizard.csv), or one per project of a monorepo
// ("eslint.1.sarif"). Leuchtfeuer generates these steps from the step templates in the tool catalog;
// each runs in the tool's own public image.
const DefaultReportsDir = ".leuchtfeuer/reports"

// PipelineRulesDir is where the Opengrep pipeline step unpacks the rules served by the Leuchtfeuer
// server; rule ids carry this path as a prefix, which import strips again.
const PipelineRulesDir = ".leuchtfeuer/rules/opengrep"

// importers convert a pipeline step's raw report into a SARIF run. They mirror the output formats the
// local runners request from each tool, so the server sees identical runs either way.
var importers = map[string]func(e *Env, tool catalog.Tool, data []byte) (*sarif.Run, error){
	"opengrep": func(e *Env, _ catalog.Tool, b []byte) (*sarif.Run, error) {
		r, err := parseSARIF(b)
		if err == nil {
			trimRulePrefix(r, e.RulesDir, PipelineRulesDir)
		}
		return r, err
	},
	"bandit": sarifImport,
	"gosec":  sarifImport,
	"mobsfscan": func(_ *Env, _ catalog.Tool, b []byte) (*sarif.Run, error) {
		r, err := parseSARIF(b)
		if err == nil {
			cleanMobSF(r)
		}
		return r, err
	},
	"ruff":          sarifImport,
	"eslint":        sarifImport,
	"golangci-lint": sarifImport,
	"swiftlint":     sarifImport,
	"gitleaks":      sarifImport, // fallback only: the upload step normally runs gitleaks itself (secret hashes)
	"grype":         sarifImport,
	"osv-scanner":   sarifImport,
	"hadolint":      sarifImport,
	"checkov": func(_ *Env, _ catalog.Tool, b []byte) (*sarif.Run, error) {
		r, err := parseSARIF(b)
		if err == nil {
			stripCheckovResources(r)
		}
		return r, err
	},
	"biome": func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) { return sarif.Biome(b, t.Version) },
	"stylelint": func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) {
		return emptyOr(b, "Stylelint", t, sarif.Stylelint)
	},
	"mypy":       func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) { return sarif.Mypy(b, t.Version) },
	"pyright":    func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) { return sarif.Pyright(b, t.Version) },
	"tsc":        func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) { return sarif.TSC(b, t.Version) },
	"shellcheck": func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) { return sarif.ShellCheck(b, t.Version) },
	"lizard": func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) {
		return sarif.Lizard(b, t.Version, sarif.DefaultCCNThreshold)
	},
	"jscpd": func(_ *Env, t catalog.Tool, b []byte) (*sarif.Run, error) { return emptyOr(b, "jscpd", t, sarif.JSCPD) },
}

func sarifImport(_ *Env, _ catalog.Tool, b []byte) (*sarif.Run, error) { return parseSARIF(b) }

func emptyOr(b []byte, name string, t catalog.Tool, conv func([]byte, string) (*sarif.Run, error)) (*sarif.Run, error) {
	if len(strings.TrimSpace(string(b))) == 0 {
		return sarif.NewRun(name, t.Version, ""), nil
	}
	return conv(b, t.Version)
}

// CanImport reports whether a pipeline report of the tool can be imported.
func CanImport(id string) bool {
	_, ok := importers[id]
	return ok || id == "syft"
}

// VersionFileExt is the extension of the file in which a pipeline step records the version it ran
// ("<dir>/<id>.version", the output of the catalog's ci.version command).
const VersionFileExt = ".version"

// FindReports returns the reports a pipeline step left for the tool ("<dir>/<id>.*" except the
// version file), sorted. A step that ran in each project of a monorepo leaves one report per project
// ("eslint.1.sarif", "eslint.2.sarif"); they are imported as one run.
func FindReports(dir, id string) []string {
	if dir == "" {
		return nil
	}
	matches, _ := filepath.Glob(filepath.Join(dir, id+".*"))
	sort.Strings(matches)
	var out []string
	for _, m := range matches {
		if strings.HasSuffix(m, VersionFileExt) {
			continue
		}
		if st, err := os.Stat(m); err == nil && st.Mode().IsRegular() {
			out = append(out, m)
		}
	}
	return out
}

// FindReport returns the first report a pipeline step left for the tool (see FindReports), or "".
func FindReport(dir, id string) string {
	if reports := FindReports(dir, id); len(reports) > 0 {
		return reports[0]
	}
	return ""
}

// maxVersionFile bounds what is read from a version file (a few lines of `--version` output).
const maxVersionFile = 64 << 10

// StepVersion returns the version a pipeline step recorded for the tool, or "" without a readable
// version file. It understands `--version` output, `pip show` ("Version: x") and `go version -m`
// (the main module's "mod" line).
func StepVersion(dir, id string) string {
	if dir == "" {
		return ""
	}
	f, err := os.Open(filepath.Join(dir, id+VersionFileExt))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxVersionFile))
	if err != nil {
		return ""
	}
	return ParseVersionOutput(string(b))
}

// stepGrypeDB returns the vulnerability DB the Grype step used, from the `grype db status -o json` output
// its version command appends to the version file ("" if absent).
func stepGrypeDB(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "grype"+VersionFileExt))
	if err != nil || len(b) > maxVersionFile {
		return ""
	}
	i := strings.IndexByte(string(b), '{')
	if i < 0 {
		return ""
	}
	var st grypeDBStatus
	if jsonUnmarshalLoose(b[i:], &st) != nil || st.SchemaVersion == "" {
		return ""
	}
	return st.SchemaVersion + ":" + st.Built
}

// ParseVersionOutput extracts a tool version from the output of a version command.
func ParseVersionOutput(s string) string {
	// An explicit version line decides, even without a number ("[not provided]" in a dev build): the
	// rest of the output may hold other versions (Grype's DB schema).
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "mod" || strings.EqualFold(fields[0], "version:")) {
			return ExtractVersion(strings.Join(fields[1:], " "))
		}
	}
	return ExtractVersion(s)
}

// importReport turns a step's pipeline reports into the tool's Output (one SARIF run, merged from the
// reports of several projects, or the SBOM for syft). The version comes from the step's version file,
// else from a native SARIF report's driver; converters get that version (the catalog's if unknown), as
// a local run passes the installed one.
func importReport(_ context.Context, e *Env, tool catalog.Tool, paths []string, out *Output) {
	ran := StepVersion(e.ReportsDir, tool.ID)
	if tool.ID == "grype" {
		out.DBVersion = stepGrypeDB(e.ReportsDir)
	}
	defer func() {
		out.VersionStatus = tool.VersionStatus(ran)
		out.Version = ran
		if out.Version == "" {
			out.Version = tool.Version
		}
	}()
	if tool.ID == "syft" {
		data, err := os.ReadFile(paths[0])
		if err != nil {
			out.Err = err
			out.Run = sarif.FailedRun(tool.Name, tool.Version, err.Error())
			return
		}
		out.SBOM = data
		return
	}
	imp, ok := importers[tool.ID]
	if !ok {
		out.Err = fmt.Errorf("no importer for %s reports", tool.ID)
		out.Run = sarif.FailedRun(tool.Name, tool.Version, out.Err.Error())
		return
	}
	conv := tool
	if ran != "" {
		conv.Version = ran
	}
	runs := make([]*sarif.Run, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err == nil {
			var r *sarif.Run
			if r, err = imp(e, conv, data); err == nil {
				runs = append(runs, r)
				continue
			}
		}
		out.Err = fmt.Errorf("import %s: %w", filepath.Base(path), err)
		out.Run = sarif.FailedRun(tool.Name, conv.Version, out.Err.Error())
		return
	}
	run := runs[0]
	if len(runs) > 1 {
		for _, r := range runs[1:] {
			for k, v := range r.OriginalURIBaseIDs {
				if _, taken := run.OriginalURIBaseIDs[k]; !taken {
					if run.OriginalURIBaseIDs == nil {
						run.OriginalURIBaseIDs = map[string]*sarif.ArtifactLocation{}
					}
					run.OriginalURIBaseIDs[k] = v
				}
			}
		}
		run = sarif.MergeRuns(runs)
	}
	if ran == "" && tool.SARIF == "native" {
		ran = ExtractVersion(run.Tool.Driver.Version)
		if ran == "" {
			ran = ExtractVersion(run.Tool.Driver.SemanticVersion)
		}
	}
	if run.Tool.Driver.Name == "" {
		run.Tool.Driver.Name = tool.Name
	}
	if run.Tool.Driver.Version == "" && run.Tool.Driver.SemanticVersion == "" {
		run.Tool.Driver.Version = conv.Version
	}
	out.Run = run
}
