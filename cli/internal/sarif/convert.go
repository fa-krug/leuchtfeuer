package sarif

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Information URIs of converted tools.
const (
	biomeURI      = "https://biomejs.dev"
	stylelintURI  = "https://stylelint.io"
	mypyURI       = "https://mypy-lang.org"
	pyrightURI    = "https://github.com/microsoft/pyright"
	tscURI        = "https://www.typescriptlang.org"
	shellcheckURI = "https://www.shellcheck.net"
	lizardURI     = "https://github.com/terryyin/lizard"
	jscpdURI      = "https://github.com/kucherenko/jscpd"
	eslintURI     = "https://eslint.org"
)

// ---------------------------------------------------------------- Biome

type biomeReport struct {
	Diagnostics []struct {
		Severity    string          `json:"severity"`
		Message     json.RawMessage `json:"message"`
		Description string          `json:"description"`
		Category    string          `json:"category"`
		Location    struct {
			Path  json.RawMessage `json:"path"`
			Start *struct {
				Line   int `json:"line"`
				Column int `json:"column"`
			} `json:"start"`
			End *struct {
				Line   int `json:"line"`
				Column int `json:"column"`
			} `json:"end"`
		} `json:"location"`
	} `json:"diagnostics"`
}

// Biome converts `biome lint --reporter=json` output.
func Biome(data []byte, version string) (*Run, error) {
	var rep biomeReport
	if err := json.Unmarshal(bytes.TrimSpace(data), &rep); err != nil {
		return nil, fmt.Errorf("biome json: %w", err)
	}
	run := NewRun("Biome", version, biomeURI)
	for _, d := range rep.Diagnostics {
		rule := d.Category
		if rule == "" {
			rule = "biome"
		}
		msg := biomeText(d.Message)
		if msg == "" {
			msg = d.Description
		}
		uri := biomePath(d.Location.Path)
		var sl, sc, el, ec int
		if d.Location.Start != nil {
			sl, sc = d.Location.Start.Line, d.Location.Start.Column
		}
		if d.Location.End != nil {
			el, ec = d.Location.End.Line, d.Location.End.Column
		}
		level := biomeLevel(d.Severity)
		run.EnsureRule(RuleSpec{ID: rule, HelpURI: biomeHelp(rule), Level: level})
		run.Results = append(run.Results, NewResult(rule, level, msg, uri, sl, sc, el, ec))
	}
	return run, nil
}

func biomeText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	// Older reporters emit markup elements: [{"elements":[], "content":"…"}].
	var parts []struct {
		Content string `json:"content"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var b strings.Builder
		for _, p := range parts {
			b.WriteString(p.Content)
		}
		return b.String()
	}
	return ""
}

func biomePath(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		File string `json:"file"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.File
	}
	return ""
}

func biomeLevel(s string) string {
	switch s {
	case "fatal", "error":
		return LevelError
	case "warning":
		return LevelWarning
	default:
		return LevelNote
	}
}

// biomeHelp maps lint/suspicious/noDoubleEquals to https://biomejs.dev/linter/rules/no-double-equals.
func biomeHelp(category string) string {
	parts := strings.Split(category, "/")
	if len(parts) < 3 || parts[0] != "lint" {
		return ""
	}
	return biomeURI + "/linter/rules/" + kebab(parts[len(parts)-1])
}

func kebab(s string) string {
	var b strings.Builder
	for i, r := range s {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---------------------------------------------------------------- Stylelint

type stylelintFile struct {
	Source   string `json:"source"`
	Warnings []struct {
		Line      int    `json:"line"`
		Column    int    `json:"column"`
		EndLine   int    `json:"endLine"`
		EndColumn int    `json:"endColumn"`
		Rule      string `json:"rule"`
		Severity  string `json:"severity"`
		Text      string `json:"text"`
	} `json:"warnings"`
	ParseErrors []struct {
		Line   int    `json:"line"`
		Column int    `json:"column"`
		Text   string `json:"text"`
	} `json:"parseErrors"`
}

// Stylelint converts `stylelint --formatter json` output.
func Stylelint(data []byte, version string) (*Run, error) {
	var files []stylelintFile
	if err := json.Unmarshal(bytes.TrimSpace(data), &files); err != nil {
		return nil, fmt.Errorf("stylelint json: %w", err)
	}
	run := NewRun("Stylelint", version, stylelintURI)
	for _, f := range files {
		for _, w := range f.Warnings {
			rule := w.Rule
			if rule == "" {
				rule = "CssSyntaxError"
			}
			level := LevelWarning
			if w.Severity == "error" {
				level = LevelError
			}
			help := ""
			if !strings.Contains(rule, "/") && rule != "CssSyntaxError" {
				help = stylelintURI + "/user-guide/rules/" + rule
			}
			msg := strings.TrimSpace(strings.TrimSuffix(w.Text, "("+rule+")"))
			run.EnsureRule(RuleSpec{ID: rule, HelpURI: help, Level: level})
			run.Results = append(run.Results, NewResult(rule, level, msg, f.Source, w.Line, w.Column, w.EndLine, w.EndColumn))
		}
		for _, pe := range f.ParseErrors {
			run.EnsureRule(RuleSpec{ID: "CssSyntaxError", Level: LevelError})
			run.Results = append(run.Results, NewResult("CssSyntaxError", LevelError, pe.Text, f.Source, pe.Line, pe.Column, 0, 0))
		}
	}
	return run, nil
}

// ---------------------------------------------------------------- ESLint

type eslintMessage struct {
	RuleID       *string `json:"ruleId"`
	Severity     int     `json:"severity"`
	Message      string  `json:"message"`
	Line         int     `json:"line"`
	Column       int     `json:"column"`
	EndLine      int     `json:"endLine"`
	EndColumn    int     `json:"endColumn"`
	Suppressions []struct {
		Kind          string `json:"kind"`
		Justification string `json:"justification"`
	} `json:"suppressions"`
}

type eslintFile struct {
	FilePath           string          `json:"filePath"`
	Messages           []eslintMessage `json:"messages"`
	SuppressedMessages []eslintMessage `json:"suppressedMessages"`
}

type eslintRuleMeta struct {
	Docs struct {
		Description string `json:"description"`
		URL         string `json:"url"`
	} `json:"docs"`
}

// ESLint converts the output of ESLint's built-in `json-with-metadata` (or plain `json`)
// formatter. It is the fallback when @microsoft/eslint-formatter-sarif is not installed and maps
// like that formatter: one result per message with the rule id, level (severity 2 → error,
// 1 → warning), message and region; eslint-disable comments become in-source suppressions;
// messages without a rule (parse errors) become tool execution notifications.
func ESLint(data []byte, version string) (*Run, error) {
	data = bytes.TrimSpace(data)
	var files []eslintFile
	meta := map[string]eslintRuleMeta{}
	if bytes.HasPrefix(data, []byte("[")) {
		if err := json.Unmarshal(data, &files); err != nil {
			return nil, fmt.Errorf("eslint json: %w", err)
		}
	} else {
		var rep struct {
			Results  []eslintFile `json:"results"`
			Metadata struct {
				RulesMeta map[string]eslintRuleMeta `json:"rulesMeta"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(data, &rep); err != nil {
			return nil, fmt.Errorf("eslint json: %w", err)
		}
		files = rep.Results
		if rep.Metadata.RulesMeta != nil {
			meta = rep.Metadata.RulesMeta
		}
	}
	run := NewRun("ESLint", version, eslintURI)
	add := func(file string, m eslintMessage, suppressed bool) {
		level := ""
		switch m.Severity {
		case 2:
			level = LevelError
		case 1:
			level = LevelWarning
		default:
			return
		}
		if m.RuleID == nil || *m.RuleID == "" {
			run.Invocations[0].ToolExecutionNotifications = append(run.Invocations[0].ToolExecutionNotifications,
				&Notification{Level: level, Message: Message{Text: fmt.Sprintf("%s:%d:%d: %s", file, m.Line, m.Column, m.Message)}})
			return
		}
		rule := *m.RuleID
		rm := meta[rule]
		run.EnsureRule(RuleSpec{ID: rule, Short: rm.Docs.Description, HelpURI: rm.Docs.URL})
		res := NewResult(rule, level, m.Message, file, m.Line, m.Column, m.EndLine, m.EndColumn)
		if suppressed {
			for _, s := range m.Suppressions {
				kind := "inSource"
				if s.Kind == "external" {
					kind = "external"
				}
				res.Suppressions = append(res.Suppressions, &Suppression{Kind: kind, Justification: s.Justification})
			}
			if len(res.Suppressions) == 0 {
				res.Suppressions = []*Suppression{{Kind: "inSource"}}
			}
		}
		run.Results = append(run.Results, res)
	}
	for _, f := range files {
		file := strings.ReplaceAll(f.FilePath, "\\", "/")
		for _, m := range f.Messages {
			add(file, m, false)
		}
		for _, m := range f.SuppressedMessages {
			add(file, m, true)
		}
	}
	run.SortRules()
	return run, nil
}

// ---------------------------------------------------------------- mypy

type mypyLine struct {
	File      string  `json:"file"`
	Line      int     `json:"line"`
	Column    int     `json:"column"`
	EndLine   int     `json:"end_line"`
	EndColumn int     `json:"end_column"`
	Message   string  `json:"message"`
	Hint      *string `json:"hint"`
	Code      *string `json:"code"`
	Severity  string  `json:"severity"`
}

var mypyText = regexp.MustCompile(`^(.+?):(\d+):(?:(\d+):)?(?:(\d+):(\d+):)? (error|warning|note): (.*?)(?:  \[([a-z0-9-]+)\])?$`)

// Mypy converts `mypy --output json` (one JSON object per line) or the classic text output
// (`file:line:col: error: message  [code]`).
func Mypy(data []byte, version string) (*Run, error) {
	run := NewRun("mypy", version, mypyURI)
	var last *Result
	var lastKey string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m mypyLine
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				return nil, fmt.Errorf("mypy json: %w", err)
			}
			// JSON columns are 0-based; SARIF columns are 1-based with an exclusive end.
			if m.Column >= 0 {
				m.Column++
			}
			if m.EndColumn > 0 {
				m.EndColumn++
			}
			if m.Hint != nil && *m.Hint != "" {
				m.Message += "\n" + *m.Hint
			}
		} else {
			g := mypyText.FindStringSubmatch(line)
			if g == nil {
				continue // summary lines, "Success: …"
			}
			m.File = g[1]
			m.Line, _ = strconv.Atoi(g[2])
			m.Column, _ = strconv.Atoi(g[3])
			if g[4] != "" {
				m.EndLine, _ = strconv.Atoi(g[4])
				m.EndColumn, _ = strconv.Atoi(g[5])
				m.EndColumn++
			}
			m.Severity, m.Message = g[6], g[7]
			if g[8] != "" {
				code := g[8]
				m.Code = &code
			}
		}
		key := fmt.Sprintf("%s:%d", m.File, m.Line)
		if m.Severity == "note" && last != nil && key == lastKey {
			last.Message.Text += "\n" + m.Message
			continue
		}
		code := "misc"
		if m.Code != nil && *m.Code != "" {
			code = *m.Code
		}
		level := LevelError
		switch m.Severity {
		case "warning":
			level = LevelWarning
		case "note":
			level = LevelNote
		}
		run.EnsureRule(RuleSpec{ID: code, HelpURI: "https://mypy.readthedocs.io/en/stable/error_code_list.html", Level: LevelError})
		last = NewResult(code, level, m.Message, m.File, m.Line, m.Column, m.EndLine, m.EndColumn)
		lastKey = key
		run.Results = append(run.Results, last)
	}
	return run, sc.Err()
}

// ---------------------------------------------------------------- Pyright

type pyrightReport struct {
	Version            string `json:"version"`
	GeneralDiagnostics []struct {
		File     string `json:"file"`
		Severity string `json:"severity"`
		Message  string `json:"message"`
		Rule     string `json:"rule"`
		Range    *struct {
			Start struct{ Line, Character int } `json:"start"`
			End   struct{ Line, Character int } `json:"end"`
		} `json:"range"`
	} `json:"generalDiagnostics"`
}

// Pyright converts `pyright --outputjson` output (0-based positions).
func Pyright(data []byte, version string) (*Run, error) {
	var rep pyrightReport
	if err := json.Unmarshal(bytes.TrimSpace(data), &rep); err != nil {
		return nil, fmt.Errorf("pyright json: %w", err)
	}
	if version == "" {
		version = rep.Version
	}
	run := NewRun("Pyright", version, pyrightURI)
	for _, d := range rep.GeneralDiagnostics {
		rule := d.Rule
		if rule == "" {
			rule = "pyright"
		}
		level := LevelNote
		switch d.Severity {
		case "error":
			level = LevelError
		case "warning":
			level = LevelWarning
		}
		var sl, sc, el, ec int
		if d.Range != nil {
			sl, sc = d.Range.Start.Line+1, d.Range.Start.Character+1
			el, ec = d.Range.End.Line+1, d.Range.End.Character+1
		}
		help := ""
		if strings.HasPrefix(rule, "report") {
			help = "https://microsoft.github.io/pyright/#/configuration?id=" + strings.ToLower(rule)
		}
		run.EnsureRule(RuleSpec{ID: rule, HelpURI: help})
		run.Results = append(run.Results, NewResult(rule, level, d.Message, d.File, sl, sc, el, ec))
	}
	return run, nil
}

// ---------------------------------------------------------------- tsc

var tscLine = regexp.MustCompile(`^(.+?)\((\d+),(\d+)\): (error|warning|message) (TS\d+): (.*)$`)
var tscGlobal = regexp.MustCompile(`^(error|warning) (TS\d+): (.*)$`)

// TSC converts `tsc --noEmit --pretty false` text output.
func TSC(data []byte, version string) (*Run, error) {
	run := NewRun("TypeScript", version, tscURI)
	var last *Result
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if g := tscLine.FindStringSubmatch(line); g != nil {
			l, _ := strconv.Atoi(g[2])
			c, _ := strconv.Atoi(g[3])
			level := tscLevel(g[4])
			run.EnsureRule(RuleSpec{ID: g[5], Level: LevelError})
			last = NewResult(g[5], level, g[6], g[1], l, c, 0, 0)
			run.Results = append(run.Results, last)
			continue
		}
		if g := tscGlobal.FindStringSubmatch(line); g != nil {
			run.EnsureRule(RuleSpec{ID: g[2], Level: LevelError})
			last = NewResult(g[2], tscLevel(g[1]), g[3], "", 0, 0, 0, 0)
			run.Results = append(run.Results, last)
			continue
		}
		if last != nil && strings.HasPrefix(line, " ") && strings.TrimSpace(line) != "" {
			last.Message.Text += "\n" + strings.TrimSpace(line)
		}
	}
	return run, sc.Err()
}

func tscLevel(s string) string {
	switch s {
	case "error":
		return LevelError
	case "warning":
		return LevelWarning
	}
	return LevelNote
}

// ---------------------------------------------------------------- ShellCheck

type shellcheckReport struct {
	Comments []struct {
		File      string `json:"file"`
		Line      int    `json:"line"`
		EndLine   int    `json:"endLine"`
		Column    int    `json:"column"`
		EndColumn int    `json:"endColumn"`
		Level     string `json:"level"`
		Code      int    `json:"code"`
		Message   string `json:"message"`
	} `json:"comments"`
}

// ShellCheck converts `shellcheck -f json1` output.
func ShellCheck(data []byte, version string) (*Run, error) {
	var rep shellcheckReport
	if err := json.Unmarshal(bytes.TrimSpace(data), &rep); err != nil {
		return nil, fmt.Errorf("shellcheck json1: %w", err)
	}
	run := NewRun("ShellCheck", version, shellcheckURI)
	for _, c := range rep.Comments {
		id := fmt.Sprintf("SC%d", c.Code)
		level := LevelNote
		switch c.Level {
		case "error":
			level = LevelError
		case "warning":
			level = LevelWarning
		}
		run.EnsureRule(RuleSpec{ID: id, HelpURI: shellcheckURI + "/wiki/" + id})
		run.Results = append(run.Results, NewResult(id, level, c.Message, c.File, c.Line, c.Column, c.EndLine, c.EndColumn))
	}
	return run, nil
}

// ---------------------------------------------------------------- lizard

// LizardRuleID is the rule reported for functions above the CCN threshold.
const LizardRuleID = "lizard:CCN"

// DefaultCCNThreshold: functions with a cyclomatic complexity above it are reported.
const DefaultCCNThreshold = 15

// LizardLevel maps a cyclomatic complexity to a SARIF level.
func LizardLevel(ccn int) string {
	switch {
	case ccn > 30:
		return LevelError
	case ccn > 20:
		return LevelWarning
	default:
		return LevelNote
	}
}

// Lizard converts `lizard --csv` output. Columns: NLOC, CCN, token, PARAM, length, location,
// file, function, long_name, start, end. Only functions with CCN > threshold become results.
func Lizard(data []byte, version string, threshold int) (*Run, error) {
	if threshold <= 0 {
		threshold = DefaultCCNThreshold
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	run := NewRun("lizard", version, lizardURI)
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("lizard csv: %w", err)
		}
		if len(rec) < 11 || rec[0] == "NLOC" {
			continue
		}
		ccn, err := strconv.Atoi(rec[1])
		if err != nil {
			continue
		}
		if ccn <= threshold {
			continue
		}
		nloc, _ := strconv.Atoi(rec[0])
		params, _ := strconv.Atoi(rec[3])
		start, _ := strconv.Atoi(rec[9])
		end, _ := strconv.Atoi(rec[10])
		level := LizardLevel(ccn)
		run.EnsureRule(RuleSpec{
			ID: LizardRuleID, Name: "CyclomaticComplexity",
			Short:   fmt.Sprintf("Function cyclomatic complexity above %d", threshold),
			HelpURI: lizardURI, Level: LevelWarning,
		})
		res := NewResult(LizardRuleID, level,
			fmt.Sprintf("Function %s has a cyclomatic complexity of %d (threshold %d).", rec[7], ccn, threshold),
			rec[6], start, 0, end, 0)
		res.Properties = map[string]any{"ccn": ccn, "nloc": nloc, "parameters": params, "function": rec[7]}
		if len(res.Locations) > 0 {
			res.Locations[0].LogicalLocations = []*LogicalLocation{{Name: rec[7], Kind: "function"}}
		}
		run.Results = append(run.Results, res)
	}
	return run, nil
}

// ---------------------------------------------------------------- jscpd

// JSCPDRuleID is the rule reported for duplicated blocks.
const JSCPDRuleID = "jscpd:duplicate"

type jscpdLoc struct {
	Name     string `json:"name"`
	Start    int    `json:"start"`
	End      int    `json:"end"`
	StartLoc *struct {
		Line, Column int
	} `json:"startLoc"`
	EndLoc *struct {
		Line, Column int
	} `json:"endLoc"`
}

type jscpdReport struct {
	Duplicates []struct {
		Format     string   `json:"format"`
		Lines      int      `json:"lines"`
		Tokens     int      `json:"tokens"`
		FirstFile  jscpdLoc `json:"firstFile"`
		SecondFile jscpdLoc `json:"secondFile"`
	} `json:"duplicates"`
}

// jscpdSkipFormats are formats whose duplicates are noise: data files such as JSON repeat
// structure by nature (fixtures, schemas, generated snapshots).
var jscpdSkipFormats = map[string]bool{"json": true}

// jscpdMaxListed caps the copies named in a group's message (all are in relatedLocations).
const jscpdMaxListed = 5

type jscpdFragment struct {
	uri        string
	start, end int
}

// JSCPD converts the jscpd JSON report (jscpd-report.json). jscpd reports pairs; they are joined
// into clone groups (copies linked by a pair or overlapping in the same file), and every group is
// one result: its first copy (by path and line) is the location, the other copies are related
// locations. So one more copy of an existing block adds no result instead of one per pair. The
// duplicated fragment itself is never copied into the result.
func JSCPD(data []byte, version string) (*Run, error) {
	var rep jscpdReport
	if err := json.Unmarshal(bytes.TrimSpace(data), &rep); err != nil {
		return nil, fmt.Errorf("jscpd json: %w", err)
	}
	run := NewRun("jscpd", version, jscpdURI)

	var frags []jscpdFragment
	index := map[jscpdFragment]int{}
	parent := []int{}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	union := func(a, b int) {
		if ra, rb := find(a), find(b); ra != rb {
			parent[max(ra, rb)] = min(ra, rb)
		}
	}
	add := func(l jscpdLoc) int {
		s, e := jscpdLines(l)
		s = max(s, 1)
		f := jscpdFragment{uri: l.Name, start: s, end: max(e, s)}
		if i, ok := index[f]; ok {
			return i
		}
		index[f] = len(frags)
		frags = append(frags, f)
		parent = append(parent, len(parent))
		return index[f]
	}
	type stats struct {
		lines, tokens int
		format        string
	}
	pairStats := map[int]stats{} // fragment → largest pair it is part of
	for _, d := range rep.Duplicates {
		if jscpdSkipFormats[strings.ToLower(d.Format)] || d.FirstFile.Name == "" || d.SecondFile.Name == "" {
			continue
		}
		a, b := add(d.FirstFile), add(d.SecondFile)
		union(a, b)
		for _, i := range []int{a, b} {
			if st := pairStats[i]; d.Tokens > st.tokens || st.format == "" {
				pairStats[i] = stats{lines: d.Lines, tokens: d.Tokens, format: d.Format}
			}
		}
	}
	// Overlapping copies in the same file are the same code.
	order := make([]int, len(frags))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return lessFragment(frags[order[i]], frags[order[j]]) })
	for k := 1; k < len(order); k++ {
		prev, cur := frags[order[k-1]], frags[order[k]]
		if prev.uri == cur.uri && cur.start <= prev.end {
			union(order[k-1], order[k])
		}
	}

	groups := map[int][]int{}
	for _, i := range order {
		r := find(i)
		groups[r] = append(groups[r], i)
	}
	var results []*Result
	for _, members := range groups {
		var copies []jscpdFragment // sorted; overlapping ranges in one file merged
		var st stats
		for _, i := range members {
			f := frags[i]
			if n := len(copies); n > 0 && copies[n-1].uri == f.uri && f.start <= copies[n-1].end {
				copies[n-1].end = max(copies[n-1].end, f.end)
			} else {
				copies = append(copies, f)
			}
			if ps := pairStats[i]; ps.tokens > st.tokens || st.format == "" {
				st = ps
			}
		}
		if len(copies) < 2 {
			continue // two overlapping ranges of one file only
		}
		first := copies[0]
		others := make([]string, 0, jscpdMaxListed)
		for _, c := range copies[1:] {
			if len(others) == jscpdMaxListed {
				others = append(others, fmt.Sprintf("and %d more", len(copies)-1-jscpdMaxListed))
				break
			}
			others = append(others, fmt.Sprintf("%s:%d-%d", c.uri, c.start, c.end))
		}
		res := NewResult(JSCPDRuleID, LevelNote,
			fmt.Sprintf("Duplicated block of %d lines (%d tokens, %s) in %d places; the other copies are in %s.",
				st.lines, st.tokens, st.format, len(copies), strings.Join(others, ", ")),
			first.uri, first.start, 0, first.end, 0)
		for _, c := range copies[1:] {
			res.RelatedLocations = append(res.RelatedLocations, NewLocation(c.uri, c.start, 0, c.end, 0))
		}
		res.Properties = map[string]any{"lines": st.lines, "tokens": st.tokens, "format": st.format, "copies": len(copies)}
		results = append(results, res)
	}
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i].Locations[0].PhysicalLocation, results[j].Locations[0].PhysicalLocation
		return lessFragment(
			jscpdFragment{a.ArtifactLocation.URI, a.Region.StartLine, a.Region.EndLine},
			jscpdFragment{b.ArtifactLocation.URI, b.Region.StartLine, b.Region.EndLine})
	})
	if len(results) > 0 {
		run.EnsureRule(RuleSpec{ID: JSCPDRuleID, Name: "DuplicatedCode", Short: "Duplicated block of code", HelpURI: jscpdURI, Level: LevelNote})
	}
	run.Results = append(run.Results, results...)
	return run, nil
}

func lessFragment(a, b jscpdFragment) bool {
	if a.uri != b.uri {
		return a.uri < b.uri
	}
	if a.start != b.start {
		return a.start < b.start
	}
	return a.end < b.end
}

func jscpdLines(l jscpdLoc) (int, int) {
	start, end := l.Start, l.End
	if l.StartLoc != nil && l.StartLoc.Line > 0 {
		start = l.StartLoc.Line
	}
	if l.EndLoc != nil && l.EndLoc.Line > 0 {
		end = l.EndLoc.Line
	}
	return start, end
}

// ---------------------------------------------------------------- helpers

// MergeRuns merges several runs (e.g. from a multi-run SARIF import) into one run that keeps
// the first run's driver.
func MergeRuns(runs []*Run) *Run {
	if len(runs) == 0 {
		return nil
	}
	out := runs[0]
	for _, r := range runs[1:] {
		out.Results = append(out.Results, r.Results...)
		out.Tool.Driver.Rules = append(out.Tool.Driver.Rules, r.Tool.Driver.Rules...)
		out.Invocations = append(out.Invocations, r.Invocations...)
	}
	for _, res := range out.Results {
		res.RuleIndex = nil
	}
	out.SortRules()
	return out
}

// SortedKeys returns the sorted keys of a map.
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
