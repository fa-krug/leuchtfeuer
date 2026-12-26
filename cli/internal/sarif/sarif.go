// Package sarif contains the subset of the SARIF 2.1.0 object model Leuchtfeuer works with,
// builders for synthesized runs and converters for tools without native SARIF output.
//
// Fields that are not modelled here (timestamps, machine data, artifacts, code flows, …) are
// dropped when a tool's SARIF is parsed. That is intentional: the normalized output must be
// reproducible and must not leak runner details.
package sarif

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Version and Schema of the logs Leuchtfeuer produces.
const (
	Version = "2.1.0"
	Schema  = "https://json.schemastore.org/sarif-2.1.0.json"
	// SrcRoot is the uriBaseId every normalized artifact location uses.
	SrcRoot = "%SRCROOT%"
)

// Levels.
const (
	LevelError   = "error"
	LevelWarning = "warning"
	LevelNote    = "note"
	LevelNone    = "none"
)

// Log is a SARIF log file.
type Log struct {
	Schema  string `json:"$schema,omitempty"`
	Version string `json:"version"`
	Runs    []*Run `json:"runs"`
}

// Run is one tool invocation.
type Run struct {
	Tool               Tool                         `json:"tool"`
	Invocations        []*Invocation                `json:"invocations,omitempty"`
	OriginalURIBaseIDs map[string]*ArtifactLocation `json:"originalUriBaseIds,omitempty"`
	AutomationDetails  *RunAutomationDetails        `json:"automationDetails,omitempty"`
	ColumnKind         string                       `json:"columnKind,omitempty"`
	Results            []*Result                    `json:"results"`
	Properties         map[string]any               `json:"properties,omitempty"`
}

// Tool describes the analysis tool.
type Tool struct {
	Driver     ToolComponent    `json:"driver"`
	Extensions []*ToolComponent `json:"extensions,omitempty"`
}

// ToolComponent is the driver or an extension (e.g. a rule pack).
type ToolComponent struct {
	Name            string                 `json:"name"`
	Version         string                 `json:"version,omitempty"`
	SemanticVersion string                 `json:"semanticVersion,omitempty"`
	InformationURI  string                 `json:"informationUri,omitempty"`
	Organization    string                 `json:"organization,omitempty"`
	Rules           []*ReportingDescriptor `json:"rules,omitempty"`
	Properties      map[string]any         `json:"properties,omitempty"`
}

// ReportingDescriptor is a rule.
type ReportingDescriptor struct {
	ID                   string                         `json:"id"`
	Name                 string                         `json:"name,omitempty"`
	ShortDescription     *MultiformatMessage            `json:"shortDescription,omitempty"`
	FullDescription      *MultiformatMessage            `json:"fullDescription,omitempty"`
	Help                 *MultiformatMessage            `json:"help,omitempty"`
	HelpURI              string                         `json:"helpUri,omitempty"`
	MessageStrings       map[string]*MultiformatMessage `json:"messageStrings,omitempty"`
	DefaultConfiguration *ReportingConfiguration        `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any                 `json:"properties,omitempty"`
}

// ReportingConfiguration holds a rule's default level.
type ReportingConfiguration struct {
	Level string `json:"level,omitempty"`
}

// MultiformatMessage is a text with optional markdown.
type MultiformatMessage struct {
	Text     string `json:"text,omitempty"`
	Markdown string `json:"markdown,omitempty"`
}

// Message is a result or notification message.
type Message struct {
	Text      string   `json:"text,omitempty"`
	Markdown  string   `json:"markdown,omitempty"`
	ID        string   `json:"id,omitempty"`
	Arguments []string `json:"arguments,omitempty"`
}

// Result is a single finding.
type Result struct {
	RuleID              string            `json:"ruleId,omitempty"`
	RuleIndex           *int              `json:"ruleIndex,omitempty"`
	Kind                string            `json:"kind,omitempty"`
	Level               string            `json:"level,omitempty"`
	Message             Message           `json:"message"`
	Locations           []*Location       `json:"locations,omitempty"`
	RelatedLocations    []*Location       `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Fingerprints        map[string]string `json:"fingerprints,omitempty"`
	Suppressions        []*Suppression    `json:"suppressions,omitempty"`
	WebRequest          *WebRequest       `json:"webRequest,omitempty"`
	WebResponse         *WebResponse      `json:"webResponse,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

// WebRequest is the HTTP request of a result of a dynamic test (SARIF 2.1.0 §3.46).
type WebRequest struct {
	Protocol string            `json:"protocol,omitempty"`
	Version  string            `json:"version,omitempty"`
	Target   string            `json:"target,omitempty"`
	Method   string            `json:"method,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     *ArtifactContent  `json:"body,omitempty"`
}

// WebResponse is the HTTP response of a result of a dynamic test (SARIF 2.1.0 §3.47).
type WebResponse struct {
	Protocol     string            `json:"protocol,omitempty"`
	Version      string            `json:"version,omitempty"`
	StatusCode   int               `json:"statusCode,omitempty"`
	ReasonPhrase string            `json:"reasonPhrase,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         *ArtifactContent  `json:"body,omitempty"`
}

// Location of a result.
type Location struct {
	ID               *int               `json:"id,omitempty"`
	PhysicalLocation *PhysicalLocation  `json:"physicalLocation,omitempty"`
	LogicalLocations []*LogicalLocation `json:"logicalLocations,omitempty"`
	Message          *Message           `json:"message,omitempty"`
}

// LogicalLocation names a function, class, package …
type LogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// PhysicalLocation is a file region.
type PhysicalLocation struct {
	ArtifactLocation *ArtifactLocation `json:"artifactLocation,omitempty"`
	Region           *Region           `json:"region,omitempty"`
	ContextRegion    *Region           `json:"contextRegion,omitempty"`
}

// ArtifactLocation points to a file.
type ArtifactLocation struct {
	URI         string   `json:"uri,omitempty"`
	URIBaseID   string   `json:"uriBaseId,omitempty"`
	Index       *int     `json:"index,omitempty"`
	Description *Message `json:"description,omitempty"`
}

// Region is a line/column range (1-based; endColumn is exclusive).
type Region struct {
	StartLine   int              `json:"startLine,omitempty"`
	StartColumn int              `json:"startColumn,omitempty"`
	EndLine     int              `json:"endLine,omitempty"`
	EndColumn   int              `json:"endColumn,omitempty"`
	Snippet     *ArtifactContent `json:"snippet,omitempty"`
}

// ArtifactContent is a snippet.
type ArtifactContent struct {
	Text string `json:"text,omitempty"`
}

// Invocation describes how the tool ran.
type Invocation struct {
	ExecutionSuccessful        bool            `json:"executionSuccessful"`
	ExitCode                   *int            `json:"exitCode,omitempty"`
	ToolExecutionNotifications []*Notification `json:"toolExecutionNotifications,omitempty"`
}

// Notification is a tool execution message.
type Notification struct {
	Level   string  `json:"level,omitempty"`
	Message Message `json:"message"`
}

// Suppression marks a result as suppressed.
type Suppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

// RunAutomationDetails identifies the run category. guid/correlationGuid are not modelled on
// purpose (they are random per run).
type RunAutomationDetails struct {
	ID string `json:"id,omitempty"`
}

// Parse decodes a SARIF log.
func Parse(data []byte) (*Log, error) {
	var l Log
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("parse SARIF: %w", err)
	}
	if l.Version != "" && l.Version != Version {
		return nil, fmt.Errorf("unsupported SARIF version %q", l.Version)
	}
	if len(l.Runs) == 0 && !strings.Contains(string(data), `"runs"`) {
		return nil, fmt.Errorf("not a SARIF log: no runs")
	}
	for _, r := range l.Runs {
		if r.Results == nil {
			r.Results = []*Result{}
		}
	}
	return &l, nil
}

// NewLog wraps runs into a log.
func NewLog(runs ...*Run) *Log {
	if runs == nil {
		runs = []*Run{}
	}
	return &Log{Schema: Schema, Version: Version, Runs: runs}
}

// NewRun returns an empty, successful run for a tool.
func NewRun(name, version, informationURI string) *Run {
	return &Run{
		Tool:        Tool{Driver: ToolComponent{Name: name, Version: version, InformationURI: informationURI}},
		Invocations: []*Invocation{{ExecutionSuccessful: true}},
		Results:     []*Result{},
	}
}

// FailedRun is the run reported for a tool that could not run. It never fails the whole scan.
func FailedRun(name, version, reason string) *Run {
	r := NewRun(name, version, "")
	r.Invocations = []*Invocation{{
		ExecutionSuccessful: false,
		ToolExecutionNotifications: []*Notification{{
			Level:   LevelError,
			Message: Message{Text: reason},
		}},
	}}
	return r
}

// Succeeded reports whether every invocation of the run was successful.
func (r *Run) Succeeded() bool {
	for _, inv := range r.Invocations {
		if !inv.ExecutionSuccessful {
			return false
		}
	}
	return true
}

// Notify adds a tool execution notification to the first invocation.
func (r *Run) Notify(level, text string) {
	if len(r.Invocations) == 0 {
		r.Invocations = []*Invocation{{ExecutionSuccessful: true}}
	}
	inv := r.Invocations[0]
	inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, &Notification{Level: level, Message: Message{Text: text}})
}

// MarkFailed sets executionSuccessful=false with a notification.
func (r *Run) MarkFailed(reason string) {
	if len(r.Invocations) == 0 {
		r.Invocations = []*Invocation{{}}
	}
	r.Invocations[0].ExecutionSuccessful = false
	r.Notify(LevelError, reason)
}

// Rule returns the rule with the given id, or nil.
func (r *Run) Rule(id string) *ReportingDescriptor {
	for _, d := range r.Tool.Driver.Rules {
		if d.ID == id {
			return d
		}
	}
	for _, ext := range r.Tool.Extensions {
		for _, d := range ext.Rules {
			if d.ID == id {
				return d
			}
		}
	}
	return nil
}

// RuleSpec describes a rule for EnsureRule.
type RuleSpec struct {
	ID, Name, Short, HelpURI, Level string
	Properties                      map[string]any
}

// EnsureRule adds a rule to the driver unless it already exists.
func (r *Run) EnsureRule(s RuleSpec) *ReportingDescriptor {
	if d := r.Rule(s.ID); d != nil {
		return d
	}
	d := &ReportingDescriptor{ID: s.ID, Name: s.Name, HelpURI: s.HelpURI, Properties: s.Properties}
	if s.Short != "" {
		d.ShortDescription = &MultiformatMessage{Text: s.Short}
	}
	if s.Level != "" {
		d.DefaultConfiguration = &ReportingConfiguration{Level: s.Level}
	}
	r.Tool.Driver.Rules = append(r.Tool.Driver.Rules, d)
	return d
}

// NewResult builds a result with one physical location. Zero line/column values are omitted.
func NewResult(ruleID, level, message, uri string, startLine, startColumn, endLine, endColumn int) *Result {
	res := &Result{RuleID: ruleID, Level: level, Message: Message{Text: message}}
	if uri != "" {
		res.Locations = []*Location{NewLocation(uri, startLine, startColumn, endLine, endColumn)}
	}
	return res
}

// NewLocation builds a physical location.
func NewLocation(uri string, startLine, startColumn, endLine, endColumn int) *Location {
	loc := &Location{PhysicalLocation: &PhysicalLocation{ArtifactLocation: &ArtifactLocation{URI: uri}}}
	if startLine > 0 {
		if endLine < startLine {
			endLine = 0
		}
		loc.PhysicalLocation.Region = &Region{StartLine: startLine, StartColumn: startColumn, EndLine: endLine, EndColumn: endColumn}
	}
	return loc
}

// PrimaryLocation returns the first physical location of a result or nil.
func (res *Result) PrimaryLocation() *PhysicalLocation {
	for _, l := range res.Locations {
		if l != nil && l.PhysicalLocation != nil {
			return l.PhysicalLocation
		}
	}
	return nil
}

// URI returns the primary artifact uri or "".
func (res *Result) URI() string {
	if pl := res.PrimaryLocation(); pl != nil && pl.ArtifactLocation != nil {
		return pl.ArtifactLocation.URI
	}
	return ""
}

// Lines returns start and end line of the primary region (0 when unknown).
func (res *Result) Lines() (start, end int) {
	pl := res.PrimaryLocation()
	if pl == nil || pl.Region == nil {
		return 0, 0
	}
	start, end = pl.Region.StartLine, pl.Region.EndLine
	if end < start {
		end = start
	}
	return start, end
}

// Column returns the start column of the primary region (0 when unknown).
func (res *Result) Column() int {
	if pl := res.PrimaryLocation(); pl != nil && pl.Region != nil {
		return pl.Region.StartColumn
	}
	return 0
}

// SortRules sorts the driver rules by id and removes duplicates.
func (r *Run) SortRules() {
	r.Tool.Driver.Rules = sortRules(r.Tool.Driver.Rules)
	for _, e := range r.Tool.Extensions {
		e.Rules = sortRules(e.Rules)
	}
}

func sortRules(rules []*ReportingDescriptor) []*ReportingDescriptor {
	// Duplicate declarations are ordered by content so the kept one does not depend on input order.
	keys := make(map[*ReportingDescriptor]string, len(rules))
	for _, r := range rules {
		b, _ := json.Marshal(r)
		keys[r] = string(b)
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].ID != rules[j].ID {
			return rules[i].ID < rules[j].ID
		}
		// Keep the most complete declaration of a duplicated rule.
		ki, kj := keys[rules[i]], keys[rules[j]]
		if len(ki) != len(kj) {
			return len(ki) > len(kj)
		}
		return ki < kj
	})
	out := rules[:0]
	for i, d := range rules {
		if i > 0 && d.ID == rules[i-1].ID {
			continue
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
