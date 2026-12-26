// Package config loads and validates .leuchtfeuer.yml.
//
// The JSON schema (contracts/leuchtfeuer-config.schema.json) is embedded; refresh the copy with
// `go generate ./...`. A test makes sure both stay identical.
package config

//go:generate cp ../../../contracts/leuchtfeuer-config.schema.json leuchtfeuer-config.schema.json

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"gopkg.in/yaml.v3"
)

//go:embed leuchtfeuer-config.schema.json
var schemaJSON []byte

// SchemaJSON returns the embedded JSON schema.
func SchemaJSON() []byte { return schemaJSON }

// FileNames are the accepted config file names, in lookup order.
var FileNames = []string{".leuchtfeuer.yml", ".leuchtfeuer.yaml"}

// DefaultWaitTimeout is used when wait.timeout_seconds is not set.
const DefaultWaitTimeout = 300

// Config mirrors the schema.
type Config struct {
	Version     int                   `yaml:"version" json:"version"`
	Server      string                `yaml:"server,omitempty" json:"server,omitempty"`
	Tools       map[string]ToolConfig `yaml:"tools,omitempty" json:"tools,omitempty"`
	Paths       Paths                 `yaml:"paths,omitempty" json:"paths,omitempty"`
	Ignore      []Ignore              `yaml:"ignore,omitempty" json:"ignore,omitempty"`
	Reports     Reports               `yaml:"reports,omitempty" json:"reports,omitempty"`
	SARIFImport []SARIFImport         `yaml:"sarif_import,omitempty" json:"sarif_import,omitempty"`
	Secrets     Secrets               `yaml:"secrets,omitempty" json:"secrets,omitempty"`
	SBOM        SBOM                  `yaml:"sbom,omitempty" json:"sbom,omitempty"`
	Wait        Wait                  `yaml:"wait,omitempty" json:"wait,omitempty"`
	// DAST is the scheduled dynamic test of a staging target (leuchtfeuer dast run).
	DAST *DAST `yaml:"dast,omitempty" json:"dast,omitempty"`
}

// DAST configures `leuchtfeuer dast run`: the target, its scope and the test users. Credentials
// never live in the file: each *_env names the CI variable holding the value.
type DAST struct {
	// Target is the base URL of the staging deployment (http or https).
	Target string `yaml:"target" json:"target"`
	// Modes: passive (default) and active (attacks; never on production).
	Modes      []string `yaml:"modes,omitempty" json:"modes,omitempty"`
	Production bool     `yaml:"production,omitempty" json:"production,omitempty"`
	// Include and Exclude are path globs below the target's path.
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	// OpenAPI is the API description: a path on the target (/openapi.json) or a file in the repository.
	OpenAPI string `yaml:"openapi,omitempty" json:"openapi,omitempty"`
	// AllowHosts and AllowRanges let a run reach a target on a private address.
	AllowHosts  []string `yaml:"allow_hosts,omitempty" json:"allow_hosts,omitempty"`
	AllowRanges []string `yaml:"allow_ranges,omitempty" json:"allow_ranges,omitempty"`
	// RatePerSecond caps the requests (default 10); MaxMinutes the whole run (default 60).
	RatePerSecond float64 `yaml:"rate_per_second,omitempty" json:"rate_per_second,omitempty"`
	MaxMinutes    int     `yaml:"max_minutes,omitempty" json:"max_minutes,omitempty"`
	// LoggedInPath answers 2xx only with a session; LogoutPath is never requested by the scanners.
	LoggedInPath string         `yaml:"logged_in_path,omitempty" json:"logged_in_path,omitempty"`
	LogoutPath   string         `yaml:"logout_path,omitempty" json:"logout_path,omitempty"`
	Identities   []DASTIdentity `yaml:"identities,omitempty" json:"identities,omitempty"`
	// Scans lists what runs: zap, nuclei, authcheck (default all three).
	Scans []string `yaml:"scans,omitempty" json:"scans,omitempty"`
}

// DASTIdentity is a test user of the target and how it logs in.
type DASTIdentity struct {
	Name string `yaml:"name" json:"name"`
	// Method: bearer, header, basic or form.
	Method string `yaml:"method" json:"method"`
	// TokenEnv (bearer), Header + ValueEnv (header), Username/UsernameEnv + PasswordEnv (basic, form).
	TokenEnv    string `yaml:"token_env,omitempty" json:"token_env,omitempty"`
	Header      string `yaml:"header,omitempty" json:"header,omitempty"`
	ValueEnv    string `yaml:"value_env,omitempty" json:"value_env,omitempty"`
	Username    string `yaml:"username,omitempty" json:"username,omitempty"`
	UsernameEnv string `yaml:"username_env,omitempty" json:"username_env,omitempty"`
	PasswordEnv string `yaml:"password_env,omitempty" json:"password_env,omitempty"`
	// Form logins: the login URL (a path on the target) and the field names.
	URL           string            `yaml:"url,omitempty" json:"url,omitempty"`
	UsernameField string            `yaml:"username_field,omitempty" json:"username_field,omitempty"`
	PasswordField string            `yaml:"password_field,omitempty" json:"password_field,omitempty"`
	ExtraFields   map[string]string `yaml:"extra_fields,omitempty" json:"extra_fields,omitempty"`
	TOTPSeedEnv   string            `yaml:"totp_seed_env,omitempty" json:"totp_seed_env,omitempty"`
}

// ToolConfig is a per-tool override.
type ToolConfig struct {
	Enabled *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Args    []string `yaml:"args,omitempty" json:"args,omitempty"`
	Config  string   `yaml:"config,omitempty" json:"config,omitempty"`
	Paths   []string `yaml:"paths,omitempty" json:"paths,omitempty"`
}

// Paths limits what is scanned.
type Paths struct {
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	// IncludeGenerated keeps code-quality results in generated files (normalize.Generated).
	IncludeGenerated bool `yaml:"include_generated,omitempty" json:"include_generated,omitempty"`
}

// Ignore is a repository-level suppression.
type Ignore struct {
	Rule   string   `yaml:"rule" json:"rule"`
	Paths  []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Reason string   `yaml:"reason" json:"reason"`
}

// Reports lists test and coverage reports to upload.
type Reports struct {
	JUnit    []string         `yaml:"junit,omitempty" json:"junit,omitempty"`
	Coverage []CoverageReport `yaml:"coverage,omitempty" json:"coverage,omitempty"`
}

// CoverageReport is one coverage file.
type CoverageReport struct {
	Format string `yaml:"format" json:"format"`
	Path   string `yaml:"path" json:"path"`
}

// SARIFImport imports a SARIF file produced outside the catalog.
type SARIFImport struct {
	Tool     string `yaml:"tool" json:"tool"`
	Path     string `yaml:"path" json:"path"`
	Category string `yaml:"category,omitempty" json:"category,omitempty"`
}

// Secrets configures the secret scan.
type Secrets struct {
	FullHistory bool `yaml:"full_history,omitempty" json:"full_history,omitempty"`
}

// SBOM configures the source SBOM upload.
type SBOM struct {
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// Wait configures how long `run` waits for the server verdict.
type Wait struct {
	TimeoutSeconds *int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
}

// Default returns the configuration used when no file exists.
func Default() *Config { return &Config{Version: 1} }

// IncludePaths returns paths.include or ["."].
func (c *Config) IncludePaths() []string {
	if len(c.Paths.Include) == 0 {
		return []string{"."}
	}
	return c.Paths.Include
}

// WaitTimeout returns wait.timeout_seconds or the default.
func (c *Config) WaitTimeout() int {
	if c.Wait.TimeoutSeconds == nil {
		return DefaultWaitTimeout
	}
	return *c.Wait.TimeoutSeconds
}

// SBOMEnabled returns sbom.enabled (default true).
func (c *Config) SBOMEnabled() bool { return c.SBOM.Enabled == nil || *c.SBOM.Enabled }

// ToolEnabled returns the yml override for a tool, if any.
func (c *Config) ToolEnabled(id string) (enabled bool, set bool) {
	tc, ok := c.Tools[id]
	if !ok || tc.Enabled == nil {
		return false, false
	}
	return *tc.Enabled, true
}

// Find returns the path of the config file in dir or "" if none exists.
func Find(dir string) string {
	for _, n := range FileNames {
		p := filepath.Join(dir, n)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// Load reads, validates and decodes a config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse validates and decodes YAML config data.
func Parse(data []byte) (*Config, error) {
	if err := Validate(data); err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return &c, nil
}

// ValidationError lists schema violations.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid .leuchtfeuer.yml:\n  - " + strings.Join(e.Problems, "\n  - ")
}

var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

func compiled() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaJSON))
		if err != nil {
			schemaErr = err
			return
		}
		c := jsonschema.NewCompiler()
		const url = "https://raw.githubusercontent.com/fa-krug/leuchtfeuer/main/contracts/leuchtfeuer-config.schema.json"
		if err := c.AddResource(url, doc); err != nil {
			schemaErr = err
			return
		}
		schema, schemaErr = c.Compile(url)
	})
	return schema, schemaErr
}

// Validate checks YAML data against the embedded JSON schema.
func Validate(data []byte) error {
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return &ValidationError{Problems: []string{"YAML syntax: " + err.Error()}}
	}
	if doc == nil {
		return &ValidationError{Problems: []string{"file is empty (at least `version: 1` is required)"}}
	}
	// Round-trip through JSON so the validator sees JSON types (numbers, string keys).
	js, err := json.Marshal(normalizeYAML(doc))
	if err != nil {
		return &ValidationError{Problems: []string{err.Error()}}
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		return err
	}
	s, err := compiled()
	if err != nil {
		return fmt.Errorf("embedded schema: %w", err)
	}
	if err := s.Validate(inst); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			return &ValidationError{Problems: flatten(ve)}
		}
		return err
	}
	return nil
}

func flatten(ve *jsonschema.ValidationError) []string {
	var out []string
	printer := message.NewPrinter(language.English)
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			loc := "/" + strings.Join(e.InstanceLocation, "/")
			out = append(out, fmt.Sprintf("%s: %s", loc, e.ErrorKind.LocalizedString(printer)))
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	if len(out) == 0 {
		out = []string{ve.Error()}
	}
	return out
}

// normalizeYAML converts map[any]any (possible for non-string keys) into map[string]any.
func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, vv := range t {
			m[k] = normalizeYAML(vv)
		}
		return m
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, vv := range t {
			m[fmt.Sprint(k)] = normalizeYAML(vv)
		}
		return m
	case []any:
		for i := range t {
			t[i] = normalizeYAML(t[i])
		}
		return t
	default:
		return v
	}
}
