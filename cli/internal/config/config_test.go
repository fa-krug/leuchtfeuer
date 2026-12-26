package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedSchemaMatchesContract(t *testing.T) {
	contract := filepath.Join("..", "..", "..", "contracts", "leuchtfeuer-config.schema.json")
	want, err := os.ReadFile(contract)
	if os.IsNotExist(err) {
		t.Skip("contract not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, SchemaJSON()) {
		t.Fatalf("embedded schema differs from %s; run `go generate ./...`", contract)
	}
}

const full = `
version: 1
server: https://leuchtfeuer.example.com
tools:
  ruff: {enabled: true, args: ["--select", "E,F"], config: ruff.toml, paths: [src]}
  biome: {enabled: false}
paths:
  include: [src, tests]
  exclude: ["**/generated/**"]
ignore:
  - rule: "ruff:S101"
    paths: ["tests/**"]
    reason: asserts are fine in tests
reports:
  junit: ["reports/*.xml"]
  coverage:
    - {format: cobertura, path: coverage.xml}
sarif_import:
  - {tool: my-scanner, path: out.sarif, category: sast}
secrets: {full_history: true}
sbom: {enabled: false}
wait: {timeout_seconds: 60}
dast:
  target: https://staging.example.com
  modes: [passive, active]
  exclude: [/logout]
  scans: [zap, authcheck]
  identities:
    - {name: alice, method: form, url: /login, username: alice, password_env: LF_DAST_ALICE_PASSWORD}
`

func TestParseFull(t *testing.T) {
	c, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if en, set := c.ToolEnabled("ruff"); !en || !set {
		t.Fatal("ruff should be enabled")
	}
	if en, set := c.ToolEnabled("biome"); en || !set {
		t.Fatal("biome should be disabled")
	}
	if _, set := c.ToolEnabled("bandit"); set {
		t.Fatal("bandit not configured")
	}
	if c.WaitTimeout() != 60 || c.SBOMEnabled() || !c.Secrets.FullHistory {
		t.Fatalf("unexpected: %+v", c)
	}
	if got := c.IncludePaths(); len(got) != 2 {
		t.Fatalf("include: %v", got)
	}
	if c.Ignore[0].Reason == "" || c.Reports.Coverage[0].Format != "cobertura" || c.SARIFImport[0].Tool != "my-scanner" {
		t.Fatalf("unexpected: %+v", c)
	}
	if d := c.DAST; d == nil || d.Target != "https://staging.example.com" || len(d.Modes) != 2 || d.Identities[0].PasswordEnv != "LF_DAST_ALICE_PASSWORD" {
		t.Fatalf("dast: %+v", c.DAST)
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.WaitTimeout() != DefaultWaitTimeout || !c.SBOMEnabled() || c.IncludePaths()[0] != "." {
		t.Fatalf("defaults wrong: %+v", c)
	}
}

func TestInvalid(t *testing.T) {
	cases := map[string]string{
		"missing version":   "tools: {}\n",
		"wrong version":     "version: 2\n",
		"unknown key":       "version: 1\nfoo: bar\n",
		"ignore w/o reason": "version: 1\nignore:\n  - rule: ruff:S101\n",
		"short reason":      "version: 1\nignore:\n  - {rule: x, reason: ab}\n",
		"bad coverage fmt":  "version: 1\nreports: {coverage: [{format: jacoco, path: x}]}\n",
		"bad tool name":     "version: 1\nsarif_import: [{tool: My Tool, path: x}]\n",
		"negative timeout":  "version: 1\nwait: {timeout_seconds: -1}\n",
		"yaml syntax":       "version: [1\n",
		"empty":             "",
		"tool unknown prop": "version: 1\ntools: {ruff: {enable: true}}\n",
		"dast w/o target":   "version: 1\ndast: {modes: [passive]}\n",
		"dast bad target":   "version: 1\ndast: {target: ftp://staging.example.com}\n",
		"dast bad mode":     "version: 1\ndast: {target: https://s.example.com, modes: [aggressive]}\n",
		"dast secret value": "version: 1\ndast: {target: https://s.example.com, identities: [{name: a, method: bearer, token: x}]}\n",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(doc))
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected validation error, got %v", err)
			}
			if !strings.Contains(err.Error(), "invalid .leuchtfeuer.yml") {
				t.Fatal(err)
			}
		})
	}
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	if Find(dir) != "" {
		t.Fatal("no file expected")
	}
	p := filepath.Join(dir, ".leuchtfeuer.yaml")
	if err := os.WriteFile(p, []byte("version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if Find(dir) != p {
		t.Fatal("should find .yaml")
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
}
