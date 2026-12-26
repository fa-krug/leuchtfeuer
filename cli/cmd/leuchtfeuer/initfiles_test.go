package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fa-krug/leuchtfeuer/cli/internal/api"
)

func TestConfigRule(t *testing.T) {
	tests := []struct {
		name, old string
		ok        bool
		why       string
	}{
		{name: "generated", old: generatedConfig, ok: true, why: "only generated settings"},
		{name: "comments do not count", old: generatedConfig + "# server: https://x.example\n", ok: true},
		{name: "older generated defaults", old: generatedConfig + "sbom:\n  enabled: true\nwait:\n  timeout_seconds: 300\nreports:\n  junit: []\n", ok: true},
		{name: "offline excludes", old: strings.Replace(generatedConfig, `"**/node_modules/**"`, `"dist/**"`, 1), ok: true},
		{name: "a tool the catalog dropped", old: strings.Replace(generatedConfig, "  ruff:", "  oldtool:\n    enabled: true\n  ruff:", 1), ok: true},
		{name: "no header", old: "version: 1\n", why: "no generated header"},
		{name: "server", old: generatedConfig + "server: https://lf.example\n", why: "your settings server"},
		{name: "tool args", old: strings.Replace(generatedConfig, "  ruff:\n    enabled: true\n", "  ruff:\n    enabled: true\n    args: [\"--select\", \"E\"]\n", 1), why: "tools.ruff.args"},
		{name: "tool switched off", old: strings.Replace(generatedConfig, "  ruff:\n    enabled: true\n", "  ruff:\n    enabled: false\n", 1), why: "tools.ruff.enabled"},
		{name: "own exclude", old: strings.Replace(generatedConfig, `"**/node_modules/**"`, `"legacy/**"`, 1), why: "paths.exclude"},
		{name: "full history", old: strings.Replace(generatedConfig, "full_history: false", "full_history: true", 1), why: "secrets.full_history"},
		{name: "ignore rule", old: strings.Replace(generatedConfig, "ignore: []", "ignore:\n  - rule: \"ruff:S101\"\n    reason: tests", 1), why: "ignore"},
		{name: "invalid", old: generatedConfig + "tools: [\n", why: "not valid YAML"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, why := configRule(generatedConfig)([]byte(tt.old))
			if ok != tt.ok || !strings.Contains(why, tt.why) {
				t.Fatalf("got %v %q, want %v %q", ok, why, tt.ok, tt.why)
			}
		})
	}
}

func TestSkillRule(t *testing.T) {
	tests := []struct {
		name, old string
		ok        bool
		why       string
	}{
		{name: "generated", old: generatedSkill, ok: true, why: "it has the generated-by line"},
		{name: "windows line ends", old: strings.ReplaceAll(generatedSkill, "\n", "\r\n"), ok: true},
		{name: "byte order mark", old: "\ufeff" + generatedSkill, ok: true},
		{name: "quoted value", old: strings.Replace(generatedSkill, "generated-by: leuchtfeuer init", `generated-by: "leuchtfeuer init"`, 1), ok: true},
		{name: "no frontmatter", old: "# Leuchtfeuer\n\ngenerated-by: leuchtfeuer init\n", why: "your own version: it has no generated-by line"},
		{name: "line deleted", old: strings.Replace(generatedSkill, "metadata:\n  generated-by: leuchtfeuer init\n", "", 1), why: "no generated-by line"},
		{name: "marker only in the body", old: "---\nname: leuchtfeuer\n---\n\nmetadata:\n  generated-by: leuchtfeuer init\n", why: "no generated-by line"},
		{name: "marker not under metadata", old: strings.Replace(generatedSkill, "metadata:\n  generated-by", "generated-by", 1), why: "no generated-by line"},
		{name: "another generator", old: strings.Replace(generatedSkill, "leuchtfeuer init", "someone else", 1), why: "no generated-by line"},
		{name: "unclosed frontmatter", old: "---\nmetadata:\n  generated-by: leuchtfeuer init\n", why: "no generated-by line"},
		{name: "frontmatter not at the start", old: "\n" + generatedSkill, why: "no generated-by line"},
		{name: "invalid YAML", old: "---\nmetadata: [\n  generated-by: leuchtfeuer init\n---\n", why: "not valid YAML"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, why := skillRule([]byte(tt.old))
			if ok != tt.ok || !strings.Contains(why, tt.why) {
				t.Fatalf("got %v %q, want %v %q", ok, why, tt.ok, tt.why)
			}
		})
	}
}

// TestSkillRuleContract: the skill the server sends (contracts/agent-skill.md) counts as init's.
func TestSkillRuleContract(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "agent-skill.md"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("contracts/agent-skill.md is not in this checkout")
	}
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := skillRule(b); !ok {
		t.Fatalf("the contract's skill is not recognised as generated: %s", why)
	}
}

func TestFileRuleAgentSkill(t *testing.T) {
	own := []byte("# Our notes\n")
	tests := []struct {
		name  string
		path  string
		force bool
		ok    bool
	}{
		{name: "claude skill, own version", path: claudeSkillFile},
		{name: "agents skill, own version", path: agentsSkillFile},
		{name: "claude skill with --force", path: claudeSkillFile, force: true, ok: true},
		{name: "a skill elsewhere is not ours", path: ".claude/skills/other/SKILL.md"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := fileRule(api.File{Path: tt.path, Content: generatedSkill}, githubCIFile, configFile, tt.force)
			if ok, _ := rule(own); ok != tt.ok {
				t.Fatalf("own file replaced %v, want %v", ok, tt.ok)
			}
			if ok, _ := rule([]byte(generatedSkill)); ok != (tt.force || isAgentSkillFile(tt.path)) {
				t.Fatalf("generated file replaced %v", ok)
			}
		})
	}
}

func TestDiffStat(t *testing.T) {
	tests := []struct{ old, cur, want string }{
		{"", "a\n", "1 line"},
		{"", "a\nb\n", "2 lines"},
		{"a\nb\n", "a\nc\nd\n", "+2 -1 lines"},
		{"a\nb\n", "b\na\n", "reordered"},
	}
	for _, tt := range tests {
		if got := diffStat(tt.old, tt.cur); got != tt.want {
			t.Errorf("diffStat(%q, %q) = %q, want %q", tt.old, tt.cur, got, tt.want)
		}
	}
}

func TestUpdatePrettierIgnore(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		ok    bool
		want  string
	}{
		{name: "no prettier", files: map[string]string{"package.json": `{"scripts":{"lint":"eslint ."}}`}},
		{name: "config without a check script", files: map[string]string{".prettierrc": "{}", "package.json": `{"scripts":{"lint":"eslint ."}}`}},
		{name: "config and prettier script", files: map[string]string{".prettierrc.json": "{}", "package.json": `{"scripts":{"fmt":"prettier --check ."}}`},
			ok: true, want: prettierMarker + "\n.leuchtfeuer.yml\n"},
		{name: "package.json key and format:check", files: map[string]string{"package.json": `{"prettier":{},"scripts":{"format:check":"x"}}`},
			ok: true, want: prettierMarker + "\n.leuchtfeuer.yml\n"},
		{name: "already listed", files: map[string]string{".prettierignore": "/.leuchtfeuer.yml\n"}, ok: true, want: "/.leuchtfeuer.yml\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for p, c := range tt.files {
				if err := os.WriteFile(filepath.Join(root, p), []byte(c), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, ok, err := updatePrettierIgnore(root, []string{".leuchtfeuer.yml"})
			if err != nil || ok != tt.ok {
				t.Fatalf("ok %v, err %v", ok, err)
			}
			b, _ := os.ReadFile(filepath.Join(root, ".prettierignore"))
			if string(b) != tt.want {
				t.Fatalf(".prettierignore %q, want %q", b, tt.want)
			}
		})
	}
}
