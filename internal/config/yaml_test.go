package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFromFileYAMLAndEnvPrecedence(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "aegis.yaml")
	yamlContent := `
ollama:
  base_url: "http://yaml-host:11434"
  model: "yaml-model"
  reasoning_model: "yaml-reasoning"
llm:
  backend: "ollama"
  embedded:
    n_ctx: 4096
    n_threads: 4
cadence:
  agent_regularity_threshold: 0.90
  human_jitter_threshold: 0.20
  min_packets_for_analysis: 25
alerts:
  min_severity: "high"
  webhook_enabled: true
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("OLLAMA_URL", "http://env-override:11434")
	t.Setenv("AEGIS_MODEL", "env-model")

	cfg, err := FromFile(yamlPath)
	if err != nil {
		t.Fatalf("FromFile YAML failed: %v", err)
	}
	if cfg.Ollama.BaseURL != "http://env-override:11434" {
		t.Errorf("expected env OLLAMA_URL override, got %s", cfg.Ollama.BaseURL)
	}
	if cfg.Ollama.Model != "env-model" {
		t.Errorf("expected env AEGIS_MODEL override, got %s", cfg.Ollama.Model)
	}
	if cfg.Ollama.ReasoningModel != "yaml-reasoning" {
		t.Errorf("expected yaml reasoning_model when env unset, got %s", cfg.Ollama.ReasoningModel)
	}
	if cfg.LLM.Backend != "ollama" {
		t.Errorf("expected llm.backend ollama, got %s", cfg.LLM.Backend)
	}
	if cfg.LLM.Embedded.NCtx != 4096 || cfg.LLM.Embedded.NThreads != 4 {
		t.Errorf("unexpected embedded config: %+v", cfg.LLM.Embedded)
	}
	if cfg.Cadence.AgentRegularityThreshold != 0.90 || cfg.Cadence.MinPacketsForAnalysis != 25 {
		t.Errorf("unexpected cadence config: %+v", cfg.Cadence)
	}
	if cfg.Alerts.MinSeverity != "high" || !cfg.Alerts.WebhookEnabled {
		t.Errorf("unexpected alerts config: %+v", cfg.Alerts)
	}
}

func TestParseYAMLListsAndComments(t *testing.T) {
	input := `
# Rule file
id: CUSTOM-001
name: "Test Rule" # inline comment
tags:
  - cadence
  - custom
iat_range_ms: [10, 200]
enabled: true
`
	parsed, err := ParseYAML(input)
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if parsed["id"] != "CUSTOM-001" {
		t.Errorf("unexpected id: %v", parsed["id"])
	}
	tags, ok := parsed["tags"].([]interface{})
	if !ok || len(tags) != 2 || tags[0] != "cadence" || tags[1] != "custom" {
		t.Errorf("unexpected tags: %#v", parsed["tags"])
	}
	iatRange, ok := parsed["iat_range_ms"].([]interface{})
	if !ok || len(iatRange) != 2 {
		t.Errorf("unexpected iat_range_ms: %#v", parsed["iat_range_ms"])
	}
}

func TestEnsureDirsPermissions(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Capture.PcapDir = filepath.Join(dir, "pcap")
	cfg.Cadence.ITTProfilesDir = filepath.Join(dir, "profiles")
	cfg.Rules.RulesDir = filepath.Join(dir, "rules")
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "alerts", "alerts.jsonl")

	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs error: %v", err)
	}
	info, err := os.Stat(cfg.Capture.PcapDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("expected owner-only permissions (0700), got %o", info.Mode().Perm())
	}
}
