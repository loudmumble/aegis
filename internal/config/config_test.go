package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultOllamaConfig(t *testing.T) {
	cfg := DefaultOllamaConfig()
	if cfg.BaseURL != "http://localhost:11434" {
		t.Errorf("expected default base URL, got %s", cfg.BaseURL)
	}
	if cfg.Model != "aegis-v2" {
		t.Errorf("expected default model aegis-v2, got %s", cfg.Model)
	}
	if cfg.ReasoningModel != "llama3.2:latest" {
		t.Errorf("expected default reasoning model, got %s", cfg.ReasoningModel)
	}
	if cfg.Temperature != 0.1 {
		t.Errorf("expected temperature 0.1, got %f", cfg.Temperature)
	}
	if cfg.Timeout != 120 {
		t.Errorf("expected timeout 120, got %d", cfg.Timeout)
	}
	if cfg.MaxTokens != 4096 {
		t.Errorf("expected max tokens 4096, got %d", cfg.MaxTokens)
	}
}

func TestDefaultOllamaConfigEnv(t *testing.T) {
	os.Setenv("OLLAMA_URL", "http://test:9999")
	os.Setenv("AEGIS_MODEL", "test-model")
	os.Setenv("AEGIS_REASONING_MODEL", "test-reasoning")
	defer func() {
		os.Unsetenv("OLLAMA_URL")
		os.Unsetenv("AEGIS_MODEL")
		os.Unsetenv("AEGIS_REASONING_MODEL")
	}()

	cfg := DefaultOllamaConfig()
	if cfg.BaseURL != "http://test:9999" {
		t.Errorf("expected env base URL, got %s", cfg.BaseURL)
	}
	if cfg.Model != "test-model" {
		t.Errorf("expected env model, got %s", cfg.Model)
	}
	if cfg.ReasoningModel != "test-reasoning" {
		t.Errorf("expected env reasoning model, got %s", cfg.ReasoningModel)
	}
}

func TestDefaultCaptureConfig(t *testing.T) {
	cfg := DefaultCaptureConfig()
	if cfg.Interface != "any" {
		t.Errorf("expected interface 'any', got %s", cfg.Interface)
	}
	if cfg.BPFFilter != "tcp" {
		t.Errorf("expected BPF filter 'tcp', got %s", cfg.BPFFilter)
	}
	if cfg.FlowTimeout != 30.0 {
		t.Errorf("expected flow timeout 30, got %f", cfg.FlowTimeout)
	}
	if cfg.SnapLength != 96 {
		t.Errorf("expected snap length 96, got %d", cfg.SnapLength)
	}
}

func TestDefaultCadenceConfig(t *testing.T) {
	cfg := DefaultCadenceConfig()
	if cfg.MinPacketsForAnalysis != 20 {
		t.Errorf("expected min packets 20, got %d", cfg.MinPacketsForAnalysis)
	}
	if cfg.AgentRegularityThreshold != 0.85 {
		t.Errorf("expected agent regularity 0.85, got %f", cfg.AgentRegularityThreshold)
	}
	if cfg.HumanJitterThreshold != 0.15 {
		t.Errorf("expected human jitter 0.15, got %f", cfg.HumanJitterThreshold)
	}
	if cfg.ITTWindowSize != 50 {
		t.Errorf("expected ITT window 50, got %d", cfg.ITTWindowSize)
	}
}

func TestDefaultRulesConfig(t *testing.T) {
	cfg := DefaultRulesConfig()
	if !cfg.BuiltinEnabled {
		t.Error("expected builtin enabled by default")
	}
	if cfg.RulesDir != "./aegis-data/rules" {
		t.Errorf("expected default rules dir, got %s", cfg.RulesDir)
	}
}

func TestDefaultAlertConfig(t *testing.T) {
	cfg := DefaultAlertConfig()
	if !cfg.ConsoleEnabled {
		t.Error("expected console enabled by default")
	}
	if !cfg.JSONLogEnabled {
		t.Error("expected JSON log enabled by default")
	}
	if cfg.WebhookEnabled {
		t.Error("expected webhook disabled by default")
	}
	if cfg.MinSeverity != "low" {
		t.Errorf("expected min severity 'low', got %s", cfg.MinSeverity)
	}
}

func TestDefaultLLMConfig(t *testing.T) {
	cfg := DefaultLLMConfig()
	if cfg.Backend != "auto" {
		t.Errorf("expected backend 'auto', got %s", cfg.Backend)
	}
	if cfg.Ollama.BaseURL == "" {
		t.Error("expected ollama config to be populated")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Ollama.BaseURL == "" {
		t.Error("expected ollama config populated")
	}
	if cfg.LLM.Backend != "auto" {
		t.Errorf("expected LLM backend 'auto', got %s", cfg.LLM.Backend)
	}
	if cfg.Capture.Interface != "any" {
		t.Errorf("expected capture interface 'any', got %s", cfg.Capture.Interface)
	}
	if !cfg.Rules.BuiltinEnabled {
		t.Error("expected builtin rules enabled")
	}
}

func TestFromFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	overlay := map[string]interface{}{
		"verbose": true,
		"ollama": map[string]interface{}{
			"base_url": "http://custom:1234",
			"model":    "custom-model",
		},
		"capture": map[string]interface{}{
			"interface":    "eth0",
			"flow_timeout": 60.0,
		},
	}
	data, _ := json.Marshal(overlay)
	os.WriteFile(cfgPath, data, 0o644)

	cfg, err := FromFile(cfgPath)
	if err != nil {
		t.Fatalf("FromFile error: %v", err)
	}
	if !cfg.Verbose {
		t.Error("expected verbose true")
	}
	if cfg.Ollama.BaseURL != "http://custom:1234" {
		t.Errorf("expected custom base URL, got %s", cfg.Ollama.BaseURL)
	}
	if cfg.Ollama.Model != "custom-model" {
		t.Errorf("expected custom model, got %s", cfg.Ollama.Model)
	}
	if cfg.Capture.Interface != "eth0" {
		t.Errorf("expected eth0, got %s", cfg.Capture.Interface)
	}
	if cfg.Capture.FlowTimeout != 60.0 {
		t.Errorf("expected flow timeout 60, got %f", cfg.Capture.FlowTimeout)
	}
	// LLM.Ollama should be synced
	if cfg.LLM.Ollama.BaseURL != "http://custom:1234" {
		t.Errorf("expected LLM.Ollama synced, got %s", cfg.LLM.Ollama.BaseURL)
	}
}

func TestFromFileNotFound(t *testing.T) {
	_, err := FromFile("/nonexistent/config.json")
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestFromFileInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.json")
	os.WriteFile(cfgPath, []byte("not json"), 0o644)

	_, err := FromFile(cfgPath)
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestEnsureDirs(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Capture.PcapDir = filepath.Join(dir, "pcap")
	cfg.Cadence.ITTProfilesDir = filepath.Join(dir, "profiles")
	cfg.Rules.RulesDir = filepath.Join(dir, "rules")
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "alerts", "alerts.jsonl")

	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs error: %v", err)
	}

	for _, d := range []string{
		cfg.Capture.PcapDir,
		cfg.Cadence.ITTProfilesDir,
		cfg.Rules.RulesDir,
		filepath.Dir(cfg.Alerts.JSONLogPath),
	} {
		if _, err := os.Stat(d); os.IsNotExist(err) {
			t.Errorf("directory not created: %s", d)
		}
	}
}

func TestEnsureDirsJSONLogDisabled(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Capture.PcapDir = filepath.Join(dir, "pcap")
	cfg.Cadence.ITTProfilesDir = filepath.Join(dir, "profiles")
	cfg.Rules.RulesDir = filepath.Join(dir, "rules")
	cfg.Alerts.JSONLogEnabled = false
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "nolog", "alerts.jsonl")

	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs error: %v", err)
	}
	// nolog dir should NOT be created
	if _, err := os.Stat(filepath.Join(dir, "nolog")); !os.IsNotExist(err) {
		t.Error("expected nolog dir to not exist when JSON log disabled")
	}
}

func TestToJSON(t *testing.T) {
	cfg := DefaultConfig()
	out, err := cfg.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON error: %v", err)
	}
	if out == "" {
		t.Error("expected non-empty JSON output")
	}
	// Verify it's valid JSON
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Errorf("ToJSON output is not valid JSON: %v", err)
	}
	if _, ok := parsed["ollama"]; !ok {
		t.Error("expected 'ollama' key in JSON output")
	}
}

func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	original := DefaultConfig()
	original.Verbose = true
	original.Ollama.Model = "roundtrip-model"

	data, _ := json.MarshalIndent(original, "", "  ")
	os.WriteFile(cfgPath, data, 0o644)

	loaded, err := FromFile(cfgPath)
	if err != nil {
		t.Fatalf("FromFile error: %v", err)
	}
	if loaded.Ollama.Model != "roundtrip-model" {
		t.Errorf("expected roundtrip-model, got %s", loaded.Ollama.Model)
	}
	if !loaded.Verbose {
		t.Error("expected verbose true after roundtrip")
	}
}
