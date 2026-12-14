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
	defer func() {
		os.Unsetenv("OLLAMA_URL")
		os.Unsetenv("AEGIS_MODEL")
	}()

	cfg := DefaultOllamaConfig()
	if cfg.BaseURL != "http://test:9999" {
		t.Errorf("expected env base URL, got %s", cfg.BaseURL)
	}
	if cfg.Model != "test-model" {
		t.Errorf("expected env model, got %s", cfg.Model)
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
	if cfg.AgentRegularityThreshold != 0.70 {
		t.Errorf("expected agent regularity 0.70, got %f", cfg.AgentRegularityThreshold)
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

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Ollama.BaseURL == "" {
		t.Error("expected ollama config populated")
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

func TestEnsureDirsOnlyCreatesAlertLogDir(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Capture.PcapDir = filepath.Join(dir, "pcap")
	cfg.Rules.RulesDir = filepath.Join(dir, "rules")
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "alerts", "alerts.jsonl")
	if err := cfg.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "alerts")); err != nil {
		t.Error("expected alert log dir to be created")
	}
	for _, d := range []string{cfg.Capture.PcapDir, cfg.Rules.RulesDir} {
		if _, err := os.Stat(d); err == nil {
			t.Errorf("unexpected directory created: %s", d)
		}
	}
	cfg.Alerts.JSONLogEnabled = false
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "nolog", "alerts.jsonl")
	cfg.EnsureDirs()
	if _, err := os.Stat(filepath.Join(dir, "nolog")); !os.IsNotExist(err) {
		t.Error("expected nolog dir to not exist when JSON log disabled")
	}
}

func TestFromFileYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aegis.yaml")
	os.WriteFile(path, []byte(`
ollama:
  base_url: "http://yaml:1"
  model: "llama3.2:latest"
cadence:
  agent_regularity_threshold: 0.8
  human_jitter_threshold: 0.2
  min_packets_for_analysis: 30
alerts:
  json_log_path: "./x/alerts.jsonl"
  webhook_enabled: false
  min_severity: high
`), 0o644)
	t.Setenv("OLLAMA_URL", "")
	t.Setenv("AEGIS_MODEL", "")
	cfg, err := FromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Ollama.BaseURL != "http://yaml:1" || cfg.Cadence.MinPacketsForAnalysis != 30 ||
		cfg.Cadence.AgentRegularityThreshold != 0.8 || cfg.Alerts.MinSeverity != "high" {
		t.Errorf("YAML values not applied: %+v", cfg)
	}
	// Unset values keep defaults.
	if cfg.Cadence.ITTWindowSize != 50 || !cfg.Alerts.ConsoleEnabled {
		t.Error("expected defaults for keys not in file")
	}
}

func TestEnvOverridesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aegis.yaml")
	os.WriteFile(path, []byte("ollama:\n  base_url: http://file:1\n  model: file-model\n"), 0o644)
	t.Setenv("OLLAMA_URL", "http://env:2")
	t.Setenv("AEGIS_MODEL", "")
	cfg, err := FromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Ollama.BaseURL != "http://env:2" {
		t.Errorf("env should override file, got %s", cfg.Ollama.BaseURL)
	}
	if cfg.Ollama.Model != "file-model" {
		t.Errorf("file value should apply when env unset, got %s", cfg.Ollama.Model)
	}
}

func TestFromFileValidation(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown_key":  "alerts:\n  min_severty: high\n",
		"bad_severity": "alerts:\n  min_severity: urgent\n",
		"webhook_url":  "alerts:\n  webhook_enabled: true\n",
		"min_packets":  "cadence:\n  min_packets_for_analysis: 1\n",
	} {
		path := filepath.Join(dir, name+".yaml")
		os.WriteFile(path, []byte(body), 0o644)
		if _, err := FromFile(path); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestFromFileEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.yaml")
	os.WriteFile(path, nil, 0o644)
	cfg, err := FromFile(path)
	if err != nil {
		t.Fatalf("empty file should give defaults: %v", err)
	}
	if cfg.Cadence.MinPacketsForAnalysis != 20 {
		t.Error("expected defaults")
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
