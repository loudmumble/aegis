// Package config provides configuration management for Aegis IDS.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// OllamaConfig holds Ollama LLM endpoint settings.
type OllamaConfig struct {
	BaseURL        string  `json:"base_url"`
	Model          string  `json:"model"`
	ReasoningModel string  `json:"reasoning_model"`
	Temperature    float64 `json:"temperature"`
	Timeout        int     `json:"timeout"`
	MaxTokens      int     `json:"max_tokens"`
}

// DefaultOllamaConfig returns an OllamaConfig with sensible defaults.
func DefaultOllamaConfig() OllamaConfig {
	baseURL := os.Getenv("OLLAMA_URL")
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}
	model := os.Getenv("AEGIS_MODEL")
	if model == "" {
		model = "aegis-v2"
	}
	reasoning := os.Getenv("AEGIS_REASONING_MODEL")
	if reasoning == "" {
		reasoning = "llama3.2:latest"
	}
	return OllamaConfig{
		BaseURL:        baseURL,
		Model:          model,
		ReasoningModel: reasoning,
		Temperature:    0.1,
		Timeout:        120,
		MaxTokens:      4096,
	}
}

// CaptureConfig controls packet capture behavior.
type CaptureConfig struct {
	Interface      string  `json:"interface"`
	BPFFilter      string  `json:"bpf_filter"`
	SnapLength     int     `json:"snap_length"`
	RingBufferSize int     `json:"ring_buffer_size"`
	FlowTimeout    float64 `json:"flow_timeout"`
	PcapDir        string  `json:"pcap_dir"`
}

// DefaultCaptureConfig returns a CaptureConfig with sensible defaults.
func DefaultCaptureConfig() CaptureConfig {
	return CaptureConfig{
		Interface:      "any",
		BPFFilter:      "tcp",
		SnapLength:     96,
		RingBufferSize: 10000,
		FlowTimeout:    30.0,
		PcapDir:        "./aegis-data/pcap",
	}
}

// CadenceConfig controls cadence analysis parameters.
type CadenceConfig struct {
	MinPacketsForAnalysis    int     `json:"min_packets_for_analysis"`
	IATBucketMs              float64 `json:"iat_bucket_ms"`
	HumanJitterThreshold     float64 `json:"human_jitter_threshold"`
	AgentRegularityThreshold float64 `json:"agent_regularity_threshold"`
	ITTWindowSize            int     `json:"itt_window_size"`
	ITTProfilesDir           string  `json:"itt_profiles_dir"`
	BaselineWindowSeconds    float64 `json:"baseline_window_seconds"`
	AnomalySensitivity       float64 `json:"anomaly_sensitivity"`
}

// DefaultCadenceConfig returns a CadenceConfig with sensible defaults.
func DefaultCadenceConfig() CadenceConfig {
	return CadenceConfig{
		MinPacketsForAnalysis:    20,
		IATBucketMs:              5.0,
		HumanJitterThreshold:     0.15,
		AgentRegularityThreshold: 0.85,
		ITTWindowSize:            50,
		ITTProfilesDir:           "./aegis-data/profiles",
		BaselineWindowSeconds:    300.0,
		AnomalySensitivity:       2.0,
	}
}

// RulesConfig controls detection rule loading.
type RulesConfig struct {
	RulesDir       string `json:"rules_dir"`
	BuiltinEnabled bool   `json:"builtin_enabled"`
}

// DefaultRulesConfig returns a RulesConfig with sensible defaults.
func DefaultRulesConfig() RulesConfig {
	return RulesConfig{
		RulesDir:       "./aegis-data/rules",
		BuiltinEnabled: true,
	}
}

// AllowlistConfig defines benign traffic exclusions to suppress false positives.
type AllowlistConfig struct {
	CIDRs     []string `json:"cidrs"`
	IPs       []string `json:"ips"`
	Ports     []int    `json:"ports"`
	SNIs      []string `json:"snis"`
	Processes []string `json:"processes"`
}

// DefaultAllowlistConfig returns an empty allowlist (opt-in suppression).
func DefaultAllowlistConfig() AllowlistConfig {
	return AllowlistConfig{}
}

// AlertConfig controls alert routing and output.
type AlertConfig struct {
	ConsoleEnabled  bool            `json:"console_enabled"`
	JSONLogEnabled  bool            `json:"json_log_enabled"`
	JSONLogPath     string          `json:"json_log_path"`
	WebhookURL      string          `json:"webhook_url"`
	WebhookEnabled  bool            `json:"webhook_enabled"`
	MinSeverity     string          `json:"min_severity"`
	CooldownSeconds float64         `json:"cooldown_seconds"`
	OutputFormat    string          `json:"output_format"` // "jsonl", "ecs", "cef"
	Allowlist       AllowlistConfig `json:"allowlist"`
}

// DefaultAlertConfig returns an AlertConfig with sensible defaults.
func DefaultAlertConfig() AlertConfig {
	return AlertConfig{
		ConsoleEnabled:  true,
		JSONLogEnabled:  true,
		JSONLogPath:     "./aegis-data/alerts.jsonl",
		WebhookURL:      "",
		WebhookEnabled:  false,
		MinSeverity:     "low",
		CooldownSeconds: 0.0,
		OutputFormat:    "jsonl",
		Allowlist:       DefaultAllowlistConfig(),
	}
}

// EmbeddedModelConfig holds configuration for an embedded GGUF model.
type EmbeddedModelConfig struct {
	ModelPath  string `json:"model_path"`
	NCtx       int    `json:"n_ctx"`
	NThreads   int    `json:"n_threads"`
	NGPULayers int    `json:"n_gpu_layers"`
	Verbose    bool   `json:"verbose"`
}

// DefaultEmbeddedModelConfig returns sensible defaults for embedded GGUF models.
func DefaultEmbeddedModelConfig() EmbeddedModelConfig {
	return EmbeddedModelConfig{
		ModelPath:  "",
		NCtx:       2048,
		NThreads:   0,
		NGPULayers: 0,
		Verbose:    false,
	}
}

// LLMConfig holds hybrid LLM backend configuration.
type LLMConfig struct {
	Backend  string              `json:"backend"` // "auto", "embedded", "ollama"
	Embedded EmbeddedModelConfig `json:"embedded"`
	Ollama   OllamaConfig        `json:"ollama"`
}

// DefaultLLMConfig returns a LLMConfig with sensible defaults.
func DefaultLLMConfig() LLMConfig {
	return LLMConfig{
		Backend:  "auto",
		Embedded: DefaultEmbeddedModelConfig(),
		Ollama:   DefaultOllamaConfig(),
	}
}

// AegisConfig is the top-level configuration for the Aegis IDS.
type AegisConfig struct {
	Ollama    OllamaConfig    `json:"ollama"`
	LLM       LLMConfig       `json:"llm"`
	Capture   CaptureConfig   `json:"capture"`
	Cadence   CadenceConfig   `json:"cadence"`
	Rules     RulesConfig     `json:"rules"`
	Alerts    AlertConfig     `json:"alerts"`
	Allowlist AllowlistConfig `json:"allowlist"`
	Verbose   bool            `json:"verbose"`
}

// DefaultConfig returns a fully initialized AegisConfig with defaults.
func DefaultConfig() AegisConfig {
	ollama := DefaultOllamaConfig()
	return AegisConfig{
		Ollama:  ollama,
		LLM:     LLMConfig{Backend: "auto", Embedded: DefaultEmbeddedModelConfig(), Ollama: ollama},
		Capture: DefaultCaptureConfig(),
		Cadence: DefaultCadenceConfig(),
		Rules:   DefaultRulesConfig(),
		Alerts:  DefaultAlertConfig(),
		Verbose: false,
	}
}

// applyEnvOverrides applies environment variables on top of loaded config so
// environment variables always take precedence over file values.
func applyEnvOverrides(cfg *AegisConfig) {
	if v := os.Getenv("OLLAMA_URL"); v != "" {
		cfg.Ollama.BaseURL = v
		cfg.LLM.Ollama.BaseURL = v
	}
	if v := os.Getenv("AEGIS_MODEL"); v != "" {
		cfg.Ollama.Model = v
		cfg.LLM.Ollama.Model = v
	}
	if v := os.Getenv("AEGIS_REASONING_MODEL"); v != "" {
		cfg.Ollama.ReasoningModel = v
		cfg.LLM.Ollama.ReasoningModel = v
	}
}

// FromFile loads configuration from a YAML or JSON file, overlaying on defaults,
// then applying environment variable overrides (env > file > defaults).
func FromFile(path string) (AegisConfig, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	parsed, err := ParseYAMLOrJSON(data)
	if err != nil {
		return cfg, err
	}
	jsonBytes, err := json.Marshal(parsed)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(jsonBytes, &cfg); err != nil {
		return cfg, err
	}
	// Sync LLM.Ollama with top-level Ollama: top-level ollama wins when present,
	// otherwise inherit llm.ollama if explicitly provided.
	_, topHasOllama := parsed["ollama"].(map[string]interface{})
	llmHasOllama := false
	if llmSection, ok := parsed["llm"].(map[string]interface{}); ok {
		if _, has := llmSection["ollama"].(map[string]interface{}); has {
			llmHasOllama = true
		}
	}
	if !topHasOllama && llmHasOllama {
		cfg.Ollama = cfg.LLM.Ollama
	} else {
		cfg.LLM.Ollama = cfg.Ollama
	}
	// Sync top-level allowlist into Alerts.Allowlist if provided
	if _, hasAllow := parsed["allowlist"].(map[string]interface{}); hasAllow {
		cfg.Alerts.Allowlist = cfg.Allowlist
	}
	applyEnvOverrides(&cfg)
	return cfg, nil
}

// EnsureDirs creates necessary data directories with owner-only permissions.
func (c *AegisConfig) EnsureDirs() error {
	dirs := []string{
		c.Capture.PcapDir,
		c.Cadence.ITTProfilesDir,
		c.Rules.RulesDir,
	}
	if c.Alerts.JSONLogEnabled {
		dirs = append(dirs, filepath.Dir(c.Alerts.JSONLogPath))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// ToJSON serializes the config to JSON.
func (c *AegisConfig) ToJSON() (string, error) {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}
