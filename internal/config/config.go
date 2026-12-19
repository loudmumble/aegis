// Package config provides configuration management for Aegis IDS.
//
// Configuration is loaded from built-in defaults, then an optional YAML (or
// JSON, which is valid YAML) file, then environment variables, in that order:
// environment variables win over the file.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Environment variable names that override config values.
const (
	EnvOllamaURL = "OLLAMA_URL"
	EnvModel     = "AEGIS_MODEL"
)

// OllamaConfig holds Ollama LLM endpoint settings.
type OllamaConfig struct {
	BaseURL     string  `json:"base_url" yaml:"base_url"`
	Model       string  `json:"model" yaml:"model"`
	Temperature float64 `json:"temperature" yaml:"temperature"`
	Timeout     int     `json:"timeout" yaml:"timeout"`
	MaxTokens   int     `json:"max_tokens" yaml:"max_tokens"`
}

// DefaultOllamaConfig returns an OllamaConfig with defaults, with environment
// overrides applied.
func DefaultOllamaConfig() OllamaConfig {
	cfg := OllamaConfig{
		BaseURL:     "http://localhost:11434",
		Model:       "aegis-v2",
		Temperature: 0.1,
		Timeout:     120,
		MaxTokens:   4096,
	}
	cfg.applyEnv()
	return cfg
}

func (o *OllamaConfig) applyEnv() {
	if v := os.Getenv(EnvOllamaURL); v != "" {
		o.BaseURL = v
	}
	if v := os.Getenv(EnvModel); v != "" {
		o.Model = v
	}
}

// CaptureConfig controls packet capture and flow tracking.
type CaptureConfig struct {
	Interface   string  `json:"interface" yaml:"interface"`
	BPFFilter   string  `json:"bpf_filter" yaml:"bpf_filter"`
	SnapLength  int     `json:"snap_length" yaml:"snap_length"`
	FlowTimeout float64 `json:"flow_timeout" yaml:"flow_timeout"`
	PcapDir     string  `json:"pcap_dir" yaml:"pcap_dir"`
}

// DefaultCaptureConfig returns a CaptureConfig with sensible defaults.
func DefaultCaptureConfig() CaptureConfig {
	return CaptureConfig{
		Interface:   "any",
		BPFFilter:   "tcp",
		SnapLength:  96,
		FlowTimeout: 30.0,
		PcapDir:     "./aegis-data/pcap",
	}
}

// CadenceConfig controls cadence analysis parameters.
type CadenceConfig struct {
	MinPacketsForAnalysis    int     `json:"min_packets_for_analysis" yaml:"min_packets_for_analysis"`
	IATBucketMs              float64 `json:"iat_bucket_ms" yaml:"iat_bucket_ms"`
	HumanJitterThreshold     float64 `json:"human_jitter_threshold" yaml:"human_jitter_threshold"`
	AgentRegularityThreshold float64 `json:"agent_regularity_threshold" yaml:"agent_regularity_threshold"`
	ITTWindowSize            int     `json:"itt_window_size" yaml:"itt_window_size"`
	ITTProfilesDir           string  `json:"itt_profiles_dir" yaml:"itt_profiles_dir"`
}

// DefaultCadenceConfig returns a CadenceConfig with sensible defaults.
func DefaultCadenceConfig() CadenceConfig {
	return CadenceConfig{
		MinPacketsForAnalysis:    20,
		IATBucketMs:              5.0,
		HumanJitterThreshold:     0.15,
		AgentRegularityThreshold: 0.70,
		ITTWindowSize:            50,
		ITTProfilesDir:           "./aegis-data/profiles",
	}
}

// RulesConfig controls detection rule loading.
type RulesConfig struct {
	RulesDir       string `json:"rules_dir" yaml:"rules_dir"`
	BuiltinEnabled bool   `json:"builtin_enabled" yaml:"builtin_enabled"`
}

// DefaultRulesConfig returns a RulesConfig with sensible defaults.
func DefaultRulesConfig() RulesConfig {
	return RulesConfig{
		RulesDir:       "./aegis-data/rules",
		BuiltinEnabled: true,
	}
}

// AlertConfig controls alert routing and output.
type AlertConfig struct {
	ConsoleEnabled bool   `json:"console_enabled" yaml:"console_enabled"`
	JSONLogEnabled bool   `json:"json_log_enabled" yaml:"json_log_enabled"`
	JSONLogPath    string `json:"json_log_path" yaml:"json_log_path"`
	WebhookURL     string `json:"webhook_url" yaml:"webhook_url"`
	WebhookEnabled bool   `json:"webhook_enabled" yaml:"webhook_enabled"`
	MinSeverity    string `json:"min_severity" yaml:"min_severity"`
	// OutputFormat of the JSON alert log and webhook: native, ecs or ocsf.
	OutputFormat string `json:"output_format" yaml:"output_format"`
}

// DefaultAlertConfig returns an AlertConfig with sensible defaults.
func DefaultAlertConfig() AlertConfig {
	return AlertConfig{
		ConsoleEnabled: true,
		JSONLogEnabled: true,
		JSONLogPath:    "./aegis-data/alerts.jsonl",
		WebhookURL:     "",
		WebhookEnabled: false,
		MinSeverity:    "low",
		OutputFormat:   "native",
	}
}

// AegisConfig is the top-level configuration for the Aegis IDS.
type AegisConfig struct {
	Ollama  OllamaConfig  `json:"ollama" yaml:"ollama"`
	Capture CaptureConfig `json:"capture" yaml:"capture"`
	Cadence CadenceConfig `json:"cadence" yaml:"cadence"`
	Rules   RulesConfig   `json:"rules" yaml:"rules"`
	Alerts  AlertConfig   `json:"alerts" yaml:"alerts"`
	Detect  DetectConfig  `json:"detect" yaml:"detect"`
	Verbose bool          `json:"verbose" yaml:"verbose"`
}

// DefaultConfig returns a fully initialized AegisConfig with defaults and
// environment overrides applied.
func DefaultConfig() AegisConfig {
	return AegisConfig{
		Ollama:  DefaultOllamaConfig(),
		Capture: DefaultCaptureConfig(),
		Cadence: DefaultCadenceConfig(),
		Rules:   DefaultRulesConfig(),
		Alerts:  DefaultAlertConfig(),
		Detect:  DefaultDetectConfig(),
		Verbose: false,
	}
}

// FromFile loads configuration from a YAML or JSON file, overlaying it on the
// defaults. Environment variables are applied last and take precedence.
// Unknown keys are rejected so typos do not silently fall back to defaults.
func FromFile(path string) (AegisConfig, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("parsing %s: %w", path, err)
	}
	cfg.Ollama.applyEnv()
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Load returns DefaultConfig when path is empty, else FromFile(path).
func Load(path string) (AegisConfig, error) {
	if path == "" {
		cfg := DefaultConfig()
		return cfg, cfg.Validate()
	}
	return FromFile(path)
}

// ValidSeverities lists accepted severity names, most severe first.
var ValidSeverities = []string{"critical", "high", "medium", "low", "info"}

// Validate checks values that would otherwise cause silent misbehavior.
func (c *AegisConfig) Validate() error {
	ok := false
	for _, s := range ValidSeverities {
		if c.Alerts.MinSeverity == s {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("alerts.min_severity %q is not one of %v", c.Alerts.MinSeverity, ValidSeverities)
	}
	switch c.Alerts.OutputFormat {
	case "native", "ecs", "ocsf":
	default:
		return fmt.Errorf("alerts.output_format %q is not one of native, ecs, ocsf", c.Alerts.OutputFormat)
	}
	if c.Cadence.MinPacketsForAnalysis < 3 {
		return fmt.Errorf("cadence.min_packets_for_analysis must be >= 3")
	}
	if c.Cadence.ITTWindowSize < 5 {
		return fmt.Errorf("cadence.itt_window_size must be >= 5")
	}
	if c.Cadence.IATBucketMs <= 0 {
		return fmt.Errorf("cadence.iat_bucket_ms must be > 0")
	}
	if c.Capture.FlowTimeout <= 0 {
		return fmt.Errorf("capture.flow_timeout must be > 0")
	}
	if c.Alerts.WebhookEnabled && c.Alerts.WebhookURL == "" {
		return fmt.Errorf("alerts.webhook_enabled is true but alerts.webhook_url is empty")
	}
	if err := c.Detect.Validate(); err != nil {
		return err
	}
	return nil
}

// EnsureDirs creates the directory for the JSON alert log, if enabled.
// Other directories (rules, profiles, pcap) are only read or created by the
// features that use them.
func (c *AegisConfig) EnsureDirs() error {
	if c.Alerts.JSONLogEnabled {
		if err := os.MkdirAll(filepath.Dir(c.Alerts.JSONLogPath), 0o755); err != nil {
			return err
		}
	}
	if c.Detect.StorePath != "" {
		if err := os.MkdirAll(filepath.Dir(c.Detect.StorePath), 0o755); err != nil {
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

// ToYAML serializes the config to YAML.
func (c *AegisConfig) ToYAML() (string, error) {
	data, err := yaml.Marshal(c)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
