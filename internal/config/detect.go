package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// DetectConfig configures the detectors: LLM egress, operator behavior,
// beaconing, host correlation, flow tagging and allowlists.
type DetectConfig struct {
	// ResearchMode also runs the legacy token-cadence rules (AEGIS-001..009),
	// including the uncalibrated model-timing profiles. Off by default.
	ResearchMode bool `json:"research_mode" yaml:"research_mode"`
	// InternalNets are the CIDRs treated as your own hosts. Detections are
	// raised for internal hosts (egress, beaconing) and against internal
	// targets (operator behavior).
	InternalNets []string `json:"internal_nets" yaml:"internal_nets"`
	// StorePath is a SQLite file that keeps connection history and findings
	// across runs, so beaconing and correlation work across days. Empty
	// keeps state in memory for one run only.
	StorePath string `json:"store_path" yaml:"store_path"`
	// CalibrationFile overrides the built-in score calibration (from
	// `aegis calibrate`).
	CalibrationFile string `json:"calibration_file" yaml:"calibration_file"`

	Egress      EgressConfig      `json:"egress" yaml:"egress"`
	Operator    OperatorConfig    `json:"operator" yaml:"operator"`
	Beacon      BeaconConfig      `json:"beacon" yaml:"beacon"`
	Tagging     TaggingConfig     `json:"tagging" yaml:"tagging"`
	Allowlist   AllowlistConfig   `json:"allowlist" yaml:"allowlist"`
	Correlation CorrelationConfig `json:"correlation" yaml:"correlation"`
}

// EgressConfig configures the LLM egress detector.
type EgressConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// InventoryFile lists hosts approved to use LLM services (YAML).
	InventoryFile string `json:"inventory_file" yaml:"inventory_file"`
	// ProvidersFile adds or overrides LLM provider domains (YAML).
	ProvidersFile string `json:"providers_file" yaml:"providers_file"`
	// ProviderCIDRsFile maps provider names to IP ranges (YAML), used when
	// SNI and DNS are not visible (for example with Encrypted Client Hello).
	ProviderCIDRsFile string `json:"provider_cidrs_file" yaml:"provider_cidrs_file"`
	// JA4File lists JA4 client fingerprints of LLM/agent client libraries (YAML).
	JA4File string `json:"ja4_file" yaml:"ja4_file"`
	// AlertOnChatUI raises low-severity alerts (instead of info
	// observations) for unapproved use of consumer chat sites.
	AlertOnChatUI bool `json:"alert_on_chat_ui" yaml:"alert_on_chat_ui"`
	// StreamShape enables the classifier for LLM-like streams to unknown
	// endpoints (needs pcap input).
	StreamShape bool `json:"stream_shape" yaml:"stream_shape"`
}

// OperatorConfig configures the agent operator-behavior detector.
type OperatorConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// MinRequests is the fewest requests (or commands) a session needs.
	MinRequests int `json:"min_requests" yaml:"min_requests"`
	// MinSpanSeconds is the shortest session span analyzed.
	MinSpanSeconds float64 `json:"min_span_seconds" yaml:"min_span_seconds"`
	// SessionGapSeconds splits a source's activity into sessions.
	SessionGapSeconds float64 `json:"session_gap_seconds" yaml:"session_gap_seconds"`
	// RestSeconds is the gap that counts as a human rest.
	RestSeconds float64 `json:"rest_seconds" yaml:"rest_seconds"`
	// Threshold is the minimum agent score for a finding.
	Threshold float64 `json:"threshold" yaml:"threshold"`
}

// BeaconConfig configures beacon pair scoring.
type BeaconConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// MinConnections a source→destination pair needs before it is scored.
	MinConnections int `json:"min_connections" yaml:"min_connections"`
	// Threshold is the minimum beacon score (0–1) for a finding.
	Threshold float64 `json:"threshold" yaml:"threshold"`
	// LookbackDays is how much stored history is scored with each run.
	LookbackDays int `json:"lookback_days" yaml:"lookback_days"`
	// SkipServices are never beacon-scored (DNS lookups are periodic by nature).
	SkipServices []string `json:"skip_services" yaml:"skip_services"`
}

// TaggingConfig configures flow tagging, which removes media, bulk
// transfers and keepalives from timing analysis.
type TaggingConfig struct {
	MediaMinPPS        float64 `json:"media_min_pps" yaml:"media_min_pps"`
	MediaMaxMeanBytes  float64 `json:"media_max_mean_bytes" yaml:"media_max_mean_bytes"`
	BulkMinBytes       int64   `json:"bulk_min_bytes" yaml:"bulk_min_bytes"`
	KeepaliveMaxBytes  float64 `json:"keepalive_max_bytes" yaml:"keepalive_max_bytes"`
	KeepaliveMaxSizeSD float64 `json:"keepalive_max_size_sd" yaml:"keepalive_max_size_sd"`
}

// AllowlistConfig suppresses findings for known-good traffic.
type AllowlistConfig struct {
	// File is an optional YAML file with the same keys, merged with these.
	File string `json:"file" yaml:"file"`
	// Hosts are IPs or CIDRs (either side of a connection).
	Hosts []string `json:"hosts" yaml:"hosts"`
	// Domains match SNI, HTTP Host or DNS names; "*.example.com" matches
	// subdomains, "example.com" matches itself and subdomains.
	Domains []string `json:"domains" yaml:"domains"`
	// Ports are "port/proto" or "port" (any protocol), destination side.
	Ports []string `json:"ports" yaml:"ports"`
	// JA4 fingerprints to ignore.
	JA4 []string `json:"ja4" yaml:"ja4"`
}

// CorrelationConfig configures host correlation.
type CorrelationConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// WindowDays is how far apart signals on one host may be and still correlate.
	WindowDays int `json:"window_days" yaml:"window_days"`
	// SingleSignalSeverity is the severity of a finding that is not
	// corroborated by another detector on the same host.
	SingleSignalSeverity string `json:"single_signal_severity" yaml:"single_signal_severity"`
}

// DefaultDetectConfig returns the detector defaults.
func DefaultDetectConfig() DetectConfig {
	return DetectConfig{
		InternalNets: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10", "127.0.0.0/8", "::1/128"},
		Egress:       EgressConfig{Enabled: true, StreamShape: true},
		Operator: OperatorConfig{Enabled: true, MinRequests: 40, MinSpanSeconds: 300, SessionGapSeconds: 1800,
			RestSeconds: 120, Threshold: 0.5},
		Beacon: BeaconConfig{Enabled: true, MinConnections: 12, Threshold: 0.80, LookbackDays: 7,
			SkipServices: []string{"dns"}},
		Tagging: TaggingConfig{MediaMinPPS: 15, MediaMaxMeanBytes: 400, BulkMinBytes: 1 << 20,
			KeepaliveMaxBytes: 200, KeepaliveMaxSizeSD: 8},
		Allowlist:   AllowlistConfig{Ports: []string{"123/udp", "5353/udp", "1900/udp", "67/udp", "68/udp", "137/udp"}},
		Correlation: CorrelationConfig{Enabled: true, WindowDays: 7, SingleSignalSeverity: "low"},
	}
}

// Validate checks detector settings.
func (d *DetectConfig) Validate() error {
	for _, n := range d.InternalNets {
		if _, _, err := net.ParseCIDR(n); err != nil {
			return fmt.Errorf("detect.internal_nets: %q is not a CIDR", n)
		}
	}
	if d.Operator.MinRequests < 5 {
		return fmt.Errorf("detect.operator.min_requests must be >= 5")
	}
	if d.Operator.Threshold <= 0 || d.Operator.Threshold > 1 {
		return fmt.Errorf("detect.operator.threshold must be in (0, 1]")
	}
	if d.Operator.SessionGapSeconds <= d.Operator.RestSeconds {
		return fmt.Errorf("detect.operator.session_gap_seconds must exceed rest_seconds")
	}
	if d.Beacon.MinConnections < 4 {
		return fmt.Errorf("detect.beacon.min_connections must be >= 4")
	}
	if d.Beacon.Threshold <= 0 || d.Beacon.Threshold > 1 {
		return fmt.Errorf("detect.beacon.threshold must be in (0, 1]")
	}
	if d.Beacon.LookbackDays < 1 {
		return fmt.Errorf("detect.beacon.lookback_days must be >= 1")
	}
	if d.Correlation.WindowDays < 1 {
		return fmt.Errorf("detect.correlation.window_days must be >= 1")
	}
	ok := false
	for _, s := range ValidSeverities {
		if d.Correlation.SingleSignalSeverity == s {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("detect.correlation.single_signal_severity %q is not one of %v", d.Correlation.SingleSignalSeverity, ValidSeverities)
	}
	for _, h := range d.Allowlist.Hosts {
		if err := ValidHostOrCIDR(h); err != nil {
			return fmt.Errorf("detect.allowlist.hosts: %w", err)
		}
	}
	for _, p := range d.Allowlist.Ports {
		if _, _, err := ParsePortSpec(p); err != nil {
			return fmt.Errorf("detect.allowlist.ports: %w", err)
		}
	}
	return nil
}

// ValidHostOrCIDR accepts an IP address or CIDR.
func ValidHostOrCIDR(s string) error {
	if strings.Contains(s, "/") {
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("%q is not a CIDR", s)
		}
		return nil
	}
	if net.ParseIP(s) == nil {
		return fmt.Errorf("%q is not an IP address", s)
	}
	return nil
}

// ParsePortSpec parses "443/tcp", "123/udp" or "8080" (proto "" = any).
func ParsePortSpec(s string) (int, string, error) {
	port, proto := s, ""
	if i := strings.IndexByte(s, '/'); i >= 0 {
		port, proto = s[:i], strings.ToLower(s[i+1:])
		if proto != "tcp" && proto != "udp" {
			return 0, "", fmt.Errorf("%q: protocol must be tcp or udp", s)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return 0, "", fmt.Errorf("%q is not a port", s)
	}
	return n, proto, nil
}
