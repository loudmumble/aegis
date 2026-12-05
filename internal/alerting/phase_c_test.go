package alerting

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
)

func TestAllowlistSuppressionCIDRSNIPortProcess(t *testing.T) {
	al := config.AllowlistConfig{
		CIDRs:     []string{"10.10.0.0/16"},
		IPs:       []string{"192.0.2.5"},
		Ports:     []int{9090},
		SNIs:      []string{"*.internal.corp", "metrics.example.com"},
		Processes: []string{"prometheus"},
	}

	if !IsAllowlisted(al, "10.10.1.5:50000 → 198.51.100.1:443 (tcp)", "", "") {
		t.Error("expected CIDR 10.10.0.0/16 to be allowlisted")
	}
	if !IsAllowlisted(al, "172.16.0.1:50000 → 192.0.2.5:443 (tcp)", "", "") {
		t.Error("expected exact IP to be allowlisted")
	}
	if !IsAllowlisted(al, "172.16.0.1:50000 → 198.51.100.1:9090 (tcp)", "", "") {
		t.Error("expected port 9090 to be allowlisted")
	}
	if !IsAllowlisted(al, "172.16.0.1:50000 → 198.51.100.1:443 (tcp)", "api.internal.corp", "") {
		t.Error("expected wildcard SNI *.internal.corp to be allowlisted")
	}
	if !IsAllowlisted(al, "172.16.0.1:50000 → 198.51.100.1:443 (tcp)", "", "prometheus") {
		t.Error("expected process prometheus to be allowlisted")
	}
	if IsAllowlisted(al, "172.16.0.1:50000 → 198.51.100.1:443 (tcp)", "evil.example.net", "curl") {
		t.Error("expected non-matching flow NOT to be allowlisted")
	}
}

func TestAlertCooldownDeduplication(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	cfg.ConsoleEnabled = false
	cfg.JSONLogEnabled = false
	cfg.CooldownSeconds = 60.0
	p := NewAlertPipeline(cfg)

	match := []detection.RuleMatch{
		{
			Rule:     detection.Rule{ID: "AEGIS-001", Name: "Test", Severity: "high"},
			FlowKey:  "10.0.0.1:1234 → 10.0.0.2:443 (tcp)",
			Severity: "high",
		},
	}
	first := p.Process(nil, match, nil)
	second := p.Process(nil, match, nil)
	if len(first) != 1 {
		t.Fatalf("expected 1 alert on first call, got %d", len(first))
	}
	if len(second) != 0 {
		t.Fatalf("expected 0 alerts within cooldown window, got %d", len(second))
	}
}

func TestECSAndCEFOutputFormats(t *testing.T) {
	dir := t.TempDir()
	match := []detection.RuleMatch{
		{
			Rule:     detection.Rule{ID: "AEGIS-002", Name: "Agent|Test", Severity: "critical"},
			FlowKey:  "10.0.0.1:1234 → 10.0.0.2:443 (tcp)",
			Severity: "critical",
			Details:  "cv=0.05 detected",
		},
	}

	// ECS
	ecsPath := filepath.Join(dir, "alerts.ecs.jsonl")
	cfgECS := config.DefaultAlertConfig()
	cfgECS.ConsoleEnabled = false
	cfgECS.JSONLogPath = ecsPath
	cfgECS.OutputFormat = "ecs"
	NewAlertPipeline(cfgECS).Process(nil, match, nil)

	rawECS, err := os.ReadFile(ecsPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]interface{}
	if err := json.Unmarshal(rawECS, &parsed); err != nil {
		t.Fatalf("invalid ECS JSON: %v", err)
	}
	if _, ok := parsed["@timestamp"]; !ok {
		t.Error("expected @timestamp in ECS output")
	}
	if _, ok := parsed["ecs"]; !ok {
		t.Error("expected ecs metadata in ECS output")
	}

	// CEF
	cefPath := filepath.Join(dir, "alerts.cef.log")
	cfgCEF := config.DefaultAlertConfig()
	cfgCEF.ConsoleEnabled = false
	cfgCEF.JSONLogPath = cefPath
	cfgCEF.OutputFormat = "cef"
	NewAlertPipeline(cfgCEF).Process(nil, match, nil)

	rawCEF, err := os.ReadFile(cefPath)
	if err != nil {
		t.Fatal(err)
	}
	cefStr := string(rawCEF)
	if !strings.HasPrefix(cefStr, "CEF:0|Aegis|BehavioralIDS|0.3.0|") {
		t.Errorf("unexpected CEF header: %s", cefStr)
	}
	if !strings.Contains(cefStr, `Agent\|Test`) || !strings.Contains(cefStr, `cv\=0.05`) {
		t.Errorf("expected CEF escaping for '|' and '=', got: %s", cefStr)
	}
}
