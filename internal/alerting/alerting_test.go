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

func TestNewAlertPipeline(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	pipeline := NewAlertPipeline(cfg)
	if pipeline == nil {
		t.Fatal("expected non-nil pipeline")
	}
	if pipeline.alertCounter != 0 {
		t.Error("expected initial counter 0")
	}
}

func TestProcessNoMatches(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	pipeline := NewAlertPipeline(cfg)
	alerts := pipeline.Process(nil, nil, nil)
	if len(alerts) != 0 {
		t.Errorf("expected 0 alerts, got %d", len(alerts))
	}
}

func TestProcessWithMatches(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogPath = filepath.Join(dir, "alerts.jsonl")
	pipeline := NewAlertPipeline(cfg)

	cadenceResults := []*detection.CadenceResult{
		{
			FlowKeyStr:     "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Classification: detection.ClassificationAgent,
			Confidence:     0.85,
			Evidence:       []string{"low CV"},
		},
	}
	ruleMatches := []detection.RuleMatch{
		{
			Rule:              detection.Rule{ID: "AEGIS-001", Name: "LLM Streaming", Severity: "medium"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			MatchedConditions: []string{"cv=0.067"},
			Severity:          "medium",
			Details:           "test details",
		},
	}

	alerts := pipeline.Process(cadenceResults, ruleMatches, nil)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].Severity != "medium" {
		t.Errorf("expected severity medium, got %s", alerts[0].Severity)
	}
	if alerts[0].Title != "LLM Streaming" {
		t.Errorf("expected title 'LLM Streaming', got %s", alerts[0].Title)
	}
	if !strings.HasPrefix(alerts[0].AlertID, "AEGIS-") {
		t.Errorf("expected alert ID starting with AEGIS-, got %s", alerts[0].AlertID)
	}
}

func TestProcessMultipleSeverities(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogPath = filepath.Join(dir, "alerts.jsonl")
	pipeline := NewAlertPipeline(cfg)

	ruleMatches := []detection.RuleMatch{
		{
			Rule:              detection.Rule{ID: "AEGIS-001", Name: "Medium Rule", Severity: "medium"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			MatchedConditions: []string{"cond1"},
			Severity:          "medium",
		},
		{
			Rule:              detection.Rule{ID: "AEGIS-002", Name: "High Rule", Severity: "high"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			MatchedConditions: []string{"cond2"},
			Severity:          "high",
		},
	}

	alerts := pipeline.Process(nil, ruleMatches, nil)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert (grouped), got %d", len(alerts))
	}
	// Should use highest severity
	if alerts[0].Severity != "high" {
		t.Errorf("expected severity high, got %s", alerts[0].Severity)
	}
}

func TestProcessWithVerdict(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogPath = filepath.Join(dir, "alerts.jsonl")
	pipeline := NewAlertPipeline(cfg)

	ruleMatches := []detection.RuleMatch{
		{
			Rule:              detection.Rule{ID: "AEGIS-001", Name: "Test", Severity: "medium"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Severity:          "medium",
			MatchedConditions: []string{"test"},
		},
	}
	verdict := &detection.ThreatVerdict{
		Severity:       "high",
		Classification: "agentic_attack",
		Summary:        "test verdict",
	}

	alerts := pipeline.Process(nil, ruleMatches, verdict)
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].ThreatVerdict == nil {
		t.Error("expected threat verdict in alert")
	}
}

func TestProcessMinSeverityFilter(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	cfg.MinSeverity = "high"
	cfg.JSONLogEnabled = false
	pipeline := NewAlertPipeline(cfg)

	ruleMatches := []detection.RuleMatch{
		{
			Rule:              detection.Rule{ID: "AEGIS-001", Name: "Low Rule", Severity: "low"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Severity:          "low",
			MatchedConditions: []string{"test"},
		},
	}

	alerts := pipeline.Process(nil, ruleMatches, nil)
	if len(alerts) != 0 {
		t.Errorf("expected 0 alerts (filtered by min severity), got %d", len(alerts))
	}
}

func TestWriteJSONLog(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogPath = filepath.Join(dir, "test-alerts.jsonl")
	pipeline := NewAlertPipeline(cfg)

	ruleMatches := []detection.RuleMatch{
		{
			Rule:              detection.Rule{ID: "AEGIS-001", Name: "Test", Severity: "medium"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Severity:          "medium",
			MatchedConditions: []string{"test"},
		},
	}

	pipeline.Process(nil, ruleMatches, nil)

	data, err := os.ReadFile(cfg.JSONLogPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty log file")
	}

	// Verify it's valid JSONL
	var alert Alert
	if err := json.Unmarshal(data[:len(data)-1], &alert); err != nil {
		t.Errorf("invalid JSON in log: %v", err)
	}
}

func TestAlertCounter(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogEnabled = false
	pipeline := NewAlertPipeline(cfg)

	for i := 0; i < 3; i++ {
		ruleMatches := []detection.RuleMatch{
			{
				Rule:              detection.Rule{ID: "AEGIS-001", Name: "Test", Severity: "medium"},
				FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
				Severity:          "medium",
				MatchedConditions: []string{"test"},
			},
		}
		pipeline.Process(nil, ruleMatches, nil)
	}

	if pipeline.alertCounter != 3 {
		t.Errorf("expected counter 3, got %d", pipeline.alertCounter)
	}
}

func TestAlertEvidence(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogEnabled = false
	pipeline := NewAlertPipeline(cfg)

	cadenceResults := []*detection.CadenceResult{
		{
			FlowKeyStr: "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Evidence:   []string{"cadence evidence"},
		},
	}
	ruleMatches := []detection.RuleMatch{
		{
			Rule:              detection.Rule{ID: "AEGIS-001", Name: "Test", Severity: "medium"},
			FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			MatchedConditions: []string{"rule condition"},
			Severity:          "medium",
		},
	}

	alerts := pipeline.Process(cadenceResults, ruleMatches, nil)
	if len(alerts) != 1 {
		t.Fatal("expected 1 alert")
	}
	if len(alerts[0].Evidence) < 2 {
		t.Errorf("expected at least 2 evidence items, got %d", len(alerts[0].Evidence))
	}
}

func TestSeverityOrderMap(t *testing.T) {
	if SeverityOrder["critical"] != 0 {
		t.Error("critical should be 0")
	}
	if SeverityOrder["info"] != 4 {
		t.Error("info should be 4")
	}
}
