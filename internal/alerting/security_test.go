package alerting

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
)

func TestValidateWebhookURLBlocksSSRF(t *testing.T) {
	blocked := []string{
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"http://169.254.169.254/latest/meta-data/",
		"http://0.0.0.0:8080/hook",
		"ftp://example.com/hook",
		"",
	}
	for _, u := range blocked {
		if err := ValidateWebhookURL(u); err == nil {
			t.Errorf("expected webhook URL %q to be blocked", u)
		}
	}

	if err := ValidateWebhookURL("https://hooks.example.com/aegis"); err != nil {
		t.Errorf("expected valid https webhook URL, got err: %v", err)
	}
}

func TestUnknownSeverityNotEscalatedToCritical(t *testing.T) {
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogEnabled = false
	cfg.MinSeverity = "low"
	p := NewAlertPipeline(cfg)

	matches := []detection.RuleMatch{
		{
			Rule:     detection.Rule{ID: "CUSTOM-X", Name: "Weird Severity", Severity: "unknown_typo"},
			FlowKey:  "10.0.0.1:1234 -> 10.0.0.2:443 (tcp)",
			Severity: "unknown_typo",
		},
	}
	alerts := p.Process(nil, matches, nil)
	if len(alerts) != 0 {
		t.Errorf("expected unknown severity (rank 4=info) to be filtered out below min_severity=low, got %d alerts (sev=%v)", len(alerts), alerts[0].Severity)
	}
}

func TestJSONLogPermissionsAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "alerts", "alerts.jsonl")
	cfg := config.DefaultAlertConfig()
	cfg.JSONLogEnabled = true
	cfg.JSONLogPath = logPath
	cfg.ConsoleEnabled = false
	p := NewAlertPipeline(cfg)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.Process(nil, []detection.RuleMatch{
				{
					Rule:     detection.Rule{ID: "AEGIS-001", Name: "Test", Severity: "high"},
					FlowKey:  "10.0.0.1:1234 -> 10.0.0.2:443 (tcp)",
					Severity: "high",
				},
			}, nil)
		}()
	}
	wg.Wait()

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("expected alert log file: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("expected owner-only 0600 permissions on alerts.jsonl, got %o", info.Mode().Perm())
	}
}
