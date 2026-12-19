package pipeline

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
)

type fakeLLM struct {
	available bool
	calls     int
	prompt    string
	model     string
	resp      map[string]interface{}
	err       error
}

func (f *fakeLLM) IsAvailable() bool { return f.available }
func (f *fakeLLM) GenerateJSON(prompt, system, model string) (map[string]interface{}, error) {
	f.calls++
	f.prompt, f.model = prompt, model
	return f.resp, f.err
}

func testConfig(t *testing.T) config.AegisConfig {
	cfg := config.DefaultConfig()
	dir := t.TempDir()
	cfg.Alerts.JSONLogPath = filepath.Join(dir, "alerts.jsonl")
	cfg.Rules.RulesDir = filepath.Join(dir, "rules")
	cfg.Cadence.ITTProfilesDir = filepath.Join(dir, "profiles")
	return cfg
}

func flows(t *testing.T, pattern string) []*capture.NetworkFlow {
	f, err := capture.GenerateTestFlows(pattern)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRunLLMPhase(t *testing.T) {
	cfg := testConfig(t)
	fake := &fakeLLM{available: true, resp: map[string]interface{}{
		"severity": "high", "classification": "suspicious_automation", "summary": "s",
		"intent_chains": []interface{}{map[string]interface{}{"chain_id": "c1", "attack_type": "recon", "steps": []interface{}{}}},
	}}
	res, err := Run(flows(t, "agent"), cfg, Options{LLM: fake, Source: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if fake.calls != 1 || res.LLMStatus != LLMCompleted || res.Verdict == nil || len(res.Verdict.IntentChains) != 1 {
		t.Fatalf("LLM phase not applied: calls=%d status=%s", fake.calls, res.LLMStatus)
	}
	if fake.model != cfg.Ollama.Model || !strings.Contains(fake.prompt, "--- Finding 1:") {
		t.Error("prompt/model not passed correctly")
	}
	if len(res.Alerts) != 1 || res.Alerts[0].ThreatVerdict == nil || res.Alerts[0].Source != "test" {
		t.Errorf("alerts should carry the verdict and source: %+v", res.Alerts)
	}
}

func TestRunLLMOnlyForSuspicious(t *testing.T) {
	fake := &fakeLLM{available: true}
	res, _ := Run(flows(t, "human"), testConfig(t), Options{LLM: fake})
	if fake.calls != 0 || res.LLMStatus != LLMNotNeeded {
		t.Errorf("LLM should not run without suspicious flows (calls=%d, %s)", fake.calls, res.LLMStatus)
	}
}

func TestRunSkipLLM(t *testing.T) {
	fake := &fakeLLM{available: true}
	res, _ := Run(flows(t, "agent"), testConfig(t), Options{LLM: fake, SkipLLM: true})
	if fake.calls != 0 || res.LLMStatus != LLMSkipped {
		t.Error("SkipLLM must not call the LLM")
	}
}

func TestRunLLMUnavailableAndFailure(t *testing.T) {
	res, _ := Run(flows(t, "agent"), testConfig(t), Options{LLM: &fakeLLM{available: false}})
	if res.LLMStatus != LLMUnavailable || res.Verdict != nil || len(res.Alerts) == 0 {
		t.Errorf("unavailable LLM should degrade gracefully: %s", res.LLMStatus)
	}
	res, _ = Run(flows(t, "agent"), testConfig(t), Options{LLM: &fakeLLM{available: true, err: errors.New("boom")}})
	if res.LLMStatus != LLMFailed || !strings.Contains(res.LLMError, "boom") {
		t.Errorf("LLM failure should be reported: %s %s", res.LLMStatus, res.LLMError)
	}
}

func TestRunHasNoSideEffects(t *testing.T) {
	cfg := testConfig(t)
	Run(flows(t, "agent"), cfg, Options{SkipLLM: true})
	if _, err := os.Stat(cfg.Alerts.JSONLogPath); err == nil {
		t.Error("Run must not write the alert log (routing is the caller's choice)")
	}
}

func TestRecordAnalysis(t *testing.T) {
	cfg := testConfig(t)
	res, _ := Run(flows(t, "mixed"), cfg, Options{SkipLLM: true, Source: "m"})
	if err := RecordAnalysis(cfg, res); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(AnalysesLogPath(cfg))
	if err != nil || !strings.Contains(string(data), `"source":"m"`) {
		t.Errorf("analysis record not written: %v %s", err, data)
	}
	cfg.Alerts.JSONLogEnabled = false
	os.Remove(AnalysesLogPath(cfg))
	RecordAnalysis(cfg, res)
	if _, err := os.Stat(AnalysesLogPath(cfg)); err == nil {
		t.Error("no analysis record when the JSON log is disabled")
	}
}

func TestRuleLoadErrorsSurface(t *testing.T) {
	cfg := testConfig(t)
	os.MkdirAll(cfg.Rules.RulesDir, 0o755)
	os.WriteFile(filepath.Join(cfg.Rules.RulesDir, "x.yaml"), []byte("id: X\nseverity: high\nconditions: {bogus: 1}\n"), 0o644)
	cfg.Detect.ResearchMode = true
	res, _ := Run(flows(t, "agent"), cfg, Options{SkipLLM: true})
	if len(res.RuleLoadErrors) != 1 {
		t.Errorf("expected one rule load error, got %v", res.RuleLoadErrors)
	}
}

func TestRulesOnlyRunInResearchMode(t *testing.T) {
	cfg := testConfig(t)
	res, _ := Run(flows(t, "agent"), cfg, Options{SkipLLM: true})
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "AEGIS-00") {
			t.Errorf("legacy rule %s fired outside research mode", f.RuleID)
		}
	}
	if res.ResearchMode {
		t.Error("research mode must be off by default")
	}
	cfg.Detect.ResearchMode = true
	res, _ = Run(flows(t, "agent"), cfg, Options{SkipLLM: true})
	found := false
	for _, f := range res.Findings {
		if strings.HasPrefix(f.RuleID, "AEGIS-00") {
			found = true
		}
	}
	if !found || !res.ResearchMode {
		t.Error("research mode should add legacy rule findings")
	}
}
