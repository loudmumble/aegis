package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
)

func TestCustomRulesYAMLAndJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(`
- id: Y-1
  name: yaml rule
  severity: high
  conditions:
    classification: agent
    mean_iat_range: [10, 100]
- id: Y-2
  name: disabled
  severity: low
  enabled: false
  conditions:
    cv_max: 0.5
`), 0o644)
	os.WriteFile(filepath.Join(dir, "b.json"), []byte(`{"id":"J-1","name":"json rule","severity":"medium","conditions":{"min_packets":10}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "c.yml"), []byte(`
id: BAD
name: typo
severity: low
conditions:
  clasification: agent
`), 0o644)

	e := NewRuleEngine(dir, false)
	ids := map[string]Rule{}
	for _, r := range e.Rules {
		ids[r.ID] = r
	}
	if len(e.Rules) != 3 {
		t.Fatalf("expected 3 valid custom rules, got %d (%v)", len(e.Rules), e.LoadErrors)
	}
	if !ids["Y-1"].Enabled || !ids["J-1"].Enabled {
		t.Error("rules without an enabled field must default to enabled")
	}
	if ids["Y-2"].Enabled {
		t.Error("enabled: false must be honored")
	}
	if len(e.LoadErrors) != 1 || !strings.Contains(e.LoadErrors[0].Error(), "clasification") {
		t.Errorf("expected the typo'd rule to be rejected, got %v", e.LoadErrors)
	}

	r := &CadenceResult{FlowKeyStr: "f", Classification: ClassificationAgent, MeanIATMs: 45, CV: 0.1, PacketCount: 50}
	got := map[string]bool{}
	for _, m := range e.Evaluate(r, nil) {
		got[m.Rule.ID] = true
	}
	if !got["Y-1"] || !got["J-1"] || got["Y-2"] {
		t.Errorf("unexpected matches %v", got)
	}
}

func TestMissingRulesDirIsNotAnError(t *testing.T) {
	e := NewRuleEngine(filepath.Join(t.TempDir(), "nope"), true)
	if len(e.LoadErrors) != 0 || len(e.Rules) != 9 {
		t.Errorf("expected 9 builtins and no errors, got %d / %v", len(e.Rules), e.LoadErrors)
	}
}

func TestMinBytesWithoutFlowDoesNotMatch(t *testing.T) {
	e := &RuleEngine{Rules: []Rule{{ID: "B", Severity: "high", Enabled: true,
		Conditions: map[string]interface{}{"classification": "agent", "min_bytes": 1000000.0}}}}
	r := &CadenceResult{Classification: ClassificationAgent}
	if len(e.Evaluate(r, nil)) != 0 {
		t.Error("min_bytes must fail when flow byte counts are unavailable")
	}
}

func TestModelMatchExcludesC2Profiles(t *testing.T) {
	a := NewCadenceAnalyzer(config.DefaultCadenceConfig())
	fps := a.fingerprint(5000, 1000) // matches generic-beacon-5s / cobalt-strike-fast
	r := &CadenceResult{ModelFingerprints: fps}
	for _, fp := range fps {
		if fp.Confidence >= FingerprintMatchThreshold && fp.Kind == "llm" {
			t.Fatalf("unexpected LLM match %s", fp.ModelName)
		}
	}
	e := &RuleEngine{Rules: BuiltinRules()}
	for _, m := range e.Evaluate(r, nil) {
		if m.Rule.ID == "AEGIS-006" || m.Rule.ID == "AEGIS-002" {
			t.Errorf("%s must not fire on a C2 profile match", m.Rule.ID)
		}
	}
}

func TestLoadProfiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(`
llm:
  my-model: {mean_ms: 12.0, std_ms: 1.5}
c2:
  my-beacon: {mean_ms: 60000, std_ms: 500}
`), 0o644)
	a := NewCadenceAnalyzer(config.DefaultCadenceConfig())
	n, err := a.LoadProfiles(dir)
	if err != nil || n != 2 {
		t.Fatalf("expected 2 profiles, got %d %v", n, err)
	}
	fps := a.fingerprint(12.0, 1.5)
	if len(fps) == 0 || fps[0].ModelName != "my-model" || fps[0].Kind != "llm" {
		t.Errorf("custom profile not used: %+v", fps)
	}
	if n, err := a.LoadProfiles(filepath.Join(dir, "missing")); n != 0 || err != nil {
		t.Error("missing profiles dir should be ignored")
	}
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("llm:\n  x: {mean_ms: 0, std_ms: 1}\n"), 0o644)
	if _, err := NewCadenceAnalyzer(config.DefaultCadenceConfig()).LoadProfiles(dir); err == nil {
		t.Error("expected error for a zero mean profile")
	}
}

func TestParseThreatVerdictNormalizes(t *testing.T) {
	v := ParseThreatVerdict(map[string]interface{}{"severity": "HIGH", "summary": nil})
	if v.Severity != "high" || v.Summary != "" {
		t.Errorf("unexpected verdict %+v", v)
	}
	v = ParseThreatVerdict(map[string]interface{}{"severity": "catastrophic"})
	if v.Severity != "medium" {
		t.Errorf("invalid severity should normalize to medium, got %s", v.Severity)
	}
}
