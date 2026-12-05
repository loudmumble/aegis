package detection

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIngestPhantomFindingsGeneratesLoadableYAMLRule(t *testing.T) {
	dir := t.TempDir()
	findingsPath := filepath.Join(dir, "phantom.json")
	rulesDir := filepath.Join(dir, "rules")

	report := `{
  "findings": [
    {
      "id": "PH-042",
      "title": "Autonomous API Scanner",
      "description": "Detected scripted LLM agent scanning internal APIs",
      "severity": "high",
      "tags": ["recon", "api"],
      "classification": "agent",
      "min_confidence": 0.6,
      "mean_iat_range": [15, 120]
    }
  ]
}`
	if err := os.WriteFile(findingsPath, []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, written, err := IngestPhantomFindings(findingsPath, rulesDir, false)
	if err != nil {
		t.Fatalf("IngestPhantomFindings failed: %v", err)
	}
	if len(rules) != 1 || len(written) != 1 {
		t.Fatalf("expected 1 rule and 1 written file, got %d / %d", len(rules), len(written))
	}
	if rules[0].ID != "PHANTOM-PH-042" {
		t.Errorf("unexpected rule ID: %s", rules[0].ID)
	}

	// Verify RuleEngine immediately loads the generated YAML rule
	engine := NewRuleEngine(rulesDir, true)
	found := false
	for _, r := range engine.Rules {
		if r.ID == "PHANTOM-PH-042" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("RuleEngine did not load generated Phantom rule from %s", rulesDir)
	}
}
