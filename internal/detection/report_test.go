package detection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderMarkdownReportFull(t *testing.T) {
	cadenceResults := []*CadenceResult{
		{
			FlowKeyStr:          "10.0.0.5:51234 -> 198.51.100.10:443",
			ServerName:          "api.anthropic.com",
			Classification:      ClassificationAgent,
			Confidence:          0.92,
			MeanIATMs:           14.2,
			CV:                  0.125,
			SpectralPeakScore:   0.88,
			MTURatio:            0.05,
			AgenticLoopDetected: true,
			AgenticLoopCycles:   4,
		},
		{
			FlowKeyStr:     "10.0.0.5:51235 -> 93.184.216.34:443",
			Classification: ClassificationHuman,
			Confidence:     0.85,
		},
	}

	ruleMatches := []RuleMatch{
		{
			Rule: Rule{
				ID:       "AEGIS-010",
				Name:     "Agentic Think-Stream-Act Loop",
				Severity: "high",
			},
			FlowKey:           "10.0.0.5:51234 -> 198.51.100.10:443",
			Severity:          "high",
			MatchedConditions: []string{"agentic_loop_detected == true", "agentic_loop_cycles >= 3"},
		},
	}

	intentChains := []IntentChain{
		{
			ChainID:    "CHAIN-001",
			AttackType: "agentic_think_act_recon",
			Confidence: 0.90,
			Steps: []map[string]string{
				{"phase": "llm_reasoning", "action": "Agentic loop to api.anthropic.com (4 cycles)"},
				{"phase": "execution", "action": "Rapid SSH lateral movement to 10.0.0.20"},
			},
		},
	}

	verdict := &ThreatVerdict{
		Classification:     "agentic_attack",
		Severity:           "critical",
		Confidence:         0.95,
		Summary:            "Autonomous agentic attack loop confirmed.",
		RecommendedActions: []string{"Isolate 10.0.0.5", "Revoke API tokens"},
	}

	md := RenderMarkdownReport(
		"capture.pcapng",
		2,
		150,
		cadenceResults,
		ruleMatches,
		intentChains,
		verdict,
		2,
	)

	expectedSnippets := []string{
		"# Aegis Incident Analysis Report",
		"- **Source:** `capture.pcapng`",
		"- **Flows Extracted:** 2",
		"- **Total Packets:** 150",
		"## Suspicious Flows",
		"`api.anthropic.com`",
		"10.0.0.5:51234 -> 198.51.100.10:443",
		"## Triggered Detection Rules",
		"`AEGIS-010`",
		"## Correlated Intent Chains",
		"CHAIN-001",
		"`agentic_think_act_recon`",
		"## LLM Threat Verdict",
		"Autonomous agentic attack loop confirmed.",
		"### Recommended Actions",
		"- Isolate 10.0.0.5",
	}
	for _, want := range expectedSnippets {
		if !strings.Contains(md, want) {
			t.Errorf("expected markdown report to contain %q, got:\n%s", want, md)
		}
	}
	if strings.Contains(md, "93.184.216.34") {
		t.Errorf("expected benign human flow to be excluded from Suspicious Flows table")
	}
}

func TestWriteMarkdownReportPermissions(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "reports", "incident.md")
	content := RenderMarkdownReport("empty.pcap", 0, 0, nil, nil, nil, nil, 0)

	if err := WriteMarkdownReport(reportPath, content); err != nil {
		t.Fatalf("WriteMarkdownReport failed: %v", err)
	}

	info, err := os.Stat(reportPath)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected file permissions 0600, got %o", perm)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !strings.Contains(string(data), "_No suspicious flows detected._") {
		t.Errorf("unexpected report content: %s", string(data))
	}
}
