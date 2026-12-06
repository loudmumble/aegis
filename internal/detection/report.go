package detection

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RenderMarkdownReport builds a structured SOC incident report in Markdown format.
func RenderMarkdownReport(
	source string,
	totalFlows int,
	totalPackets int,
	cadenceResults []*CadenceResult,
	ruleMatches []RuleMatch,
	intentChains []IntentChain,
	verdict *ThreatVerdict,
	alertsGenerated int,
) string {
	var sb strings.Builder
	sb.WriteString("# Aegis Incident Analysis Report\n\n")
	sb.WriteString(fmt.Sprintf("- **Generated:** %s\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("- **Source:** `%s`\n", source))
	sb.WriteString(fmt.Sprintf("- **Flows Extracted:** %d\n", totalFlows))
	sb.WriteString(fmt.Sprintf("- **Total Packets:** %d\n", totalPackets))
	sb.WriteString(fmt.Sprintf("- **Rule Matches:** %d\n", len(ruleMatches)))
	sb.WriteString(fmt.Sprintf("- **Correlated Intent Chains:** %d\n", len(intentChains)))
	sb.WriteString(fmt.Sprintf("- **Alerts Generated:** %d\n\n", alertsGenerated))

	// Suspicious Flows Table
	var suspicious []*CadenceResult
	for _, r := range cadenceResults {
		if r.Classification == ClassificationAgent || r.Classification == ClassificationMixed || r.AgenticLoopDetected {
			suspicious = append(suspicious, r)
		}
	}
	sb.WriteString("## Suspicious Flows\n\n")
	if len(suspicious) == 0 {
		sb.WriteString("_No suspicious flows detected._\n\n")
	} else {
		sb.WriteString("| Flow | SNI | Class | Conf | Mean IAT (ms) | CV | Spectral | MTU Ratio | Loop Cycles |\n")
		sb.WriteString("|---|---|---|---|---|---|---|---|---|\n")
		for _, r := range suspicious {
			sni := r.ServerName
			if sni == "" {
				sni = "-"
			}
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | **%s** | %.0f%% | %.1f | %.3f | %.2f | %.0f%% | %d |\n",
				r.FlowKeyStr, sni, strings.ToUpper(string(r.Classification)),
				r.Confidence*100, safeFloat(r.MeanIATMs), safeFloat(r.CV),
				safeFloat(r.SpectralPeakScore), safeFloat(r.MTURatio)*100, r.AgenticLoopCycles))
		}
		sb.WriteString("\n")
	}

	// Rule Matches Table
	sb.WriteString("## Triggered Detection Rules\n\n")
	if len(ruleMatches) == 0 {
		sb.WriteString("_No detection rules triggered._\n\n")
	} else {
		sb.WriteString("| Severity | Rule ID | Rule Name | Flow | Conditions |\n")
		sb.WriteString("|---|---|---|---|---|\n")
		for _, m := range ruleMatches {
			sb.WriteString(fmt.Sprintf("| **%s** | `%s` | %s | `%s` | %s |\n",
				strings.ToUpper(m.Severity), m.Rule.ID, m.Rule.Name, m.FlowKey,
				strings.Join(m.MatchedConditions, "; ")))
		}
		sb.WriteString("\n")
	}

	// Deterministic Intent Chains
	if len(intentChains) > 0 {
		sb.WriteString("## Correlated Intent Chains\n\n")
		for _, ch := range intentChains {
			sb.WriteString(fmt.Sprintf("### %s — `%s` (Confidence: %.0f%%)\n\n", ch.ChainID, ch.AttackType, ch.Confidence*100))
			for _, step := range ch.Steps {
				sb.WriteString(fmt.Sprintf("- **%s**: %s\n", step["phase"], step["action"]))
			}
			sb.WriteString("\n")
		}
	}

	// LLM Threat Verdict
	if verdict != nil {
		sb.WriteString("## LLM Threat Verdict\n\n")
		sb.WriteString(fmt.Sprintf("- **Classification:** `%s`\n", verdict.Classification))
		sb.WriteString(fmt.Sprintf("- **Severity:** **%s**\n", strings.ToUpper(verdict.Severity)))
		sb.WriteString(fmt.Sprintf("- **Confidence:** %.0f%%\n", verdict.Confidence*100))
		if verdict.Summary != "" {
			sb.WriteString(fmt.Sprintf("- **Summary:** %s\n", verdict.Summary))
		}
		if len(verdict.RecommendedActions) > 0 {
			sb.WriteString("\n### Recommended Actions\n\n")
			for _, act := range verdict.RecommendedActions {
				sb.WriteString(fmt.Sprintf("- %s\n", act))
			}
		}
		sb.WriteString("\n")
	}

	return sb.String()
}

// WriteMarkdownReport writes content to path with owner-only 0600 permissions.
func WriteMarkdownReport(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o600)
}
