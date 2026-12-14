package detection

import (
	"fmt"
	"math"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
)

// ---- Threat Analyzer ----

// IntentChain represents a sequence of correlated events forming an attack narrative.
type IntentChain struct {
	ChainID    string              `json:"chain_id"`
	Steps      []map[string]string `json:"steps"`
	AttackType string              `json:"attack_type"`
	Confidence float64             `json:"confidence"`
}

// ThreatVerdict is the result of LLM-driven threat analysis.
type ThreatVerdict struct {
	Severity           string              `json:"severity"`
	Classification     string              `json:"classification"`
	Summary            string              `json:"summary"`
	DetailedAnalysis   string              `json:"detailed_analysis"`
	IntentChains       []IntentChain       `json:"intent_chains"`
	MITRETechniques    []map[string]string `json:"mitre_techniques"`
	RecommendedActions []string            `json:"recommended_actions"`
	Confidence         float64             `json:"confidence"`
	AnalysisTime       float64             `json:"analysis_time"`
}

// ToDict serializes a ThreatVerdict.
func (v *ThreatVerdict) ToDict() map[string]interface{} {
	chains := make([]map[string]interface{}, 0, len(v.IntentChains))
	for _, c := range v.IntentChains {
		chains = append(chains, map[string]interface{}{
			"chain_id":    c.ChainID,
			"steps":       c.Steps,
			"attack_type": c.AttackType,
			"confidence":  c.Confidence,
		})
	}
	return map[string]interface{}{
		"severity":            v.Severity,
		"classification":      v.Classification,
		"summary":             v.Summary,
		"detailed_analysis":   v.DetailedAnalysis,
		"intent_chains":       chains,
		"mitre_techniques":    v.MITRETechniques,
		"recommended_actions": v.RecommendedActions,
		"confidence":          v.Confidence,
		"analysis_time":       math.Round(v.AnalysisTime*100) / 100,
	}
}

// ThreatAnalysisSystemPrompt is the system prompt for LLM threat analysis.
const ThreatAnalysisSystemPrompt = `You are an expert network security analyst specializing in detecting AI-agent-driven attacks.
You are reviewing network flow timing analysis results from Aegis, a behavioral intrusion detection system.
Aegis only sees packet timing and sizes (no payloads), so base conclusions on that evidence and say when it is insufficient.

Your task: decide whether the patterns indicate a malicious agentic attack, suspicious automation, benign AI agent usage, or normal human activity, and correlate flows into intent chains where the evidence supports it.

Respond with a single JSON object and nothing else, using exactly these keys:
{
  "severity": "critical|high|medium|low|info",
  "classification": "malicious_agent|suspicious_automation|benign_agent|human|unknown",
  "summary": "one or two sentences",
  "detailed_analysis": "reasoning grounded in the provided metrics",
  "intent_chains": [{"chain_id": "string", "attack_type": "string", "confidence": 0.0, "steps": [{"flow": "string", "stage": "string", "description": "string"}]}],
  "mitre_techniques": [{"id": "Txxxx", "name": "string", "evidence": "string"}],
  "recommended_actions": ["string"],
  "confidence": 0.0
}`

// BuildAnalysisContext builds a comprehensive context string for LLM threat analysis.
func BuildAnalysisContext(suspicious []*CadenceResult, allResults []*CadenceResult, flows []*capture.NetworkFlow) string {
	var lines []string

	lines = append(lines, "=== AEGIS DETECTION SUMMARY ===")
	lines = append(lines, fmt.Sprintf("Total flows analyzed: %d", len(allResults)))
	lines = append(lines, fmt.Sprintf("Suspicious flows (agent/mixed cadence): %d", len(suspicious)))
	lines = append(lines, fmt.Sprintf("Clean flows (human/unknown): %d", len(allResults)-len(suspicious)))
	lines = append(lines, "")

	for i, result := range suspicious {
		lines = append(lines, fmt.Sprintf("--- Suspicious Flow #%d ---", i+1))
		lines = append(lines, fmt.Sprintf("Flow (client → server): %s", result.FlowKeyStr))
		lines = append(lines, fmt.Sprintf("Classification: %s", result.Classification))
		lines = append(lines, fmt.Sprintf("Confidence: %.0f%%", result.Confidence*100))
		lines = append(lines, fmt.Sprintf("Mean IAT: %.2fms", result.MeanIATMs))
		lines = append(lines, fmt.Sprintf("Std IAT: %.2fms", result.StdIATMs))
		lines = append(lines, fmt.Sprintf("CV: %.3f", result.CV))
		lines = append(lines, fmt.Sprintf("Regularity Score: %.3f", result.RegularityScore))
		lines = append(lines, fmt.Sprintf("Arrival periodicity: %.3f", result.AutocorrelationPeak))
		lines = append(lines, fmt.Sprintf("Duration: %.1fs", result.DurationSeconds))
		lines = append(lines, fmt.Sprintf("Packets: %d", result.PacketCount))
		if result.BestModelMatch != "" {
			lines = append(lines, fmt.Sprintf("Timing consistent with LLM profile: %s (uncalibrated heuristic)", result.BestModelMatch))
		}
		if result.BestC2Match != "" {
			lines = append(lines, fmt.Sprintf("Timing consistent with C2 profile: %s (uncalibrated heuristic)", result.BestC2Match))
		}
		if f := flowByLabel(flows, result.FlowKeyStr); f != nil {
			lines = append(lines, fmt.Sprintf("Bytes client→server: %d, server→client: %d", f.TotalBytesForward, f.TotalBytesReverse))
		}
		if result.TransitionDetected {
			lines = append(lines, fmt.Sprintf("TRANSITION DETECTED at packet ~%d", result.TransitionIndex))
		}
		lines = append(lines, "Evidence:")
		for _, ev := range result.Evidence {
			lines = append(lines, fmt.Sprintf("  - %s", ev))
		}
		lines = append(lines, "")
	}

	lines = append(lines, "Assess these flows. Is this an agentic attack? What is the intent?")
	return strings.Join(lines, "\n")
}

// ParseThreatVerdict parses an LLM JSON response into ThreatVerdict.
func ParseThreatVerdict(data map[string]interface{}) ThreatVerdict {
	verdict := ThreatVerdict{
		Severity:         strings.ToLower(getStringOr(data, "severity", "medium")),
		Classification:   getStringOr(data, "classification", "unknown"),
		Summary:          getStringOr(data, "summary", ""),
		DetailedAnalysis: getStringOr(data, "detailed_analysis", ""),
		Confidence:       getFloatOr(data, "confidence", 0.5),
	}

	if SeverityOrder(verdict.Severity) > 4 {
		verdict.Severity = "medium"
	}

	if chains, ok := data["intent_chains"].([]interface{}); ok {
		for _, c := range chains {
			if cm, ok := c.(map[string]interface{}); ok {
				chain := IntentChain{
					ChainID:    getStringOr(cm, "chain_id", ""),
					AttackType: getStringOr(cm, "attack_type", "unknown"),
					Confidence: getFloatOr(cm, "confidence", 0.5),
				}
				if steps, ok := cm["steps"].([]interface{}); ok {
					for _, s := range steps {
						if sm, ok := s.(map[string]interface{}); ok {
							step := make(map[string]string)
							for k, v := range sm {
								step[k] = fmt.Sprintf("%v", v)
							}
							chain.Steps = append(chain.Steps, step)
						}
					}
				}
				verdict.IntentChains = append(verdict.IntentChains, chain)
			}
		}
	}

	if techniques, ok := data["mitre_techniques"].([]interface{}); ok {
		for _, t := range techniques {
			if tm, ok := t.(map[string]interface{}); ok {
				tech := map[string]string{
					"id":       getStringOr(tm, "id", ""),
					"name":     getStringOr(tm, "name", ""),
					"evidence": getStringOr(tm, "evidence", ""),
				}
				verdict.MITRETechniques = append(verdict.MITRETechniques, tech)
			}
		}
	}

	if actions, ok := data["recommended_actions"].([]interface{}); ok {
		for _, a := range actions {
			verdict.RecommendedActions = append(verdict.RecommendedActions, fmt.Sprintf("%v", a))
		}
	}

	return verdict
}

func getStringOr(m map[string]interface{}, key, def string) string {
	if v, ok := m[key]; ok && v != nil {
		return fmt.Sprintf("%v", v)
	}
	return def
}

func getFloatOr(m map[string]interface{}, key string, def float64) float64 {
	if v, ok := m[key]; ok {
		if f, ok := getFloat(v); ok {
			return f
		}
	}
	return def
}

// SeverityOrder returns the numeric order for a severity string.
func SeverityOrder(severity string) int {
	order := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	if v, ok := order[severity]; ok {
		return v
	}
	return 5
}

func flowByLabel(flows []*capture.NetworkFlow, label string) *capture.NetworkFlow {
	for _, f := range flows {
		if f.Label() == label {
			return f
		}
	}
	return nil
}
