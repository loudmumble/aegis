package eval

import (
	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/ingest"
)

// legacyDetector maps the legacy cadence rules to the detector whose claim
// they made: LLM token cadence/model rules claim LLM traffic, beacon rules
// claim C2, and the agent/transition/regularity rules claim an agent operator.
var legacyDetector = map[string]string{
	"AEGIS-001": engine.DetLLMEgress, "AEGIS-002": engine.DetLLMEgress, "AEGIS-006": engine.DetLLMEgress,
	"AEGIS-008": engine.DetBeacon, "AEGIS-009": engine.DetBeacon,
	"AEGIS-003": engine.DetOperator, "AEGIS-004": engine.DetOperator, "AEGIS-005": engine.DetOperator, "AEGIS-007": engine.DetOperator,
}

// runLegacy runs the pre-roadmap engine (per-flow cadence analysis plus all
// nine built-in rules) and maps each alerting flow to findings.
func runLegacy(in *ingest.Result, cad config.CadenceConfig) []finding {
	if cad.MinPacketsForAnalysis == 0 {
		cad = config.DefaultCadenceConfig()
	}
	cad.ITTProfilesDir = ""
	an := detection.NewCadenceAnalyzer(cad)
	results := an.AnalyzeFlows(in.Flows)
	eng := detection.NewRuleEngine("", true)
	byLabel := map[string]*capture.NetworkFlow{}
	for _, f := range in.Flows {
		byLabel[f.Label()] = f
	}
	var out []finding
	seen := map[string]bool{}
	for _, m := range eng.EvaluateAll(results, in.Flows) {
		f := byLabel[m.FlowKey]
		if f == nil {
			continue
		}
		d := legacyDetector[m.Rule.ID]
		class := ""
		if d == engine.DetOperator {
			class = engine.ClassAgent
		}
		if d == engine.DetLLMEgress {
			class = engine.ClassUnapprovedAPI
		}
		key := d + f.ClientIP + f.ServerIP() + m.FlowKey
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, finding{Detector: d, Class: class, Host: f.ClientIP, Peer: f.ServerIP(), Severity: m.Severity, Title: m.Rule.ID + " " + m.Rule.Name})
	}
	return out
}
