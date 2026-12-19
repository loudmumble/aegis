package output

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// SigmaRule describes one rule Aegis exports for SIEMs.
type SigmaRule struct {
	RuleID      string
	Title       string
	Description string
	Level       string
	Detector    string
	Class       string
	Tags        []string
	FalsePos    []string
}

// SigmaRules lists the Aegis detections. Each Sigma rule matches Aegis
// findings (ECS output) by rule.id, so SIEM teams can manage Aegis alerts
// with their existing Sigma tooling and backends.
var SigmaRules = []SigmaRule{
	{"AEGIS-E01", "Aegis: unapproved host talks to an LLM API", "A host outside the approved LLM inventory connected to an LLM provider, proxy or coding-assistant backend.", "low", "llm_egress", "unapproved_api", []string{"attack.command-and-control", "attack.t1071.001"}, []string{"Developers or tools not yet listed in the inventory"}},
	{"AEGIS-E02", "Aegis: consumer LLM chat site used from unapproved host", "Informational by default; set detect.egress.alert_on_chat_ui to alert.", "informational", "llm_egress", "chat_ui", []string{"attack.exfiltration"}, []string{"People using chat sites within policy"}},
	{"AEGIS-E03", "Aegis: LLM-like response stream to unknown endpoint", "A connection streamed small packets at token cadence from an endpoint that is not a known LLM provider.", "low", "llm_egress", "llm_stream_unknown_endpoint", []string{"attack.command-and-control", "attack.t1071.001"}, []string{"Other streaming APIs with token-like cadence"}},
	{"AEGIS-E04", "Aegis: self-hosted LLM inference server in use", "A host called an inference API (Ollama, vLLM, OpenAI-compatible) on a self-hosted server.", "low", "llm_egress", "self_hosted_inference", []string{"attack.command-and-control"}, []string{"Sanctioned internal inference servers"}},
	{"AEGIS-O01", "Aegis: agent-like operator driving HTTP requests", "Sustained machine-paced requests with adaptive retries, variants or enumeration against a target.", "low", "operator_behavior", "agent", []string{"attack.initial-access", "attack.t1190", "attack.reconnaissance", "attack.t1595.002"}, []string{"Authorized automated testing"}},
	{"AEGIS-O02", "Aegis: agent-like operator in an SSH session", "Whole commands sent a few seconds apart with no typing and no rests.", "low", "operator_behavior", "agent", []string{"attack.lateral-movement", "attack.t1021.004", "attack.execution", "attack.t1059"}, []string{"Slow configuration-management runs"}},
	{"AEGIS-B01", "Aegis: periodic callbacks across connections", "A host contacted a destination at regular intervals with consistent sizes across its observed span.", "low", "beacon", "beacon", []string{"attack.command-and-control", "attack.t1071", "attack.t1573"}, []string{"Telemetry, update checks and monitoring agents not allowlisted"}},
	{"AEGIS-B02", "Aegis: periodic callbacks inside a long-lived connection", "Regular, variable-size exchanges inside one long connection.", "low", "beacon", "session_beacon", []string{"attack.command-and-control", "attack.t1071"}, []string{"Application polling over persistent connections"}},
	{"AEGIS-C01", "Aegis: correlated agent-operated intrusion lead", "One host shows LLM egress together with agent operator behavior and/or beaconing.", "high", "correlation", "", []string{"attack.command-and-control", "attack.t1071"}, []string{"Approved AI agents performing authorized work"}},
}

func sigmaUUID(s string) string {
	h := sha256.Sum256([]byte("aegis-sigma:" + s))
	h[6] = (h[6] & 0x0f) | 0x40 // version 4 layout (name-derived, stable)
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// yq quotes s as a YAML single-quoted scalar.
func yq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// Sigma renders a Sigma rule YAML document for r.
func (r SigmaRule) Sigma() string {
	var b strings.Builder
	fmt.Fprintf(&b, "title: %s\n", yq(r.Title))
	fmt.Fprintf(&b, "id: %s\n", sigmaUUID(r.RuleID))
	b.WriteString("status: experimental\n")
	fmt.Fprintf(&b, "description: %s\n", yq(r.Description))
	b.WriteString("references:\n    - https://github.com/loudmumble/aegis\n")
	b.WriteString("author: Aegis\n")
	b.WriteString("date: 2026-12-19\n")
	b.WriteString("tags:\n")
	for _, t := range r.Tags {
		fmt.Fprintf(&b, "    - %s\n", t)
	}
	b.WriteString("logsource:\n    product: aegis\n    service: findings\n")
	b.WriteString("detection:\n    selection:\n")
	fmt.Fprintf(&b, "        rule.id: %s\n", yq(r.RuleID))
	if r.Class != "" {
		fmt.Fprintf(&b, "        aegis.class: %s\n", yq(r.Class))
	}
	b.WriteString("    condition: selection\n")
	b.WriteString("fields:\n    - source.ip\n    - destination.ip\n    - destination.domain\n    - aegis.confidence\n    - aegis.triage.why\n")
	b.WriteString("falsepositives:\n")
	for _, f := range r.FalsePos {
		fmt.Fprintf(&b, "    - %s\n", yq(f))
	}
	fmt.Fprintf(&b, "level: %s\n", r.Level)
	return b.String()
}
