package detection

import (
	"fmt"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
)

var knownLLMSNISubstrings = []string{
	"api.openai.com",
	"api.anthropic.com",
	"generativelanguage.googleapis.com",
	"api.cohere.ai",
	"api.mistral.ai",
	"api.groq.com",
	"bedrock-runtime",
	"openrouter.ai",
}

var lateralMovementPorts = map[int]string{
	22:   "SSH",
	445:  "SMB",
	3389: "RDP",
	5985: "WinRM",
	5986: "WinRM-TLS",
}

// IsLLMEndpoint returns true if a flow's ServerName or port matches a known LLM API.
func IsLLMEndpoint(flow *capture.NetworkFlow) bool {
	if flow == nil {
		return false
	}
	if flow.Key.DstPort == 11434 || flow.Key.SrcPort == 11434 {
		return true
	}
	sni := strings.ToLower(flow.ServerName)
	for _, pat := range knownLLMSNISubstrings {
		if strings.Contains(sni, pat) {
			return true
		}
	}
	return false
}

// CorrelateIntentChains performs deterministic (non-LLM) multi-flow intent correlation.
// It links LLM control flows (by SNI/port or AGENT cadence) with subsequent recon,
// lateral-movement, or exfiltration flows originating from the same host within 120s.
func CorrelateIntentChains(cadenceResults []*CadenceResult, flows []*capture.NetworkFlow) []IntentChain {
	cadenceByFlow := make(map[string]*CadenceResult, len(cadenceResults))
	for _, r := range cadenceResults {
		cadenceByFlow[r.FlowKeyStr] = r
	}

	// Group flows by source host IP
	byHost := make(map[string][]*capture.NetworkFlow)
	for _, f := range flows {
		byHost[f.Key.SrcIP] = append(byHost[f.Key.SrcIP], f)
	}

	var chains []IntentChain
	chainIdx := 0

	// Sort host keys for deterministic output
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	for _, host := range hosts {
		hostFlows := byHost[host]
		sort.Slice(hostFlows, func(i, j int) bool {
			return hostFlows[i].StartTime < hostFlows[j].StartTime
		})

		var llmFlows []*capture.NetworkFlow
		for _, f := range hostFlows {
			cr := cadenceByFlow[f.Key.String()]
			if IsLLMEndpoint(f) || (cr != nil && (cr.Classification == ClassificationAgent || cr.AgenticLoopDetected)) {
				llmFlows = append(llmFlows, f)
			}
		}
		if len(llmFlows) == 0 {
			continue
		}

		firstLLM := llmFlows[0]
		windowEnd := firstLLM.LastSeen + 120.0

		var lateralFlows []*capture.NetworkFlow
		distinctPorts := make(map[int]bool)
		var exfilFlows []*capture.NetworkFlow

		for _, f := range hostFlows {
			if f == firstLLM || f.StartTime < firstLLM.StartTime || f.StartTime > windowEnd {
				continue
			}
			if _, isLat := lateralMovementPorts[f.Key.DstPort]; isLat {
				lateralFlows = append(lateralFlows, f)
			}
			distinctPorts[f.Key.DstPort] = true
			if f.TotalBytesForward >= 500000 {
				exfilFlows = append(exfilFlows, f)
			}
		}

		llmLabel := firstLLM.Key.String()
		if firstLLM.ServerName != "" {
			llmLabel = fmt.Sprintf("%s (%s)", firstLLM.ServerName, firstLLM.Key.String())
		}

		if len(lateralFlows) > 0 {
			chainIdx++
			steps := []map[string]string{
				{"phase": "llm_control", "action": "LLM API/agent session: " + llmLabel},
			}
			for _, lf := range lateralFlows {
				svc := lateralMovementPorts[lf.Key.DstPort]
				steps = append(steps, map[string]string{
					"phase":  "lateral_movement",
					"action": fmt.Sprintf("%s connection to %s:%d", svc, lf.Key.DstIP, lf.Key.DstPort),
				})
			}
			chains = append(chains, IntentChain{
				ChainID:    fmt.Sprintf("CHAIN-%03d", chainIdx),
				Steps:      steps,
				AttackType: "llm_guided_lateral_movement",
				Confidence: 0.82,
			})
		}

		if len(distinctPorts) >= 5 {
			chainIdx++
			chains = append(chains, IntentChain{
				ChainID: fmt.Sprintf("CHAIN-%03d", chainIdx),
				Steps: []map[string]string{
					{"phase": "llm_control", "action": "LLM API/agent session: " + llmLabel},
					{"phase": "reconnaissance", "action": fmt.Sprintf("Host %s probed %d distinct destination ports within 120s", host, len(distinctPorts))},
				},
				AttackType: "llm_guided_recon",
				Confidence: 0.78,
			})
		}

		if len(exfilFlows) > 0 {
			chainIdx++
			steps := []map[string]string{
				{"phase": "llm_control", "action": "LLM API/agent session: " + llmLabel},
			}
			for _, ef := range exfilFlows {
				steps = append(steps, map[string]string{
					"phase":  "exfiltration",
					"action": fmt.Sprintf("Outbound transfer of %d bytes to %s:%d", ef.TotalBytesForward, ef.Key.DstIP, ef.Key.DstPort),
				})
			}
			chains = append(chains, IntentChain{
				ChainID:    fmt.Sprintf("CHAIN-%03d", chainIdx),
				Steps:      steps,
				AttackType: "llm_guided_exfiltration",
				Confidence: 0.85,
			})
		}
	}

	return chains
}
