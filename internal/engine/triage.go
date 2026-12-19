package engine

import (
	"fmt"
)

// addTriage fills in why a finding fired, what to check next and how to
// suppress it if it is benign.
func addTriage(f *Finding, e *Engine) {
	peer := f.PeerName
	if peer == "" {
		peer = f.Peer
	}
	var t Triage
	switch f.Detector {
	case DetLLMEgress:
		switch f.Class {
		case ClassChatUI:
			t.Why = fmt.Sprintf("%s used the consumer chat site %s, and the host is not in the approved LLM inventory.", f.Host, peer)
			t.NextSteps = []string{
				"Confirm who uses the host; chat-site use by a person is usually a policy question, not an intrusion",
				"Check whether data-handling policy allows this service",
			}
		case ClassDNSOnly:
			t.Why = fmt.Sprintf("%s resolved the LLM provider name %s, but no connection to it was seen in this data.", f.Host, peer)
			t.NextSteps = []string{"Check whether the connection was outside the capture point or blocked by a proxy"}
		case ClassStreamUnknown:
			t.Why = fmt.Sprintf("%s received responses from %s that stream small packets at token cadence, like an LLM API, but the endpoint is not a known provider.", f.Host, peer)
			t.NextSteps = []string{
				fmt.Sprintf("Identify %s: reverse DNS, TLS certificate, and who owns the address", f.Peer),
				"Check whether it is an LLM proxy, a self-hosted model, or another streaming API (server-sent events)",
				"On the host, find the process holding connections to it (host mode does this automatically)",
			}
		case ClassSelfHosted:
			t.Why = fmt.Sprintf("%s sent inference API requests to %s, a self-hosted LLM server.", f.Host, peer)
			t.NextSteps = []string{
				"Confirm the inference server is sanctioned and who runs it",
				fmt.Sprintf("Check what on %s calls it and whether that program should be using a model", f.Host),
			}
		default:
			t.Why = fmt.Sprintf("%s connected to the LLM service %s, and the host is not in the approved LLM inventory.", f.Host, peer)
			t.NextSteps = []string{
				fmt.Sprintf("Find the process on %s that talks to %s (EDR, `ss -tp`, or Aegis host mode)", f.Host, peer),
				"Check for agent frameworks, unexpected API keys or new scheduled tasks on the host",
				"Look for other Aegis findings on this host: operator behavior or beaconing together with LLM egress points to an agent running on a compromised host",
			}
		}
		t.Suppress = fmt.Sprintf("If the host is approved to use LLMs, add it to the inventory file (approved: - host: %s, providers: [%s]).", f.Host, providerTag(f))
	case DetOperator:
		switch f.Class {
		case ClassAgent:
			t.Why = fmt.Sprintf("%s drove a sustained session against %s with machine pacing (no human rests) and adaptive behavior: modified retries after errors, near-identical request variants, or sequential enumeration.", f.Host, peer)
			t.NextSteps = []string{
				fmt.Sprintf("Review %s's requests or commands on %s for exploitation attempts and successes (2xx after errors)", f.Host, peer),
				fmt.Sprintf("Check whether %s is a known tester, a CI job or a monitoring tool", f.Host),
				fmt.Sprintf("If %s is internal, look for LLM egress from it; together they mean an agent is operating from that host", f.Host),
				"Block or rate-limit the source if it is not authorized",
			}
		case ClassScanner:
			t.Why = fmt.Sprintf("%s scanned %s at machine speed or with a scanner user agent. Aegis classed this as tool-driven scanning, not an AI agent.", f.Host, peer)
			t.NextSteps = []string{"Treat as ordinary scanning: check for hits (2xx on sensitive paths) and block if unexpected"}
		default:
			t.Why = fmt.Sprintf("%s made scripted login attempts against %s.", f.Host, peer)
			t.NextSteps = []string{"Check for a successful login after the failures and rotate the affected credentials"}
		}
		t.Suppress = fmt.Sprintf("If %s is an authorized tester or tool, add it to detect.allowlist.hosts.", f.Host)
	case DetBeacon:
		t.Why = fmt.Sprintf("%s contacted %s at regular intervals with consistent sizes, across the observed span, after media, bulk-transfer and allowlisted traffic were removed.", f.Host, peer)
		if f.Class == ClassKeepaliveBeacon {
			t.Why = fmt.Sprintf("%s exchanged tiny, constant-size messages with %s at regular intervals inside one long-lived connection. This usually is an application heartbeat, so it is informational.", f.Host, peer)
		}
		t.NextSteps = []string{
			fmt.Sprintf("Identify %s: domain age, certificate, hosting provider and reputation", peer),
			fmt.Sprintf("Find the process on %s that makes the connections and check how it starts (service, scheduled task, persistence)", f.Host),
			"Compare against software inventory: update checkers, telemetry and monitoring agents also beacon",
		}
		t.Suppress = fmt.Sprintf("If %s is a known service (telemetry, updates, monitoring), add it to detect.allowlist.domains or detect.allowlist.hosts.", peer)
	case DetCorrelation:
		t.Why = fmt.Sprintf("%s has several independent signals (%s). One signal alone is a weak observation; together they are a strong lead.", f.Host, f.Class)
		t.NextSteps = []string{
			"Treat as a potential agent-operated intrusion: isolate or closely monitor the host",
			"Review each related finding below, starting with the LLM egress process and the operator-behavior target",
			"Collect host evidence (process tree, API keys, shell history) before reimaging",
		}
		t.Suppress = "Suppress the underlying findings (inventory or allowlist); the correlation disappears with them."
	}
	f.Triage = t
}

func providerTag(f *Finding) string {
	for _, t := range f.Tags {
		if len(t) > 9 && t[:9] == "provider:" {
			return t[9:]
		}
	}
	return "any"
}
