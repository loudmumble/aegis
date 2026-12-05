package detection

import (
	"math"
	"testing"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
)

func TestBulkMTUDownloadNotClassifiedAsAgent(t *testing.T) {
	key := capture.NewFlowKey("10.0.0.1", 50000, "10.0.0.2", 443, "tcp")
	flow := capture.NewNetworkFlow(key)
	ts := 1700000000.0
	for i := 0; i < 80; i++ {
		ts += 0.045
		// Full 1400-byte MTU chunks (bulk HTTPS / video transfer)
		flow.AddPacket(ts, 1454, "10.0.0.2", 443, "PA", 1400)
	}
	analyzer := NewCadenceAnalyzer(config.DefaultCadenceConfig())
	res := analyzer.AnalyzeFlow(flow)
	if res == nil {
		t.Fatal("expected non-nil result")
	}
	if res.MTURatio < 0.9 {
		t.Errorf("expected high MTURatio, got %.2f", res.MTURatio)
	}
	if res.Classification == ClassificationAgent {
		t.Errorf("bulk MTU transfer should not be classified as AGENT (mtu_ratio=%.2f)", res.MTURatio)
	}
}

func TestAgenticThinkStreamActLoopFiresAEGIS010(t *testing.T) {
	key := capture.NewFlowKey("10.0.0.10", 51000, "10.0.0.20", 443, "tcp")
	flow := capture.NewNetworkFlow(key)
	flow.ServerName = "api.anthropic.com"
	ts := 1700000000.0
	// 4 repeating prompt -> 0.5s TTFT -> 10x 40ms token burst -> 0.8s tool pause cycles
	for cycle := 0; cycle < 4; cycle++ {
		flow.AddPacket(ts, 300, "10.0.0.10", 51000, "PA", 250)
		ts += 0.50 // TTFT pause
		for tok := 0; tok < 10; tok++ {
			flow.AddPacket(ts, 110, "10.0.0.20", 443, "PA", 70)
			ts += 0.040
		}
		ts += 0.80 // Tool execution pause
	}
	analyzer := NewCadenceAnalyzer(config.DefaultCadenceConfig())
	res := analyzer.AnalyzeFlow(flow)
	if res == nil {
		t.Fatal("expected non-nil result")
	}
	if !res.AgenticLoopDetected || res.AgenticLoopCycles < 3 {
		t.Errorf("expected agentic loop detected (>=3 cycles), got detected=%v cycles=%d", res.AgenticLoopDetected, res.AgenticLoopCycles)
	}
	engine := NewRuleEngine("", true)
	matches := engine.Evaluate(res, flow)
	found := false
	for _, m := range matches {
		if m.Rule.ID == "AEGIS-010" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected AEGIS-010 to fire on agentic loop")
	}
}

func TestSpectralPeakDetectsJitteredC2Beacon(t *testing.T) {
	// Simulated ±20% jittered 4096ms C2 beacon
	iats := make([]float64, 100)
	for i := range iats {
		jitter := math.Sin(float64(i)*1.7) * 700.0
		iats[i] = 4096.0 + jitter
	}
	score := computeSpectralPeak(iats)
	if score < 0.70 {
		t.Errorf("expected spectral peak >= 0.70 for ±20%% jittered beacon, got %.3f", score)
	}
}

func TestDeterministicIntentChainCorrelation(t *testing.T) {
	base := 1700000000.0
	// Flow 1: Host talking to api.openai.com
	kLLM := capture.NewFlowKey("10.0.0.50", 51000, "104.18.7.192", 443, "tcp")
	fLLM := capture.NewNetworkFlow(kLLM)
	fLLM.ServerName = "api.openai.com"
	fLLM.AddPacket(base, 200, "10.0.0.50", 51000, "PA", 150)
	fLLM.AddPacket(base+1.0, 200, "104.18.7.192", 443, "PA", 150)

	// Flow 2: Same host opens SSH lateral movement 5s later
	kSSH := capture.NewFlowKey("10.0.0.50", 52000, "10.0.0.99", 22, "tcp")
	fSSH := capture.NewNetworkFlow(kSSH)
	fSSH.AddPacket(base+5.0, 100, "10.0.0.50", 52000, "S", 0)

	chains := CorrelateIntentChains(nil, []*capture.NetworkFlow{fLLM, fSSH})
	if len(chains) == 0 {
		t.Fatal("expected correlated lateral movement intent chain")
	}
	if chains[0].AttackType != "llm_guided_lateral_movement" {
		t.Errorf("expected llm_guided_lateral_movement, got %s", chains[0].AttackType)
	}
}
