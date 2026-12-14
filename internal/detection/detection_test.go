package detection

import (
	"math"
	"testing"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
)

func makeAgentFlow() *capture.NetworkFlow {
	key := capture.NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := capture.NewNetworkFlow(key)
	// Simulate agent-like regular traffic (45ms ± 3ms between reverse packets)
	t := 1000.0
	for i := 0; i < 200; i++ {
		if i%10 == 0 {
			flow.AddPacket(t, 100, key.SrcIP, key.SrcPort, "PA", 80)
			t += 0.001
		}
		t += 0.045 // 45ms very regular
		flow.AddPacket(t, 50, key.DstIP, key.DstPort, "PA", 30)
	}
	return flow
}

func makeHumanFlow() *capture.NetworkFlow {
	key := capture.NewFlowKey("10.0.0.3", 5678, "10.0.0.4", 443, "tcp")
	flow := capture.NewNetworkFlow(key)
	t := 1000.0
	for i := 0; i < 100; i++ {
		// Irregular timing: 0.5-5 seconds between exchanges
		t += 0.5 + float64(i%7)*0.7
		flow.AddPacket(t, 100, key.SrcIP, key.SrcPort, "PA", 80)
		t += 0.1 + float64(i%5)*0.3
		flow.AddPacket(t, 200, key.DstIP, key.DstPort, "PA", 150)
	}
	return flow
}

func makeTooSmallFlow() *capture.NetworkFlow {
	key := capture.NewFlowKey("10.0.0.5", 9999, "10.0.0.6", 80, "tcp")
	flow := capture.NewNetworkFlow(key)
	flow.AddPacket(1000.0, 100, key.SrcIP, key.SrcPort, "PA", 80)
	flow.AddPacket(1001.0, 100, key.DstIP, key.DstPort, "PA", 80)
	return flow
}

func TestCadenceAnalyzerAgentFlow(t *testing.T) {
	cfg := config.DefaultCadenceConfig()
	analyzer := NewCadenceAnalyzer(cfg)
	flow := makeAgentFlow()

	result := analyzer.AnalyzeFlow(flow)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.Classification != ClassificationAgent {
		t.Errorf("expected agent classification, got %s", result.Classification)
	}
	if result.Confidence < 0.5 {
		t.Errorf("expected confidence ≥ 0.5, got %f", result.Confidence)
	}
}

func TestCadenceAnalyzerHumanFlow(t *testing.T) {
	cfg := config.DefaultCadenceConfig()
	analyzer := NewCadenceAnalyzer(cfg)
	flow := makeHumanFlow()

	result := analyzer.AnalyzeFlow(flow)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.Classification == ClassificationAgent {
		t.Error("expected non-agent classification for human flow")
	}
}

func TestCadenceAnalyzerTooSmall(t *testing.T) {
	cfg := config.DefaultCadenceConfig()
	analyzer := NewCadenceAnalyzer(cfg)
	flow := makeTooSmallFlow()

	result := analyzer.AnalyzeFlow(flow)
	if result != nil {
		t.Error("expected nil result for too-small flow")
	}
}

func TestAnalyzeFlows(t *testing.T) {
	cfg := config.DefaultCadenceConfig()
	analyzer := NewCadenceAnalyzer(cfg)
	flows := []*capture.NetworkFlow{makeAgentFlow(), makeHumanFlow(), makeTooSmallFlow()}

	results := analyzer.AnalyzeFlows(flows)
	if len(results) != 2 {
		t.Errorf("expected 2 results (skipping too-small), got %d", len(results))
	}
}

func TestCadenceResultToDict(t *testing.T) {
	result := &CadenceResult{
		FlowKeyStr:     "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
		Classification: ClassificationAgent,
		Confidence:     0.85,
		MeanIATMs:      45.0,
		StdIATMs:       3.0,
		CV:             0.067,
		PacketCount:    200,
		Evidence:       []string{"test evidence"},
	}
	d := result.ToDict()
	if d["classification"] != "agent" {
		t.Errorf("expected agent classification in dict, got %v", d["classification"])
	}
	if d["packet_count"] != 200 {
		t.Errorf("expected packet_count 200, got %v", d["packet_count"])
	}
}

func TestComputeRegularity(t *testing.T) {
	// Perfectly regular
	regular := make([]float64, 100)
	for i := range regular {
		regular[i] = 45.0
	}
	reg := computeRegularity(regular, 5.0)
	if reg < 0.8 {
		t.Errorf("expected high regularity for uniform data, got %f", reg)
	}

	// Empty/insufficient
	if computeRegularity(nil, 5.0) != 0.0 {
		t.Error("expected 0 for nil data")
	}
	if computeRegularity([]float64{1, 2}, 5.0) != 0.0 {
		t.Error("expected 0 for insufficient data")
	}
}

func TestComputePeriodicity(t *testing.T) {
	var regular, poisson []capture.Packet
	ts := 0.0
	for i := 0; i < 200; i++ {
		ts += 0.045
		regular = append(regular, capture.Packet{Timestamp: ts})
	}
	// Deterministic exponential-ish gaps (Poisson-like arrivals)
	ts = 0.0
	x := uint64(12345)
	for i := 0; i < 200; i++ {
		x = x*6364136223846793005 + 1442695040888963407
		u := float64(x>>11) / float64(1<<53)
		ts += -math.Log(1-u) * 0.5
		poisson = append(poisson, capture.Packet{Timestamp: ts})
	}
	if p := computePeriodicity(regular); p < 0.8 {
		t.Errorf("expected high periodicity for a fixed-interval stream, got %f", p)
	}
	if p := computePeriodicity(poisson); p > 0.3 {
		t.Errorf("expected low periodicity for Poisson arrivals, got %f", p)
	}
	if computePeriodicity(regular[:5]) != 0.0 {
		t.Error("expected 0 for insufficient data")
	}
}

func TestRegularityIsScaleFree(t *testing.T) {
	tight := make([]float64, 200)
	loose := make([]float64, 200)
	for i := range tight {
		tight[i] = 45 + float64(i%5-2)          // ±2ms around 45ms
		loose[i] = 45 + float64((i*37)%90) - 44 // spread 1..90ms
	}
	rt, rl := computeRegularity(tight, 5.0), computeRegularity(loose, 5.0)
	if rt <= rl {
		t.Errorf("tight timing should score higher regularity: tight=%f loose=%f", rt, rl)
	}
	// Same relative spread at the beacon time scale scores similarly.
	beacon := make([]float64, 200)
	for i := range beacon {
		beacon[i] = tight[i] * 100
	}
	if rb := computeRegularity(beacon, 5.0); math.Abs(rb-rt) > 0.15 {
		t.Errorf("regularity should be comparable across time scales: 45ms=%f 4.5s=%f", rt, rb)
	}
}

func TestFingerprintModel(t *testing.T) {
	// 45ms ± 3ms should match ollama-local well
	fps := NewCadenceAnalyzer(config.DefaultCadenceConfig()).fingerprint(45.0, 3.0)
	if len(fps) == 0 {
		t.Fatal("expected at least one fingerprint match")
	}
	// Should have some match with decent confidence
	found := false
	for _, fp := range fps {
		if fp.Confidence > 0.3 {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected at least one fingerprint with confidence > 0.3")
	}
}

func TestFingerprintModelNoMatch(t *testing.T) {
	// Very unusual timing should have low matches
	fps := NewCadenceAnalyzer(config.DefaultCadenceConfig()).fingerprint(500000.0, 100000.0)
	if len(fps) > 0 {
		for _, fp := range fps {
			if fp.Confidence > 0.5 {
				t.Error("expected no high-confidence matches for unusual timing")
			}
		}
	}
}

func TestDetectTransitionInsufficient(t *testing.T) {
	cfg := config.DefaultCadenceConfig()
	analyzer := NewCadenceAnalyzer(cfg)
	// Too short for transition detection
	iats := make([]float64, 10)
	idx := analyzer.detectTransition(iats)
	if idx != -1 {
		t.Errorf("expected -1 for insufficient data, got %d", idx)
	}
}

func TestMean(t *testing.T) {
	if mean(nil) != 0 {
		t.Error("expected 0 for nil")
	}
	if mean([]float64{1, 2, 3}) != 2.0 {
		t.Errorf("expected mean 2.0, got %f", mean([]float64{1, 2, 3}))
	}
}

func TestStddev(t *testing.T) {
	if stddev(nil) != 0 {
		t.Error("expected 0 for nil")
	}
	sd := stddev([]float64{10, 10, 10})
	if sd != 0 {
		t.Errorf("expected stddev 0 for uniform, got %f", sd)
	}
}

func TestClassificationConstants(t *testing.T) {
	if ClassificationAgent != "agent" {
		t.Error("wrong agent constant")
	}
	if ClassificationHuman != "human" {
		t.Error("wrong human constant")
	}
	if ClassificationMixed != "mixed" {
		t.Error("wrong mixed constant")
	}
	if ClassificationUnknown != "unknown" {
		t.Error("wrong unknown constant")
	}
}

// ---- Rule Tests ----

func TestBuiltinRules(t *testing.T) {
	rules := BuiltinRules()
	if len(rules) != 9 {
		t.Errorf("expected 9 builtin rules, got %d", len(rules))
	}
	for _, r := range rules {
		if r.ID == "" {
			t.Error("rule ID should not be empty")
		}
		if r.Name == "" {
			t.Error("rule name should not be empty")
		}
		if !r.Enabled {
			t.Errorf("builtin rule %s should be enabled", r.ID)
		}
	}
}

func TestNewRuleEngine(t *testing.T) {
	engine := NewRuleEngine("", true)
	if len(engine.Rules) != 9 {
		t.Errorf("expected 9 rules with builtins, got %d", len(engine.Rules))
	}
}

func TestNewRuleEngineNoBuiltins(t *testing.T) {
	engine := NewRuleEngine("", false)
	if len(engine.Rules) != 0 {
		t.Errorf("expected 0 rules without builtins, got %d", len(engine.Rules))
	}
}

func TestEvaluateAgentFlow(t *testing.T) {
	engine := NewRuleEngine("", true)
	result := &CadenceResult{
		FlowKeyStr:     "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
		Classification: ClassificationAgent,
		Confidence:     0.85,
		MeanIATMs:      45.0,
		StdIATMs:       3.0,
		CV:             0.067,
		BestModelMatch: "ollama-local",
		ModelFingerprints: []ModelFingerprint{
			{ModelName: "ollama-local", Confidence: 0.8},
		},
		PacketCount:     200,
		DurationSeconds: 30.0,
	}

	matches := engine.Evaluate(result, nil)
	if len(matches) == 0 {
		t.Error("expected at least one rule match for agent flow")
	}
	// Should trigger AEGIS-001 at minimum
	found001 := false
	for _, m := range matches {
		if m.Rule.ID == "AEGIS-001" {
			found001 = true
		}
	}
	if !found001 {
		t.Error("expected AEGIS-001 to match")
	}
}

func TestEvaluateHumanFlow(t *testing.T) {
	engine := NewRuleEngine("", true)
	result := &CadenceResult{
		FlowKeyStr:     "10.0.0.3:5678 → 10.0.0.4:443 (tcp)",
		Classification: ClassificationHuman,
		Confidence:     0.75,
		MeanIATMs:      2500.0,
		CV:             1.5,
		PacketCount:    50,
	}

	matches := engine.Evaluate(result, nil)
	// Should NOT match any classification-based rules
	for _, m := range matches {
		if m.Rule.Conditions["classification"] != nil {
			t.Errorf("human flow should not trigger classification rules, got %s", m.Rule.ID)
		}
	}
}

func TestEvaluateMixedTransition(t *testing.T) {
	engine := NewRuleEngine("", true)
	result := &CadenceResult{
		FlowKeyStr:         "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
		Classification:     ClassificationMixed,
		Confidence:         0.7,
		TransitionDetected: true,
		TransitionIndex:    150,
		MeanIATMs:          60.0,
		CV:                 0.5,
		PacketCount:        300,
	}

	matches := engine.Evaluate(result, nil)
	found003 := false
	for _, m := range matches {
		if m.Rule.ID == "AEGIS-003" {
			found003 = true
		}
	}
	if !found003 {
		t.Error("expected AEGIS-003 (transition) to match")
	}
}

func TestEvaluateHighVolume(t *testing.T) {
	engine := NewRuleEngine("", true)
	result := &CadenceResult{
		FlowKeyStr:     "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
		Classification: ClassificationAgent,
		Confidence:     0.8,
		MeanIATMs:      45.0,
		CV:             0.1,
		PacketCount:    500,
	}

	key := capture.NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := capture.NewNetworkFlow(key)
	flow.TotalBytesForward = 500000
	flow.TotalBytesReverse = 600000

	matches := engine.Evaluate(result, flow)
	found007 := false
	for _, m := range matches {
		if m.Rule.ID == "AEGIS-007" {
			found007 = true
		}
	}
	if !found007 {
		t.Error("expected AEGIS-007 (high volume) to match")
	}
}

func TestEvaluateAll(t *testing.T) {
	engine := NewRuleEngine("", true)
	results := []*CadenceResult{
		{
			FlowKeyStr:     "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Classification: ClassificationAgent,
			Confidence:     0.85,
			MeanIATMs:      45.0,
			StdIATMs:       3.0,
			CV:             0.067,
			BestModelMatch: "ollama-local",
			ModelFingerprints: []ModelFingerprint{
				{ModelName: "ollama-local", Confidence: 0.8},
			},
			PacketCount: 200,
		},
	}

	key := capture.NewFlowKey("10.0.0.1", 1234, "10.0.0.2", 80, "tcp")
	flow := capture.NewNetworkFlow(key)

	matches := engine.EvaluateAll(results, []*capture.NetworkFlow{flow})
	if len(matches) == 0 {
		t.Error("expected at least one match from EvaluateAll")
	}
}

func TestEvaluateAllSeveritySorted(t *testing.T) {
	engine := NewRuleEngine("", true)
	// Create results that trigger both medium and high rules
	results := []*CadenceResult{
		{
			FlowKeyStr:         "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Classification:     ClassificationMixed,
			Confidence:         0.8,
			MeanIATMs:          50.0,
			CV:                 0.2,
			TransitionDetected: true,
			TransitionIndex:    100,
			PacketCount:        200,
		},
	}

	matches := engine.EvaluateAll(results, nil)
	// Verify sorted by severity
	for i := 1; i < len(matches); i++ {
		if SeverityOrder(matches[i-1].Severity) > SeverityOrder(matches[i].Severity) {
			t.Error("matches should be sorted by severity")
		}
	}
}

func TestRuleMatchToDict(t *testing.T) {
	match := RuleMatch{
		Rule:              Rule{ID: "TEST-001", Name: "Test Rule"},
		FlowKey:           "10.0.0.1:1234 → 10.0.0.2:80",
		MatchedConditions: []string{"cond1"},
		Severity:          "high",
		Details:           "test details",
	}
	d := match.ToDict()
	if d["rule_id"] != "TEST-001" {
		t.Error("expected rule_id in dict")
	}
	if d["severity"] != "high" {
		t.Error("expected severity in dict")
	}
}

func TestSeverityOrder(t *testing.T) {
	if SeverityOrder("critical") >= SeverityOrder("high") {
		t.Error("critical should be lower than high")
	}
	if SeverityOrder("high") >= SeverityOrder("medium") {
		t.Error("high should be lower than medium")
	}
	if SeverityOrder("unknown") != 5 {
		t.Errorf("unknown severity should be 5, got %d", SeverityOrder("unknown"))
	}
}

// ---- Threat Verdict Tests ----

func TestThreatVerdictToDict(t *testing.T) {
	verdict := ThreatVerdict{
		Severity:       "high",
		Classification: "agentic_attack",
		Summary:        "test summary",
		Confidence:     0.85,
		AnalysisTime:   1.234,
		IntentChains: []IntentChain{
			{ChainID: "c1", AttackType: "recon", Confidence: 0.7, Steps: []map[string]string{{"action": "scan"}}},
		},
		MITRETechniques:    []map[string]string{{"id": "T1071", "name": "App Layer Protocol"}},
		RecommendedActions: []string{"block"},
	}

	d := verdict.ToDict()
	if d["severity"] != "high" {
		t.Error("expected severity in dict")
	}
	chains := d["intent_chains"].([]map[string]interface{})
	if len(chains) != 1 {
		t.Errorf("expected 1 chain, got %d", len(chains))
	}
}

func TestParseThreatVerdict(t *testing.T) {
	data := map[string]interface{}{
		"severity":       "high",
		"classification": "agentic_attack",
		"summary":        "detected attack",
		"confidence":     0.9,
		"intent_chains": []interface{}{
			map[string]interface{}{
				"chain_id":    "c1",
				"attack_type": "recon",
				"confidence":  0.8,
				"steps": []interface{}{
					map[string]interface{}{"action": "scan", "evidence": "port scan detected"},
				},
			},
		},
		"mitre_techniques": []interface{}{
			map[string]interface{}{"id": "T1071", "name": "Application Layer Protocol"},
		},
		"recommended_actions": []interface{}{"block IP", "investigate"},
	}

	verdict := ParseThreatVerdict(data)
	if verdict.Severity != "high" {
		t.Errorf("expected severity high, got %s", verdict.Severity)
	}
	if verdict.Classification != "agentic_attack" {
		t.Errorf("expected classification agentic_attack, got %s", verdict.Classification)
	}
	if len(verdict.IntentChains) != 1 {
		t.Errorf("expected 1 intent chain, got %d", len(verdict.IntentChains))
	}
	if len(verdict.MITRETechniques) != 1 {
		t.Errorf("expected 1 MITRE technique, got %d", len(verdict.MITRETechniques))
	}
	if len(verdict.RecommendedActions) != 2 {
		t.Errorf("expected 2 actions, got %d", len(verdict.RecommendedActions))
	}
}

func TestParseThreatVerdictDefaults(t *testing.T) {
	data := map[string]interface{}{}
	verdict := ParseThreatVerdict(data)
	if verdict.Severity != "medium" {
		t.Errorf("expected default severity medium, got %s", verdict.Severity)
	}
	if verdict.Classification != "unknown" {
		t.Errorf("expected default classification unknown, got %s", verdict.Classification)
	}
	if verdict.Confidence != 0.5 {
		t.Errorf("expected default confidence 0.5, got %f", verdict.Confidence)
	}
}

func TestBuildAnalysisContext(t *testing.T) {
	suspicious := []*CadenceResult{
		{
			FlowKeyStr:     "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
			Classification: ClassificationAgent,
			Confidence:     0.85,
			MeanIATMs:      45.0,
			StdIATMs:       3.0,
			CV:             0.067,
			Evidence:       []string{"low CV"},
		},
	}
	all := suspicious
	flows := []*capture.NetworkFlow{}

	ctx := BuildAnalysisContext(suspicious, all, flows)
	if ctx == "" {
		t.Error("expected non-empty context")
	}
}

func TestKnownModelProfiles(t *testing.T) {
	if len(KnownModelProfiles) != 9 {
		t.Errorf("expected 9 model profiles, got %d", len(KnownModelProfiles))
	}
	for name, profile := range KnownModelProfiles {
		if profile.MeanMs <= 0 {
			t.Errorf("model %s has invalid mean", name)
		}
		if profile.StdMs <= 0 {
			t.Errorf("model %s has invalid std", name)
		}
	}
}

func TestKnownC2Profiles(t *testing.T) {
	if len(KnownC2Profiles) != 7 {
		t.Errorf("expected 7 C2 profiles, got %d", len(KnownC2Profiles))
	}
	for name, profile := range KnownC2Profiles {
		if profile.MeanMs <= 0 {
			t.Errorf("C2 profile %s has invalid mean", name)
		}
	}
}

func TestGetFloat(t *testing.T) {
	f, ok := getFloat(3.14)
	if !ok || f != 3.14 {
		t.Error("expected float64 conversion")
	}
	f, ok = getFloat(42)
	if !ok || f != 42.0 {
		t.Error("expected int conversion")
	}
	_, ok = getFloat("not a number")
	if ok {
		t.Error("expected false for string")
	}
}

func TestComputeRegularityAllSame(t *testing.T) {
	data := make([]float64, 100)
	for i := range data {
		data[i] = 42.0
	}
	reg := computeRegularity(data, 5.0)
	if reg < 0.99 {
		t.Errorf("expected ~1.0 regularity for identical values, got %f", reg)
	}
}

func TestClassifyMixedOnTransition(t *testing.T) {
	analyzer := NewCadenceAnalyzer(config.DefaultCadenceConfig())
	iats := make([]float64, 0, 150)
	for i := 0; i < 50; i++ {
		iats = append(iats, 500+float64((i*733)%4000)) // irregular human gaps
	}
	for i := 0; i < 100; i++ {
		iats = append(iats, 45+float64(i%3)) // regular token stream
	}
	idx := analyzer.detectTransition(iats)
	if idx < 45 || idx > 55 {
		t.Fatalf("expected transition near index 50, got %d", idx)
	}
	r := &CadenceResult{TransitionDetected: true, TransitionIndex: idx, CV: 2.0}
	cls, conf, ev := analyzer.classify(r, iats)
	if cls != ClassificationMixed || conf < 0.6 || len(ev) == 0 {
		t.Errorf("expected mixed with evidence, got %s %.2f %v", cls, conf, ev)
	}
}

func TestSyntheticPatternsClassifyCorrectly(t *testing.T) {
	want := map[string]CadenceClassification{
		"agent": ClassificationAgent, "human": ClassificationHuman,
		"mixed": ClassificationMixed, "beacon": ClassificationAgent,
	}
	wantRule := map[string]string{"agent": "AEGIS-001", "mixed": "AEGIS-003", "beacon": "AEGIS-008"}
	engine := NewRuleEngine("", true)
	for pattern, cls := range want {
		for seed := int64(0); seed < 25; seed++ {
			flows, err := capture.GenerateTestFlowsSeed(pattern, seed)
			if err != nil {
				t.Fatal(err)
			}
			results := NewCadenceAnalyzer(config.DefaultCadenceConfig()).AnalyzeFlows(flows)
			if len(results) != 1 || results[0].Classification != cls {
				t.Fatalf("%s seed %d: got %+v", pattern, seed, results)
			}
			matches := engine.EvaluateAll(results, flows)
			if pattern == "human" && len(matches) > 0 {
				t.Fatalf("human seed %d: unexpected rule matches %v", seed, matches[0].Rule.ID)
			}
			if r := wantRule[pattern]; r != "" {
				found := false
				for _, m := range matches {
					found = found || m.Rule.ID == r
				}
				if !found {
					t.Fatalf("%s seed %d: expected %s", pattern, seed, r)
				}
			}
		}
	}
}

func TestAgentFlowMeanIAT(t *testing.T) {
	flow := makeAgentFlow()
	iats := flow.ReverseIATs()
	if len(iats) == 0 {
		t.Fatal("expected reverse IATs")
	}
	m := mean(iats)
	if m < 40 || m > 50 {
		t.Errorf("expected mean IAT ~45ms for agent flow, got %f", m)
	}
}

func TestRuleDisabled(t *testing.T) {
	engine := &RuleEngine{
		Rules: []Rule{
			{ID: "TEST-001", Name: "Disabled Rule", Severity: "high", Conditions: map[string]interface{}{"classification": "agent"}, Enabled: false},
		},
	}
	result := &CadenceResult{Classification: ClassificationAgent, Confidence: 0.9}
	matches := engine.Evaluate(result, nil)
	if len(matches) != 0 {
		t.Error("disabled rule should not match")
	}
}

func TestEvaluateC2Beaconing(t *testing.T) {
	engine := NewRuleEngine("", true)
	result := &CadenceResult{
		FlowKeyStr:      "10.0.0.1:1234 → 10.0.0.2:80 (tcp)",
		Classification:  ClassificationAgent,
		Confidence:      0.7,
		MeanIATMs:       5000.0,
		CV:              0.2,
		RegularityScore: 0.85,
		PacketCount:     100,
	}

	matches := engine.Evaluate(result, nil)
	found008 := false
	for _, m := range matches {
		if m.Rule.ID == "AEGIS-008" {
			found008 = true
		}
	}
	if !found008 {
		t.Error("expected AEGIS-008 (C2 beaconing) to match")
	}
}

func TestModelFingerprintC2(t *testing.T) {
	// C2-like timing at 5000ms ± 1000ms
	fps := NewCadenceAnalyzer(config.DefaultCadenceConfig()).fingerprint(5000.0, 1000.0)
	foundC2 := false
	for _, fp := range fps {
		if len(fp.ModelName) > 3 && fp.ModelName[:3] == "c2:" {
			foundC2 = true
			break
		}
	}
	if !foundC2 {
		t.Error("expected C2 fingerprint match for 5000ms timing")
	}
}

func TestRoundedValues(t *testing.T) {
	result := &CadenceResult{
		Confidence: 0.123456789,
		MeanIATMs:  45.123456,
		StdIATMs:   3.987654,
		CV:         0.088765,
	}
	d := result.ToDict()
	conf := d["confidence"].(float64)
	if math.Abs(conf-0.123) > 0.001 {
		t.Errorf("expected rounded confidence, got %f", conf)
	}
}
