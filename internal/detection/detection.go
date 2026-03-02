// Package detection provides cadence analysis, rule evaluation, and threat analysis.
package detection

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
)

// CadenceClassification represents the result of cadence analysis.
type CadenceClassification string

const (
	ClassificationAgent   CadenceClassification = "agent"
	ClassificationHuman   CadenceClassification = "human"
	ClassificationMixed   CadenceClassification = "mixed"
	ClassificationUnknown CadenceClassification = "unknown"
)

// ModelProfile holds known LLM/C2 model ITT profiles (mean_ms, std_ms).
type ModelProfile struct {
	MeanMs float64
	StdMs  float64
}

// KnownModelProfiles maps model names to their ITT profiles.
var KnownModelProfiles = map[string]ModelProfile{
	"gpt-4o":            {32.0, 8.0},
	"gpt-4o-mini":       {25.0, 6.0},
	"claude-3.5-sonnet": {38.0, 7.0},
	"claude-opus-4-6":   {42.0, 9.0},
	"llama-3-70b":       {55.0, 12.0},
	"llama-4-scout":     {48.0, 10.0},
	"qwen-72b":          {50.0, 11.0},
	"deepseek-v3":       {40.0, 8.0},
	"ollama-local":      {45.0, 15.0},
}

// KnownC2Profiles maps C2 beaconing patterns to their profiles.
var KnownC2Profiles = map[string]ModelProfile{
	"voidlink-aggressive":   {4096.0, 819.0},
	"voidlink-paranoid":     {1024.0, 307.0},
	"cobalt-strike-default": {60000.0, 12000.0},
	"cobalt-strike-fast":    {5000.0, 1000.0},
	"generic-beacon-1s":     {1000.0, 200.0},
	"generic-beacon-5s":     {5000.0, 1000.0},
	"generic-beacon-30s":    {30000.0, 6000.0},
}

// ModelFingerprint represents a fingerprint match against a known model.
type ModelFingerprint struct {
	ModelName       string  `json:"model_name"`
	Confidence      float64 `json:"confidence"`
	MeanIATMs       float64 `json:"mean_iat_ms"`
	ProfileDistance float64 `json:"profile_distance"`
}

// CadenceResult holds the result of cadence analysis on a single flow.
type CadenceResult struct {
	FlowKeyStr          string                `json:"flow"`
	Classification      CadenceClassification `json:"classification"`
	Confidence          float64               `json:"confidence"`
	MeanIATMs           float64               `json:"mean_iat_ms"`
	StdIATMs            float64               `json:"std_iat_ms"`
	CV                  float64               `json:"cv"`
	RegularityScore     float64               `json:"regularity_score"`
	AutocorrelationPeak float64               `json:"autocorrelation_peak"`
	ModelFingerprints   []ModelFingerprint    `json:"model_fingerprints,omitempty"`
	BestModelMatch      string                `json:"best_model_match"`
	TransitionDetected  bool                  `json:"transition_detected"`
	TransitionIndex     int                   `json:"transition_index"`
	PacketCount         int                   `json:"packet_count"`
	DurationSeconds     float64               `json:"duration_seconds"`
	Evidence            []string              `json:"evidence"`
}

// ToDict serializes for JSON export.
func (r *CadenceResult) ToDict() map[string]interface{} {
	return map[string]interface{}{
		"flow":                 r.FlowKeyStr,
		"classification":       string(r.Classification),
		"confidence":           math.Round(r.Confidence*1000) / 1000,
		"mean_iat_ms":          math.Round(r.MeanIATMs*100) / 100,
		"std_iat_ms":           math.Round(r.StdIATMs*100) / 100,
		"cv":                   math.Round(r.CV*1000) / 1000,
		"regularity_score":     math.Round(r.RegularityScore*1000) / 1000,
		"autocorrelation_peak": math.Round(r.AutocorrelationPeak*1000) / 1000,
		"best_model_match":     r.BestModelMatch,
		"transition_detected":  r.TransitionDetected,
		"packet_count":         r.PacketCount,
		"duration_seconds":     math.Round(r.DurationSeconds*100) / 100,
		"evidence":             r.Evidence,
	}
}

// CadenceAnalyzer analyzes network flow timing to detect LLM-driven traffic.
type CadenceAnalyzer struct {
	Config config.CadenceConfig
}

// NewCadenceAnalyzer creates a new CadenceAnalyzer.
func NewCadenceAnalyzer(cfg config.CadenceConfig) *CadenceAnalyzer {
	return &CadenceAnalyzer{Config: cfg}
}

// AnalyzeFlow analyzes a single flow for LLM cadence patterns.
func (a *CadenceAnalyzer) AnalyzeFlow(flow *capture.NetworkFlow) *CadenceResult {
	iats := flow.ReverseIATs()
	if len(iats) < a.Config.MinPacketsForAnalysis {
		iats = flow.InterArrivalTimes()
		if len(iats) < a.Config.MinPacketsForAnalysis {
			return nil
		}
	}

	flowKeyStr := flow.Key.String()

	meanIAT := mean(iats)
	stdIAT := stddev(iats)
	cv := 0.0
	if meanIAT > 0 {
		cv = stdIAT / meanIAT
	} else {
		cv = math.Inf(1)
	}

	regularity := computeRegularity(iats)
	autocorrPeak := computeAutocorrelation(iats)
	fingerprints := fingerprintModel(meanIAT, stdIAT)
	transitionIdx := a.detectTransition(iats)

	classification, confidence, evidence := a.classify(cv, regularity, autocorrPeak, fingerprints, transitionIdx, meanIAT, stdIAT, iats)

	bestModel := ""
	if len(fingerprints) > 0 {
		bestModel = fingerprints[0].ModelName
	}

	return &CadenceResult{
		FlowKeyStr:          flowKeyStr,
		Classification:      classification,
		Confidence:          confidence,
		MeanIATMs:           meanIAT,
		StdIATMs:            stdIAT,
		CV:                  cv,
		RegularityScore:     regularity,
		AutocorrelationPeak: autocorrPeak,
		ModelFingerprints:   fingerprints,
		BestModelMatch:      bestModel,
		TransitionDetected:  transitionIdx >= 0,
		TransitionIndex:     transitionIdx,
		PacketCount:         flow.PacketCount(),
		DurationSeconds:     flow.Duration(),
		Evidence:            evidence,
	}
}

// AnalyzeFlows analyzes multiple flows.
func (a *CadenceAnalyzer) AnalyzeFlows(flows []*capture.NetworkFlow) []*CadenceResult {
	var results []*CadenceResult
	for _, flow := range flows {
		result := a.AnalyzeFlow(flow)
		if result != nil {
			results = append(results, result)
		}
	}
	return results
}

func mean(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range data {
		sum += v
	}
	return sum / float64(len(data))
}

func stddev(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	m := mean(data)
	sum := 0.0
	for _, v := range data {
		d := v - m
		sum += d * d
	}
	return math.Sqrt(sum / float64(len(data)))
}

func computeRegularity(iats []float64) float64 {
	if len(iats) < 5 {
		return 0.0
	}

	nBins := len(iats) / 4
	if nBins > 50 {
		nBins = 50
	}
	if nBins < 3 {
		return 0.0
	}

	// Find min/max for histogram
	minVal := iats[0]
	maxVal := iats[0]
	for _, v := range iats {
		if v < minVal {
			minVal = v
		}
		if v > maxVal {
			maxVal = v
		}
	}
	if maxVal == minVal {
		return 1.0 // All values identical = perfectly regular
	}

	binWidth := (maxVal - minVal) / float64(nBins)
	hist := make([]float64, nBins)
	for _, v := range iats {
		bin := int((v - minVal) / binWidth)
		if bin >= nBins {
			bin = nBins - 1
		}
		hist[bin]++
	}

	// Normalize to density
	total := float64(len(iats))
	for i := range hist {
		hist[i] /= total
	}

	// Compute normalized entropy
	entropy := 0.0
	for _, h := range hist {
		if h > 0 {
			entropy -= h * math.Log2(h+1e-10)
		}
	}
	entropy /= math.Log2(float64(nBins))

	regularity := 1.0 - entropy
	if regularity < 0 {
		regularity = 0
	}
	return regularity
}

func computeAutocorrelation(iats []float64) float64 {
	if len(iats) < 10 {
		return 0.0
	}

	m := mean(iats)
	centered := make([]float64, len(iats))
	for i, v := range iats {
		centered[i] = v - m
	}

	norm := 0.0
	for _, v := range centered {
		norm += v * v
	}
	if norm < 1e-10 {
		return 1.0 // Perfectly regular
	}

	maxLag := len(iats) / 2
	if maxLag > 50 {
		maxLag = 50
	}

	bestCorr := 0.0
	for lag := 1; lag < maxLag; lag++ {
		corr := 0.0
		for i := 0; i < len(centered)-lag; i++ {
			corr += centered[i] * centered[i+lag]
		}
		corr /= norm
		if corr > bestCorr {
			bestCorr = corr
		}
	}
	return bestCorr
}

func fingerprintModel(meanIAT, stdIAT float64) []ModelFingerprint {
	var fingerprints []ModelFingerprint

	for name, profile := range KnownModelProfiles {
		meanDist := math.Abs(meanIAT-profile.MeanMs) / math.Max(profile.StdMs, 1.0)
		stdDist := math.Abs(stdIAT-profile.StdMs) / math.Max(profile.StdMs, 1.0)
		distance := math.Sqrt(meanDist*meanDist + stdDist*stdDist)
		confidence := math.Exp(-distance * distance / 4.0)
		if confidence > 0.1 {
			fingerprints = append(fingerprints, ModelFingerprint{
				ModelName:       name,
				Confidence:      confidence,
				MeanIATMs:       meanIAT,
				ProfileDistance: distance,
			})
		}
	}

	for name, profile := range KnownC2Profiles {
		meanDist := math.Abs(meanIAT-profile.MeanMs) / math.Max(profile.StdMs, 1.0)
		stdDist := math.Abs(stdIAT-profile.StdMs) / math.Max(profile.StdMs, 1.0)
		distance := math.Sqrt(meanDist*meanDist + stdDist*stdDist)
		confidence := math.Exp(-distance * distance / 4.0)
		if confidence > 0.1 {
			fingerprints = append(fingerprints, ModelFingerprint{
				ModelName:       "c2:" + name,
				Confidence:      confidence,
				MeanIATMs:       meanIAT,
				ProfileDistance: distance,
			})
		}
	}

	sort.Slice(fingerprints, func(i, j int) bool {
		return fingerprints[i].Confidence > fingerprints[j].Confidence
	})

	if len(fingerprints) > 5 {
		fingerprints = fingerprints[:5]
	}
	return fingerprints
}

func (a *CadenceAnalyzer) detectTransition(iats []float64) int {
	window := a.Config.ITTWindowSize
	if len(iats) < window*2 {
		return -1
	}

	cvs := make([]float64, 0, len(iats)-window+1)
	for i := 0; i <= len(iats)-window; i++ {
		w := iats[i : i+window]
		m := mean(w)
		s := stddev(w)
		cv := 0.0
		if m > 0 {
			cv = s / m
		} else {
			cv = math.Inf(1)
		}
		cvs = append(cvs, cv)
	}

	if len(cvs) < 2 {
		return -1
	}

	for i := 1; i < len(cvs); i++ {
		if cvs[i-1] > 0.5 && cvs[i] < 0.2 {
			// Confirm it stays low
			remaining := cvs[i:]
			if len(remaining) >= 5 {
				avgRemaining := mean(remaining[:5])
				if avgRemaining < 0.25 {
					return i + window
				}
			}
		}
	}
	return -1
}

func (a *CadenceAnalyzer) classify(cv, regularity, autocorrPeak float64, fingerprints []ModelFingerprint, transitionIdx int, meanIAT, stdIAT float64, iats []float64) (CadenceClassification, float64, []string) {
	var evidence []string
	scores := map[string]float64{"agent": 0, "human": 0, "mixed": 0}

	// Feature 1: Coefficient of variation
	if cv < 0.15 {
		scores["agent"] += 0.3
		evidence = append(evidence, fmt.Sprintf("Very low CV (%.3f) — suspiciously regular timing", cv))
	} else if cv < 0.3 {
		scores["agent"] += 0.15
		evidence = append(evidence, fmt.Sprintf("Low CV (%.3f) — moderately regular", cv))
	} else if cv > 0.8 {
		scores["human"] += 0.25
		evidence = append(evidence, fmt.Sprintf("High CV (%.3f) — natural timing variance", cv))
	} else {
		evidence = append(evidence, fmt.Sprintf("Moderate CV (%.3f)", cv))
	}

	// Feature 2: Regularity score
	if regularity > a.Config.AgentRegularityThreshold {
		scores["agent"] += 0.25
		evidence = append(evidence, fmt.Sprintf("High regularity (%.3f) — above agent threshold", regularity))
	} else if regularity < a.Config.HumanJitterThreshold {
		scores["human"] += 0.2
		evidence = append(evidence, fmt.Sprintf("Low regularity (%.3f) — human-like jitter", regularity))
	}

	// Feature 3: Autocorrelation
	if autocorrPeak > 0.7 {
		scores["agent"] += 0.2
		evidence = append(evidence, fmt.Sprintf("Strong autocorrelation (%.3f) — periodic pattern", autocorrPeak))
	} else if autocorrPeak < 0.2 {
		scores["human"] += 0.15
		evidence = append(evidence, fmt.Sprintf("Weak autocorrelation (%.3f) — aperiodic", autocorrPeak))
	}

	// Feature 4: Model fingerprint match
	if len(fingerprints) > 0 && fingerprints[0].Confidence > 0.5 {
		scores["agent"] += 0.2
		evidence = append(evidence, fmt.Sprintf("Model fingerprint match: %s (%.0f%% confidence)", fingerprints[0].ModelName, fingerprints[0].Confidence*100))
	}

	// Feature 5: Transition detection
	if transitionIdx >= 0 {
		scores["mixed"] += 0.4
		scores["agent"] += 0.1
		evidence = append(evidence, fmt.Sprintf("Human→agent transition detected at packet ~%d", transitionIdx))
	}

	// Feature 6: IAT range check (LLMs typically 15-80ms per token)
	if meanIAT > 15.0 && meanIAT < 80.0 && stdIAT < 20.0 {
		scores["agent"] += 0.15
		evidence = append(evidence, fmt.Sprintf("IAT in LLM streaming range (%.1fms ± %.1fms)", meanIAT, stdIAT))
	}

	// Feature 6b: C2 beaconing range
	if meanIAT > 500.0 && meanIAT < 10000.0 && cv < 0.35 {
		scores["agent"] += 0.20
		evidence = append(evidence, fmt.Sprintf("IAT in C2 beaconing range (%.0fms ± %.0fms, CV=%.3f)", meanIAT, stdIAT, cv))
	}

	// Feature 7: Long pauses
	longPauses := 0
	for _, iat := range iats {
		if iat > 5000 {
			longPauses++
		}
	}
	if longPauses > 3 {
		scores["human"] += 0.2
		evidence = append(evidence, fmt.Sprintf("%d long pauses (>5s) — human think time", longPauses))
	} else if longPauses == 0 && len(iats) > 50 {
		scores["agent"] += 0.1
		evidence = append(evidence, "No long pauses in sustained session — agent-like")
	}

	// Determine winner
	total := scores["agent"] + scores["human"] + scores["mixed"]
	if total < 0.1 {
		return ClassificationUnknown, 0.0, evidence
	}

	if scores["mixed"] > scores["agent"] && scores["mixed"] > scores["human"] {
		confidence := scores["mixed"] / total
		if confidence > 0.95 {
			confidence = 0.95
		}
		return ClassificationMixed, confidence, evidence
	}

	if scores["agent"] > scores["human"] {
		confidence := scores["agent"] / total
		if confidence > 0.95 {
			confidence = 0.95
		}
		return ClassificationAgent, confidence, evidence
	}

	confidence := scores["human"] / total
	if confidence > 0.95 {
		confidence = 0.95
	}
	return ClassificationHuman, confidence, evidence
}

// ---- Rules ----

// Rule is a detection rule.
type Rule struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Severity    string                 `json:"severity"`
	Tags        []string               `json:"tags"`
	Conditions  map[string]interface{} `json:"conditions"`
	Enabled     bool                   `json:"enabled"`
}

// RuleMatch represents a rule that matched against a flow.
type RuleMatch struct {
	Rule              Rule     `json:"rule"`
	FlowKey           string   `json:"flow_key"`
	MatchedConditions []string `json:"matched_conditions"`
	Severity          string   `json:"severity"`
	Details           string   `json:"details"`
}

// ToDict serializes a RuleMatch.
func (m *RuleMatch) ToDict() map[string]interface{} {
	return map[string]interface{}{
		"rule_id":            m.Rule.ID,
		"rule_name":          m.Rule.Name,
		"severity":           m.Severity,
		"flow":               m.FlowKey,
		"matched_conditions": m.MatchedConditions,
		"details":            m.Details,
	}
}

// BuiltinRules returns the 9 built-in detection rules.
func BuiltinRules() []Rule {
	return []Rule{
		{ID: "AEGIS-001", Name: "LLM Streaming Cadence Detected", Description: "Flow exhibits inter-arrival timing consistent with LLM token streaming.", Severity: "medium", Tags: []string{"cadence", "llm", "streaming"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.6, "mean_iat_range": []interface{}{15.0, 80.0}, "cv_max": 0.3}, Enabled: true},
		{ID: "AEGIS-002", Name: "High-Confidence Agent Traffic", Description: "Flow shows strong evidence of LLM agent activity.", Severity: "high", Tags: []string{"cadence", "llm", "high-confidence"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.8, "has_model_match": true}, Enabled: true},
		{ID: "AEGIS-003", Name: "Human-to-Agent Transition", Description: "Session exhibits a transition from human-like to agent-like timing.", Severity: "high", Tags: []string{"cadence", "transition", "handoff"}, Conditions: map[string]interface{}{"classification": "mixed", "transition_detected": true}, Enabled: true},
		{ID: "AEGIS-004", Name: "Sustained Agent Session", Description: "Agent-classified flow active for an extended period.", Severity: "high", Tags: []string{"cadence", "sustained", "autonomous"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.6, "min_duration_seconds": 120.0, "min_packets": 200.0}, Enabled: true},
		{ID: "AEGIS-005", Name: "Perfectly Regular Traffic", Description: "Traffic shows near-zero timing variance — unnaturally regular.", Severity: "medium", Tags: []string{"cadence", "automation", "regularity"}, Conditions: map[string]interface{}{"regularity_min": 0.9, "cv_max": 0.1}, Enabled: true},
		{ID: "AEGIS-006", Name: "Known LLM Model in Encrypted Traffic", Description: "Inter-token timing fingerprint matches a known LLM model.", Severity: "medium", Tags: []string{"fingerprint", "itt", "model-detection"}, Conditions: map[string]interface{}{"has_model_match": true, "model_confidence_min": 0.7}, Enabled: true},
		{ID: "AEGIS-007", Name: "High-Volume Agent Data Transfer", Description: "Agent-classified flow has transferred a large amount of data.", Severity: "critical", Tags: []string{"exfiltration", "volume", "agent"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.6, "min_bytes": 1000000.0}, Enabled: true},
		{ID: "AEGIS-008", Name: "C2 Beaconing Pattern", Description: "Flow exhibits periodic timing consistent with C2 beacon callbacks.", Severity: "high", Tags: []string{"cadence", "c2", "beaconing"}, Conditions: map[string]interface{}{"mean_iat_range": []interface{}{500.0, 10000.0}, "cv_max": 0.30, "regularity_min": 0.70}, Enabled: true},
		{ID: "AEGIS-009", Name: "Periodic Network Beaconing", Description: "Strong autocorrelation at second-scale intervals indicates periodic network callbacks.", Severity: "high", Tags: []string{"cadence", "c2", "autocorrelation", "beaconing"}, Conditions: map[string]interface{}{"autocorrelation_min": 0.70, "mean_iat_range": []interface{}{500.0, 10000.0}}, Enabled: true},
	}
}

// RuleEngine evaluates detection rules against flow analysis results.
type RuleEngine struct {
	Rules []Rule
}

// NewRuleEngine creates a RuleEngine with optional built-in and custom rules.
func NewRuleEngine(rulesDir string, builtinEnabled bool) *RuleEngine {
	engine := &RuleEngine{}
	if builtinEnabled {
		engine.Rules = BuiltinRules()
	}
	if rulesDir != "" {
		engine.loadCustomRules(rulesDir)
	}
	return engine
}

func (e *RuleEngine) loadCustomRules(rulesDir string) {
	matches, err := filepath.Glob(filepath.Join(rulesDir, "*.json"))
	if err != nil {
		return
	}
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		// Try as array
		var rules []Rule
		if err := json.Unmarshal(data, &rules); err == nil {
			e.Rules = append(e.Rules, rules...)
			continue
		}
		// Try as single rule
		var rule Rule
		if err := json.Unmarshal(data, &rule); err == nil {
			e.Rules = append(e.Rules, rule)
		}
	}
}

func getFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func getBool(v interface{}) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func getString(v interface{}) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

// Evaluate evaluates all rules against a single cadence result.
func (e *RuleEngine) Evaluate(result *CadenceResult, flow *capture.NetworkFlow) []RuleMatch {
	var matches []RuleMatch

	for _, rule := range e.Rules {
		if !rule.Enabled {
			continue
		}

		var matchedConditions []string
		allMatch := true
		cond := rule.Conditions

		// Classification check
		if v, ok := getString(cond["classification"]); ok {
			if string(result.Classification) == v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("classification=%s", v))
			} else {
				allMatch = false
				continue
			}
		}

		// Confidence check
		if v, ok := getFloat(cond["min_confidence"]); ok {
			if result.Confidence >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("confidence=%.2f≥%.1f", result.Confidence, v))
			} else {
				allMatch = false
				continue
			}
		}

		// IAT range check
		if v, ok := cond["mean_iat_range"]; ok {
			if arr, ok := v.([]interface{}); ok && len(arr) == 2 {
				low, lok := getFloat(arr[0])
				high, hok := getFloat(arr[1])
				if lok && hok {
					if result.MeanIATMs >= low && result.MeanIATMs <= high {
						matchedConditions = append(matchedConditions, fmt.Sprintf("mean_iat=%.1fms in [%.0f,%.0f]", result.MeanIATMs, low, high))
					} else {
						allMatch = false
						continue
					}
				}
			}
		}

		// CV check
		if v, ok := getFloat(cond["cv_max"]); ok {
			if result.CV <= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("cv=%.3f≤%.2f", result.CV, v))
			} else {
				allMatch = false
				continue
			}
		}

		// Model match check
		if v, ok := getBool(cond["has_model_match"]); ok && v {
			if result.BestModelMatch != "" {
				matchedConditions = append(matchedConditions, fmt.Sprintf("model_match=%s", result.BestModelMatch))
			} else {
				allMatch = false
				continue
			}
		}

		// Model confidence check
		if v, ok := getFloat(cond["model_confidence_min"]); ok {
			topConf := 0.0
			if len(result.ModelFingerprints) > 0 {
				topConf = result.ModelFingerprints[0].Confidence
			}
			if topConf >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("model_confidence=%.2f", topConf))
			} else {
				allMatch = false
				continue
			}
		}

		// Transition check
		if v, ok := getBool(cond["transition_detected"]); ok {
			if result.TransitionDetected == v {
				matchedConditions = append(matchedConditions, "transition_detected")
			} else {
				allMatch = false
				continue
			}
		}

		// Duration check
		if v, ok := getFloat(cond["min_duration_seconds"]); ok {
			if result.DurationSeconds >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("duration=%.0fs", result.DurationSeconds))
			} else {
				allMatch = false
				continue
			}
		}

		// Packet count check
		if v, ok := getFloat(cond["min_packets"]); ok {
			if float64(result.PacketCount) >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("packets=%d", result.PacketCount))
			} else {
				allMatch = false
				continue
			}
		}

		// Regularity check
		if v, ok := getFloat(cond["regularity_min"]); ok {
			if result.RegularityScore >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("regularity=%.3f", result.RegularityScore))
			} else {
				allMatch = false
				continue
			}
		}

		// Autocorrelation check
		if v, ok := getFloat(cond["autocorrelation_min"]); ok {
			if result.AutocorrelationPeak >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("autocorrelation=%.3f", result.AutocorrelationPeak))
			} else {
				allMatch = false
				continue
			}
		}

		// Byte volume check
		if v, ok := getFloat(cond["min_bytes"]); ok && flow != nil {
			total := flow.TotalBytesForward + flow.TotalBytesReverse
			if float64(total) >= v {
				matchedConditions = append(matchedConditions, fmt.Sprintf("bytes=%d", total))
			} else {
				allMatch = false
				continue
			}
		}

		if allMatch && len(matchedConditions) > 0 {
			matches = append(matches, RuleMatch{
				Rule:              rule,
				FlowKey:           result.FlowKeyStr,
				MatchedConditions: matchedConditions,
				Severity:          rule.Severity,
				Details:           rule.Description,
			})
		}
	}

	return matches
}

// EvaluateAll evaluates all rules against all flows.
func (e *RuleEngine) EvaluateAll(cadenceResults []*CadenceResult, flows []*capture.NetworkFlow) []RuleMatch {
	var allMatches []RuleMatch

	flowMap := make(map[string]*capture.NetworkFlow)
	for _, f := range flows {
		flowMap[f.Key.String()] = f
	}

	for _, result := range cadenceResults {
		flow := flowMap[result.FlowKeyStr]
		matches := e.Evaluate(result, flow)
		allMatches = append(allMatches, matches...)
	}

	// Sort by severity
	severityOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.Slice(allMatches, func(i, j int) bool {
		return severityOrder[allMatches[i].Severity] < severityOrder[allMatches[j].Severity]
	})

	return allMatches
}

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
You are reviewing network flow analysis results from Aegis, an agentic intrusion detection system.

Your task: determine if the detected patterns indicate a malicious agentic attack, suspicious automation, benign AI agent usage, or normal human activity.

Respond in strict JSON with keys: severity, classification, summary, detailed_analysis, intent_chains, mitre_techniques, recommended_actions, confidence.`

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
		lines = append(lines, fmt.Sprintf("Flow: %s", result.FlowKeyStr))
		lines = append(lines, fmt.Sprintf("Classification: %s", result.Classification))
		lines = append(lines, fmt.Sprintf("Confidence: %.0f%%", result.Confidence*100))
		lines = append(lines, fmt.Sprintf("Mean IAT: %.2fms", result.MeanIATMs))
		lines = append(lines, fmt.Sprintf("Std IAT: %.2fms", result.StdIATMs))
		lines = append(lines, fmt.Sprintf("CV: %.3f", result.CV))
		lines = append(lines, fmt.Sprintf("Regularity Score: %.3f", result.RegularityScore))
		lines = append(lines, fmt.Sprintf("Duration: %.1fs", result.DurationSeconds))
		lines = append(lines, fmt.Sprintf("Packets: %d", result.PacketCount))
		if result.BestModelMatch != "" {
			lines = append(lines, fmt.Sprintf("Best Model Match: %s", result.BestModelMatch))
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
		Severity:         getStringOr(data, "severity", "medium"),
		Classification:   getStringOr(data, "classification", "unknown"),
		Summary:          getStringOr(data, "summary", ""),
		DetailedAnalysis: getStringOr(data, "detailed_analysis", ""),
		Confidence:       getFloatOr(data, "confidence", 0.5),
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
	if v, ok := m[key]; ok {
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
