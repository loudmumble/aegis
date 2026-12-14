package detection

import (
	"fmt"
	"os"
	"sort"

	"github.com/loudmumble/aegis/internal/capture"
	"gopkg.in/yaml.v3"
)

// Rule is a detection rule. All conditions present must hold for a match.
type Rule struct {
	ID          string                 `json:"id" yaml:"id"`
	Name        string                 `json:"name" yaml:"name"`
	Description string                 `json:"description" yaml:"description"`
	Severity    string                 `json:"severity" yaml:"severity"`
	Tags        []string               `json:"tags" yaml:"tags"`
	Conditions  map[string]interface{} `json:"conditions" yaml:"conditions"`
	Enabled     bool                   `json:"enabled" yaml:"enabled"`
	Source      string                 `json:"source" yaml:"-"` // "builtin" or the file it came from
}

// ruleFile mirrors Rule but lets "enabled" default to true when omitted.
type ruleFile struct {
	ID          string                 `yaml:"id"`
	Name        string                 `yaml:"name"`
	Description string                 `yaml:"description"`
	Severity    string                 `yaml:"severity"`
	Tags        []string               `yaml:"tags"`
	Conditions  map[string]interface{} `yaml:"conditions"`
	Enabled     *bool                  `yaml:"enabled"`
}

// ConditionKeys documents every condition the engine understands.
var ConditionKeys = map[string]string{
	"classification":       "string: agent | human | mixed | unknown",
	"min_confidence":       "number: classification confidence ≥ value",
	"mean_iat_range":       "[low, high] ms: mean IAT within range",
	"cv_max":               "number: coefficient of variation ≤ value",
	"has_model_match":      "bool: an LLM timing profile matched (≥ 0.5)",
	"has_c2_match":         "bool: a C2 beacon profile matched (≥ 0.5)",
	"model_confidence_min": "number: best LLM profile similarity ≥ value",
	"transition_detected":  "bool: human→agent transition detected (or not)",
	"min_duration_seconds": "number: flow duration ≥ value",
	"min_packets":          "number: flow packet count ≥ value",
	"regularity_min":       "number: regularity score ≥ value",
	"autocorrelation_min":  "number: arrival periodicity ≥ value",
	"min_bytes":            "number: total bytes in both directions ≥ value",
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
	rules := []Rule{
		{ID: "AEGIS-001", Name: "LLM Streaming Cadence Detected", Description: "Flow exhibits inter-arrival timing consistent with LLM token streaming.", Severity: "medium", Tags: []string{"cadence", "llm", "streaming"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.6, "mean_iat_range": []interface{}{15.0, 80.0}, "cv_max": 0.3}, Enabled: true},
		{ID: "AEGIS-002", Name: "High-Confidence Agent Traffic", Description: "Flow shows strong evidence of LLM agent activity.", Severity: "high", Tags: []string{"cadence", "llm", "high-confidence"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.8, "has_model_match": true}, Enabled: true},
		{ID: "AEGIS-003", Name: "Human-to-Agent Transition", Description: "Session exhibits a transition from human-like to agent-like timing.", Severity: "high", Tags: []string{"cadence", "transition", "handoff"}, Conditions: map[string]interface{}{"classification": "mixed", "transition_detected": true}, Enabled: true},
		{ID: "AEGIS-004", Name: "Sustained Agent Session", Description: "Agent-classified flow active for an extended period.", Severity: "high", Tags: []string{"cadence", "sustained", "autonomous"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.6, "min_duration_seconds": 120.0, "min_packets": 200.0}, Enabled: true},
		{ID: "AEGIS-005", Name: "Perfectly Regular Traffic", Description: "Traffic shows near-zero timing variance — unnaturally regular.", Severity: "medium", Tags: []string{"cadence", "automation", "regularity"}, Conditions: map[string]interface{}{"regularity_min": 0.9, "cv_max": 0.1}, Enabled: true},
		{ID: "AEGIS-006", Name: "Known LLM Model Timing Profile", Description: "Inter-packet timing is consistent with a configured LLM timing profile (built-in profiles are uncalibrated).", Severity: "medium", Tags: []string{"fingerprint", "itt", "model-detection"}, Conditions: map[string]interface{}{"has_model_match": true, "model_confidence_min": 0.7}, Enabled: true},
		{ID: "AEGIS-007", Name: "High-Volume Agent Data Transfer", Description: "Agent-classified flow has transferred a large amount of data.", Severity: "critical", Tags: []string{"exfiltration", "volume", "agent"}, Conditions: map[string]interface{}{"classification": "agent", "min_confidence": 0.6, "min_bytes": 1000000.0}, Enabled: true},
		{ID: "AEGIS-008", Name: "C2 Beaconing Pattern", Description: "Flow exhibits regular second-scale timing consistent with C2 beacon callbacks.", Severity: "high", Tags: []string{"cadence", "c2", "beaconing"}, Conditions: map[string]interface{}{"mean_iat_range": []interface{}{500.0, 10000.0}, "cv_max": 0.30, "regularity_min": 0.50}, Enabled: true},
		{ID: "AEGIS-009", Name: "Periodic Network Beaconing", Description: "Packet arrivals are strongly periodic at second-scale intervals, indicating periodic callbacks.", Severity: "high", Tags: []string{"cadence", "c2", "autocorrelation", "beaconing"}, Conditions: map[string]interface{}{"autocorrelation_min": 0.50, "mean_iat_range": []interface{}{500.0, 10000.0}, "cv_max": 0.5}, Enabled: true},
	}
	for i := range rules {
		rules[i].Source = "builtin"
	}
	return rules
}

// RuleEngine evaluates detection rules against flow analysis results.
type RuleEngine struct {
	Rules []Rule
	// LoadErrors lists custom rule files or rules that were rejected.
	LoadErrors []error
}

// NewRuleEngine creates a RuleEngine with optional built-in and custom rules.
// Custom rules are read from *.yaml, *.yml and *.json files in rulesDir; a
// missing directory is not an error. Invalid files/rules are skipped and
// recorded in LoadErrors.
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
	if _, err := os.Stat(rulesDir); os.IsNotExist(err) {
		return
	}
	files, err := globConfigFiles(rulesDir)
	if err != nil {
		e.LoadErrors = append(e.LoadErrors, err)
		return
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			e.LoadErrors = append(e.LoadErrors, err)
			continue
		}
		var list []ruleFile
		if err := yaml.Unmarshal(data, &list); err != nil {
			var single ruleFile
			if err2 := yaml.Unmarshal(data, &single); err2 != nil {
				e.LoadErrors = append(e.LoadErrors, fmt.Errorf("%s: %w", path, err2))
				continue
			}
			list = []ruleFile{single}
		}
		for _, rf := range list {
			r := Rule{ID: rf.ID, Name: rf.Name, Description: rf.Description, Severity: rf.Severity,
				Tags: rf.Tags, Conditions: rf.Conditions, Enabled: rf.Enabled == nil || *rf.Enabled, Source: path}
			if err := ValidateRule(r); err != nil {
				e.LoadErrors = append(e.LoadErrors, fmt.Errorf("%s: %w", path, err))
				continue
			}
			e.Rules = append(e.Rules, r)
		}
	}
}

// ValidateRule rejects rules that would silently never match or match too broadly.
func ValidateRule(r Rule) error {
	if r.ID == "" {
		return fmt.Errorf("rule is missing an id")
	}
	if SeverityOrder(r.Severity) > 4 {
		return fmt.Errorf("rule %s: invalid severity %q", r.ID, r.Severity)
	}
	if len(r.Conditions) == 0 {
		return fmt.Errorf("rule %s: no conditions", r.ID)
	}
	for k, v := range r.Conditions {
		if _, ok := ConditionKeys[k]; !ok {
			return fmt.Errorf("rule %s: unknown condition %q", r.ID, k)
		}
		switch k {
		case "classification":
			if _, ok := v.(string); !ok {
				return fmt.Errorf("rule %s: %s must be a string", r.ID, k)
			}
		case "has_model_match", "has_c2_match", "transition_detected":
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("rule %s: %s must be true or false", r.ID, k)
			}
		case "mean_iat_range":
			if _, _, ok := getRange(v); !ok {
				return fmt.Errorf("rule %s: mean_iat_range must be [low, high]", r.ID)
			}
		default:
			if _, ok := getFloat(v); !ok {
				return fmt.Errorf("rule %s: %s must be a number", r.ID, k)
			}
		}
	}
	return nil
}

func getFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

func getRange(v interface{}) (float64, float64, bool) {
	arr, ok := v.([]interface{})
	if !ok || len(arr) != 2 {
		return 0, 0, false
	}
	lo, lok := getFloat(arr[0])
	hi, hok := getFloat(arr[1])
	return lo, hi, lok && hok
}

// Evaluate evaluates all enabled rules against a single cadence result. Every
// condition in a rule must hold; a condition that cannot be evaluated (for
// example min_bytes without flow data) fails the rule.
func (e *RuleEngine) Evaluate(result *CadenceResult, flow *capture.NetworkFlow) []RuleMatch {
	var matches []RuleMatch
	for _, rule := range e.Rules {
		if !rule.Enabled {
			continue
		}
		if matched, ok := evaluateRule(rule, result, flow); ok {
			matches = append(matches, RuleMatch{
				Rule:              rule,
				FlowKey:           result.FlowKeyStr,
				MatchedConditions: matched,
				Severity:          rule.Severity,
				Details:           rule.Description,
			})
		}
	}
	return matches
}

func evaluateRule(rule Rule, r *CadenceResult, flow *capture.NetworkFlow) ([]string, bool) {
	if len(rule.Conditions) == 0 {
		return nil, false
	}
	// Evaluate in a fixed order so matched_conditions output is stable.
	keys := make([]string, 0, len(rule.Conditions))
	for k := range rule.Conditions {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var matched []string
	for _, k := range keys {
		v := rule.Conditions[k]
		var desc string
		ok := false
		switch k {
		case "classification":
			s, _ := v.(string)
			ok = string(r.Classification) == s
			desc = fmt.Sprintf("classification=%s", s)
		case "min_confidence":
			f, fok := getFloat(v)
			ok = fok && r.Confidence >= f
			desc = fmt.Sprintf("confidence=%.2f≥%.2f", r.Confidence, f)
		case "mean_iat_range":
			lo, hi, rok := getRange(v)
			ok = rok && r.MeanIATMs >= lo && r.MeanIATMs <= hi
			desc = fmt.Sprintf("mean_iat=%.1fms in [%.0f,%.0f]", r.MeanIATMs, lo, hi)
		case "cv_max":
			f, fok := getFloat(v)
			ok = fok && r.CV <= f
			desc = fmt.Sprintf("cv=%.3f≤%.2f", r.CV, f)
		case "has_model_match":
			b, _ := v.(bool)
			ok = (r.BestModelMatch != "") == b
			desc = fmt.Sprintf("model_match=%s", r.BestModelMatch)
		case "has_c2_match":
			b, _ := v.(bool)
			ok = (r.BestC2Match != "") == b
			desc = fmt.Sprintf("c2_match=%s", r.BestC2Match)
		case "model_confidence_min":
			f, fok := getFloat(v)
			top := 0.0
			for _, fp := range r.ModelFingerprints {
				if fp.Kind == "llm" {
					top = fp.Confidence
					break
				}
			}
			ok = fok && top >= f
			desc = fmt.Sprintf("model_confidence=%.2f≥%.2f", top, f)
		case "transition_detected":
			b, _ := v.(bool)
			ok = r.TransitionDetected == b
			desc = fmt.Sprintf("transition_detected=%v", r.TransitionDetected)
		case "min_duration_seconds":
			f, fok := getFloat(v)
			ok = fok && r.DurationSeconds >= f
			desc = fmt.Sprintf("duration=%.0fs≥%.0fs", r.DurationSeconds, f)
		case "min_packets":
			f, fok := getFloat(v)
			ok = fok && float64(r.PacketCount) >= f
			desc = fmt.Sprintf("packets=%d≥%.0f", r.PacketCount, f)
		case "regularity_min":
			f, fok := getFloat(v)
			ok = fok && r.RegularityScore >= f
			desc = fmt.Sprintf("regularity=%.3f≥%.2f", r.RegularityScore, f)
		case "autocorrelation_min":
			f, fok := getFloat(v)
			ok = fok && r.AutocorrelationPeak >= f
			desc = fmt.Sprintf("autocorrelation=%.3f≥%.2f", r.AutocorrelationPeak, f)
		case "min_bytes":
			f, fok := getFloat(v)
			if flow != nil {
				total := flow.TotalBytesForward + flow.TotalBytesReverse
				ok = fok && float64(total) >= f
				desc = fmt.Sprintf("bytes=%d≥%.0f", total, f)
			}
		default:
			ok = false // unknown condition never matches
		}
		if !ok {
			return nil, false
		}
		matched = append(matched, desc)
	}
	return matched, true
}

// EvaluateAll evaluates all rules against all flows, most severe first.
func (e *RuleEngine) EvaluateAll(cadenceResults []*CadenceResult, flows []*capture.NetworkFlow) []RuleMatch {
	var allMatches []RuleMatch
	flowMap := make(map[string]*capture.NetworkFlow)
	for _, f := range flows {
		flowMap[f.Label()] = f
	}
	for _, result := range cadenceResults {
		allMatches = append(allMatches, e.Evaluate(result, flowMap[result.FlowKeyStr])...)
	}
	sort.SliceStable(allMatches, func(i, j int) bool {
		return SeverityOrder(allMatches[i].Severity) < SeverityOrder(allMatches[j].Severity)
	})
	return allMatches
}
