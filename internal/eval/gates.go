package eval

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
)

// Gate is one pass condition.
type Gate struct {
	Phase  string  `json:"phase"`
	Name   string  `json:"name"`
	Metric string  `json:"metric"`
	Op     string  `json:"op"` // ">=" or "<="
	Target float64 `json:"target"`
	Value  float64 `json:"value"`
	Pass   bool    `json:"pass"`
	Note   string  `json:"note,omitempty"`
}

// Thresholds are the roadmap's proposed pass bars. Adjust once real data
// shows what is realistic.
type Thresholds struct {
	AgentRecall          float64 `json:"agent_recall_min"`
	BenignFAPerHostWeek  float64 `json:"benign_false_alerts_per_host_week_max"`
	EgressPrecision      float64 `json:"egress_precision_min"`
	ScannerAsAgentRate   float64 `json:"scanner_as_agent_rate_max"`
	BeaconRecallFloorRel float64 `json:"beacon_recall_vs_legacy_min_delta"`
}

// DefaultThresholds returns the roadmap's numbers.
func DefaultThresholds() Thresholds {
	return Thresholds{AgentRecall: 0.90, BenignFAPerHostWeek: 1.0, EgressPrecision: 0.99, ScannerAsAgentRate: 0.10, BeaconRecallFloorRel: 0}
}

// Gates evaluates the Phase 1 and Phase 2 gates. legacy (optional) is the
// legacy engine's metrics on the same split, for "beacon recall unchanged".
func Gates(m *Metrics, legacy *Metrics, t Thresholds) []Gate {
	ge := func(phase, name, metric string, v, target float64) Gate {
		return Gate{Phase: phase, Name: name, Metric: metric, Op: ">=", Target: target, Value: v, Pass: !math.IsNaN(v) && v >= target}
	}
	le := func(phase, name, metric string, v, target float64) Gate {
		return Gate{Phase: phase, Name: name, Metric: metric, Op: "<=", Target: target, Value: v, Pass: !math.IsNaN(v) && v <= target}
	}
	var gs []Gate
	gs = append(gs, le("1", "At most 1 false alert per host per week on the benign set", "benign_false_alerts_per_host_week", m.BenignFalseAlertsPerHostWeek, t.BenignFAPerHostWeek))
	if legacy != nil {
		g := ge("1", "Beacon recall not below the legacy engine", "beacon_recall", m.BeaconRecall, legacy.BeaconRecall+t.BeaconRecallFloorRel)
		g.Note = fmt.Sprintf("legacy beacon recall %s", FormatRate(legacy.BeaconRecall))
		gs = append(gs, g)
	} else {
		g := ge("1", "Beacon recall not below the legacy engine", "beacon_recall", m.BeaconRecall, math.NaN())
		g.Pass, g.Note = false, "needs --legacy-baseline"
		gs = append(gs, g)
	}
	gs = append(gs,
		ge("2", "Agent-operated intrusion recall at least 0.90", "agent_intrusion_recall", m.AgentRecall, t.AgentRecall),
		le("2", "At most 1 false alert per host per week on the benign set", "benign_false_alerts_per_host_week", m.BenignFalseAlertsPerHostWeek, t.BenignFAPerHostWeek),
		ge("2", "LLM egress precision on known providers at least 0.99", "llm_egress_precision_known_providers", m.EgressPrecisionKnown, t.EgressPrecision),
		le("2", "Scripted scanners labeled as AI agents in at most 10% of sessions", "scanner_as_agent_rate", m.ScannerAsAgentRate, t.ScannerAsAgentRate),
	)
	return gs
}

// AllPass reports whether every gate passed.
func AllPass(gs []Gate) bool {
	for _, g := range gs {
		if !g.Pass {
			return false
		}
	}
	return true
}

// FormatGates renders gates as text.
func FormatGates(gs []Gate) string {
	var b strings.Builder
	b.WriteString("Gates (proposed roadmap pass bars)\n")
	for _, g := range gs {
		st := "PASS"
		if !g.Pass {
			st = "FAIL"
		}
		fmt.Fprintf(&b, "  [%s] phase %s: %s — %s %s %s", st, g.Phase, g.Name, FormatRate(g.Value), g.Op, FormatRate(g.Target))
		if g.Note != "" {
			fmt.Fprintf(&b, " (%s)", g.Note)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Baseline is a stored metrics snapshot used to stop regressions in CI.
type Baseline struct {
	Engine  string             `json:"engine"`
	Mode    string             `json:"mode"`
	Split   string             `json:"split"`
	Metrics map[string]float64 `json:"metrics"`
}

// higherIsBetter lists the regression-checked metrics and their direction.
var higherIsBetter = map[string]bool{
	"agent_intrusion_recall": true, "beacon_recall": true, "llm_egress_recall": true, "correlation_recall": true,
	"llm_egress_precision_known_providers": true, "benign_false_alerts_per_host_week": false,
	"scanner_as_agent_rate": false, "human_as_agent_rate": false,
}

// Snapshot extracts the regression-checked metrics.
func (m *Metrics) Snapshot() Baseline {
	vals := map[string]float64{
		"agent_intrusion_recall": m.AgentRecall, "beacon_recall": m.BeaconRecall, "llm_egress_recall": m.EgressRecall,
		"correlation_recall": m.CorrelationRecall, "llm_egress_precision_known_providers": m.EgressPrecisionKnown,
		"benign_false_alerts_per_host_week": m.BenignFalseAlertsPerHostWeek, "scanner_as_agent_rate": m.ScannerAsAgentRate,
		"human_as_agent_rate": m.HumanAsAgentRate,
	}
	for k, v := range vals {
		if math.IsNaN(v) {
			vals[k] = -1 // JSON has no NaN; -1 means "not measurable"
		} else {
			vals[k] = math.Round(v*1e4) / 1e4
		}
	}
	return Baseline{Engine: m.Engine, Mode: m.Mode, Split: m.Split, Metrics: vals}
}

// WriteBaseline writes a snapshot to path.
func WriteBaseline(path string, b Baseline) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// ReadBaseline reads a snapshot.
func ReadBaseline(path string) (Baseline, error) {
	var b Baseline
	data, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(data, &b)
}

// Regressions compares m to a baseline and lists metrics that got worse by
// more than tol.
func Regressions(m *Metrics, base Baseline, tol float64) []string {
	cur := m.Snapshot().Metrics
	var out []string
	for k, higher := range higherIsBetter {
		b, ok := base.Metrics[k]
		c, ok2 := cur[k]
		if !ok || !ok2 || b < 0 || c < 0 {
			continue
		}
		if higher && c < b-tol {
			out = append(out, fmt.Sprintf("%s fell from %.4f to %.4f", k, b, c))
		}
		if !higher && c > b+tol {
			out = append(out, fmt.Sprintf("%s rose from %.4f to %.4f", k, b, c))
		}
	}
	return out
}

// LegacyMetricsFromBaseline rebuilds the parts of Metrics that gates need.
func LegacyMetricsFromBaseline(b Baseline) *Metrics {
	v := func(k string) float64 {
		x, ok := b.Metrics[k]
		if !ok || x < 0 {
			return math.NaN()
		}
		return x
	}
	return &Metrics{Engine: b.Engine, BeaconRecall: v("beacon_recall")}
}
