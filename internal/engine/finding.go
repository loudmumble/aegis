// Package engine holds Aegis's detectors and the code that runs them over
// normalized events: flow tagging, allowlists, LLM egress detection,
// operator-behavior detection, beacon pair scoring and host correlation.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Detector names.
const (
	DetLLMEgress   = "llm_egress"
	DetOperator    = "operator_behavior"
	DetBeacon      = "beacon"
	DetCorrelation = "correlation"
)

// Detectors lists the detector names in report order.
var Detectors = []string{DetCorrelation, DetLLMEgress, DetOperator, DetBeacon}

// Triage tells an analyst what to do with a finding.
type Triage struct {
	Why       string   `json:"why"`
	NextSteps []string `json:"next_steps"`
	Suppress  string   `json:"suppress"`
}

// Finding is one detection.
type Finding struct {
	ID         string             `json:"id"`
	RuleID     string             `json:"rule_id"`
	Detector   string             `json:"detector"`
	Class      string             `json:"class"`
	Severity   string             `json:"severity"`
	Score      float64            `json:"score"`      // raw detector score, 0–1
	Confidence float64            `json:"confidence"` // calibrated probability, 0–1
	Host       string             `json:"host"`       // the acting host (source)
	Peer       string             `json:"peer,omitempty"`
	PeerName   string             `json:"peer_name,omitempty"`
	FirstSeen  float64            `json:"first_seen"`
	LastSeen   float64            `json:"last_seen"`
	Day        string             `json:"day"`
	Title      string             `json:"title"`
	Summary    string             `json:"summary"`
	Evidence   []string           `json:"evidence"`
	Metrics    map[string]float64 `json:"metrics,omitempty"`
	Triage     Triage             `json:"triage"`
	MITRE      []string           `json:"mitre,omitempty"`
	Tags       []string           `json:"tags,omitempty"`
	Related    []string           `json:"related,omitempty"`
	Process    string             `json:"process,omitempty"`
}

// Key identifies a finding across runs: the same detector, class, host and
// peer on the same day is the same finding.
func (f *Finding) Key() string {
	return strings.Join([]string{f.Detector, f.Class, f.Host, f.Peer, f.Day}, "|")
}

func (f *Finding) finalize() {
	if f.Day == "" {
		f.Day = dayOf(f.FirstSeen)
	}
	sum := sha256.Sum256([]byte(f.Key()))
	f.ID = "AEG-" + hex.EncodeToString(sum[:])[:16]
	f.Score = round3(f.Score)
	f.Confidence = round3(f.Confidence)
}

func dayOf(ts float64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(int64(ts), 0).UTC().Format("2006-01-02")
}

// Severity names, most severe first.
var severities = []string{"critical", "high", "medium", "low", "info"}

// SeverityRank returns 0 for critical … 4 for info, 5 for unknown.
func SeverityRank(s string) int {
	for i, v := range severities {
		if v == s {
			return i
		}
	}
	return 5
}

// IsAlert reports whether a finding of this severity is an alert (low or
// above) rather than an informational observation.
func IsAlert(severity string) bool { return SeverityRank(severity) <= 3 }

func hostPair(a, b string) string { return fmt.Sprintf("%s → %s", a, b) }

// FinalizeFinding assigns the stable ID and day of a finding built outside
// the engine (for example research-mode findings).
func FinalizeFinding(f Finding) Finding {
	f.finalize()
	return f
}
