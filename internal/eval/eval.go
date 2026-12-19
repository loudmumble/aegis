// Package eval scores Aegis (or the legacy cadence engine) against a
// labeled dataset: precision and recall per detector and scenario class,
// false alerts per host-week, and the roadmap's pass gates.
package eval

import (
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/ingest"
)

// Engines that can be evaluated.
const (
	EngineAegis  = "aegis"
	EngineLegacy = "legacy"
)

// Options controls an evaluation run.
type Options struct {
	Split   string // scenario split ("test", "train", "all")
	Mode    string // input mode: pcap or zeek
	Engine  string // aegis or legacy
	Detect  config.DetectConfig
	Cadence config.CadenceConfig // legacy engine settings
	// Untuned ignores the site's inventory and allowlist (measures what an
	// untuned deployment would see).
	Untuned bool
	Workers int
	// LogDir is the scenario subdirectory read in zeek (log) mode (default
	// "zeek"; "zeek-real" or "suricata-real" for real tool output, see
	// scripts/run-zeek.sh and scripts/run-suricata.sh). Formats are detected per file.
	LogDir string
}

// ScenarioResult is the outcome on one scenario.
type ScenarioResult struct {
	ID          string   `json:"id"`
	Class       string   `json:"class"`
	Category    string   `json:"category"`
	HostDays    float64  `json:"host_days"`
	Expected    int      `json:"expected"`
	Matched     int      `json:"matched"`
	Missed      []string `json:"missed,omitempty"`
	FalseAlerts []string `json:"false_alerts,omitempty"`
	Alerts      int      `json:"alerts"`
	AgentAlert  bool     `json:"agent_alert"`
	Error       string   `json:"error,omitempty"`
	// per-detector counts
	DetTP map[string]int `json:"-"`
	DetFP map[string]int `json:"-"`
	DetEx map[string]int `json:"-"`
	DetMt map[string]int `json:"-"`
	// egress precision on known providers
	EgressKnownTP, EgressKnownFP int `json:"-"`
	// calibration samples
	Conf   []float64          `json:"-"`
	ConfOK []bool             `json:"-"`
	Cands  []engine.Candidate `json:"-"`
	CandOK []bool             `json:"-"`
}

// DetectorMetrics are precision/recall for one detector.
type DetectorMetrics struct {
	Expected  int     `json:"expected"`
	Matched   int     `json:"matched"`
	Recall    float64 `json:"recall"`
	Alerts    int     `json:"alerts"`
	TrueAlert int     `json:"true_alerts"`
	Precision float64 `json:"precision"`
}

// ClassMetrics summarize one scenario class.
type ClassMetrics struct {
	Category    string  `json:"category"`
	Scenarios   int     `json:"scenarios"`
	Expected    int     `json:"expected"`
	Matched     int     `json:"matched"`
	Recall      float64 `json:"recall"`
	FalseAlerts int     `json:"false_alerts"`
	HostDays    float64 `json:"host_days"`
	AgentAlerts int     `json:"scenarios_with_agent_alert"`
}

// Metrics is the full evaluation result.
type Metrics struct {
	Engine    string                      `json:"engine"`
	Mode      string                      `json:"mode"`
	Split     string                      `json:"split"`
	Untuned   bool                        `json:"untuned"`
	Scenarios int                         `json:"scenarios"`
	Detectors map[string]*DetectorMetrics `json:"detectors"`
	Classes   map[string]*ClassMetrics    `json:"classes"`

	AgentRecall                  float64 `json:"agent_intrusion_recall"`
	BeaconRecall                 float64 `json:"beacon_recall"`
	EgressRecall                 float64 `json:"llm_egress_recall"`
	CorrelationRecall            float64 `json:"correlation_recall"`
	EgressPrecisionKnown         float64 `json:"llm_egress_precision_known_providers"`
	BenignFalseAlerts            int     `json:"benign_false_alerts"`
	BenignHostDays               float64 `json:"benign_host_days"`
	BenignFalseAlertsPerHostWeek float64 `json:"benign_false_alerts_per_host_week"`
	ScannerAsAgentRate           float64 `json:"scanner_as_agent_rate"`
	HumanAsAgentRate             float64 `json:"human_as_agent_rate"`
	Brier                        float64 `json:"calibration_brier"`
	ECE                          float64 `json:"calibration_ece"`
	Errors                       int     `json:"errors"`

	Results []ScenarioResult `json:"results,omitempty"`
}

// Run evaluates every scenario of the chosen split.
func Run(ds *dataset.Dataset, o Options) (*Metrics, error) {
	if o.Mode == "" {
		o.Mode = "pcap"
	}
	if o.Mode != "pcap" && o.Mode != "zeek" {
		return nil, fmt.Errorf("mode must be pcap or zeek")
	}
	if o.Engine == "" {
		o.Engine = EngineAegis
	}
	if o.Engine != EngineAegis && o.Engine != EngineLegacy {
		return nil, fmt.Errorf("engine must be aegis or legacy")
	}
	if o.Engine == EngineLegacy && o.Mode != "pcap" {
		return nil, fmt.Errorf("the legacy engine only reads pcap input")
	}
	if o.Workers <= 0 {
		o.Workers = runtime.NumCPU()
	}
	scens, err := ds.Scenarios(o.Split)
	if err != nil {
		return nil, err
	}
	det := runDetectConfig(ds, o)
	if _, err := engine.New(det, nil); err != nil {
		return nil, err
	}
	results := make([]ScenarioResult, len(scens))
	var wg sync.WaitGroup
	ch := make(chan int)
	for w := 0; w < o.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				results[i] = scoreScenario(&scens[i], o, det)
			}
		}()
	}
	for i := range scens {
		ch <- i
	}
	close(ch)
	wg.Wait()
	return aggregate(results, o), nil
}

// finding is the minimal shape both engines produce for scoring.
type finding struct {
	Detector, Class, Host, Peer, PeerName, Severity, Title string
	Confidence                                             float64
}

func scoreScenario(s *dataset.Scenario, o Options, det config.DetectConfig) ScenarioResult {
	r := ScenarioResult{ID: s.Labels.ID, Class: s.Labels.Class, Category: s.Labels.Category, HostDays: s.Labels.HostDays,
		DetTP: map[string]int{}, DetFP: map[string]int{}, DetEx: map[string]int{}, DetMt: map[string]int{}}
	fs, cands, err := scenarioFindings(s, o, det)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	for _, c := range cands {
		r.Cands = append(r.Cands, c)
		r.CandOK = append(r.CandOK, candidateMatches(c, s.Labels.Expect, o.Mode))
	}
	var expect []dataset.Expectation
	for _, e := range s.Labels.Expect {
		if e.Applies(o.Mode) {
			expect = append(expect, e)
		}
	}
	r.Expected = len(expect)
	used := make([]bool, len(fs))
	for _, e := range expect {
		r.DetEx[e.Detector]++
		hit := false
		for i, f := range fs {
			if engine.IsAlert(f.Severity) && matches(f, e) {
				used[i] = true
				hit = true
			}
		}
		if hit {
			r.Matched++
			r.DetMt[e.Detector]++
		} else {
			r.Missed = append(r.Missed, fmt.Sprintf("%s host=%s peer=%s", e.Detector, e.Host, e.Peer))
		}
	}
	for i, f := range fs {
		if f.Detector == engine.DetOperator && f.Class == engine.ClassAgent && engine.IsAlert(f.Severity) {
			r.AgentAlert = true
		}
		if !engine.IsAlert(f.Severity) {
			continue
		}
		r.Alerts++
		ok := used[i]
		if !ok {
			// A finding that matches no expectation is still not false if it
			// names a host that an expectation covers with the same detector
			// (for example a second beacon class on the same implant).
			for _, e := range expect {
				if e.Detector == f.Detector && e.Host == f.Host && (e.Peer == "" || e.Peer == f.Peer || e.Peer == f.PeerName) {
					ok = true
				}
			}
		}
		if ok {
			r.DetTP[f.Detector]++
		} else {
			r.DetFP[f.Detector]++
			r.FalseAlerts = append(r.FalseAlerts, fmt.Sprintf("[%s] %s/%s %s→%s: %s", f.Severity, f.Detector, f.Class, f.Host, nonEmpty(f.PeerName, f.Peer), f.Title))
		}
		if f.Detector == engine.DetLLMEgress && f.Class == engine.ClassUnapprovedAPI {
			if ok {
				r.EgressKnownTP++
			} else {
				r.EgressKnownFP++
			}
		}
		if o.Engine == EngineAegis && f.Detector != engine.DetCorrelation {
			r.Conf = append(r.Conf, f.Confidence)
			r.ConfOK = append(r.ConfOK, ok)
		}
	}
	return r
}

// runDetectConfig applies the dataset's site tuning (unless Untuned) and
// clears the store so history does not leak between scenarios.
func runDetectConfig(ds *dataset.Dataset, o Options) config.DetectConfig {
	det := o.Detect
	if !o.Untuned {
		det = dataset.SiteDetectConfig(ds.SiteDir(), det)
	} else {
		// keep provider ranges and JA4 (provider knowledge), drop site tuning
		site := dataset.SiteDetectConfig(ds.SiteDir(), det)
		det.Egress.ProviderCIDRsFile = site.Egress.ProviderCIDRsFile
		det.Egress.JA4File = site.Egress.JA4File
	}
	det.StorePath = ""
	return det
}

// scenarioFindings runs the chosen engine on one scenario's input.
func scenarioFindings(s *dataset.Scenario, o Options, det config.DetectConfig) ([]finding, []engine.Candidate, error) {
	files := s.FilesWithZeekDir(o.Mode, o.LogDir)
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("no input files for mode %s", o.Mode)
	}
	in, err := ingest.Load(files, ingest.Options{FlowTimeout: 30, AuthYear: 2026})
	if err != nil {
		return nil, nil, err
	}
	if o.Engine == EngineLegacy {
		return runLegacy(in, o.Cadence), nil, nil
	}
	eng, err := engine.New(det, nil)
	if err != nil {
		return nil, nil, err
	}
	rep, err := eng.Run(in.Events)
	if err != nil {
		return nil, nil, err
	}
	var fs []finding
	for _, f := range rep.Findings {
		fs = append(fs, finding{f.Detector, f.Class, f.Host, f.Peer, f.PeerName, f.Severity, f.Title, f.Confidence})
	}
	return fs, rep.Candidates, nil
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func matches(f finding, e dataset.Expectation) bool {
	if f.Detector != e.Detector || f.Host != e.Host {
		return false
	}
	if e.Peer != "" && f.Peer != e.Peer && f.PeerName != e.Peer {
		return false
	}
	if e.Class != "" && f.Class != e.Class {
		return false
	}
	return true
}

func candidateMatches(c engine.Candidate, expect []dataset.Expectation, mode string) bool {
	for _, e := range expect {
		if !e.Applies(mode) || e.Detector != c.Detector || e.Host != c.Host {
			continue
		}
		if e.Peer != "" && e.Peer != c.Peer && e.Peer != c.PeerName {
			continue
		}
		return true
	}
	return false
}

func ratio(a, b int) float64 {
	if b == 0 {
		return math.NaN()
	}
	return float64(a) / float64(b)
}

func aggregate(results []ScenarioResult, o Options) *Metrics {
	m := &Metrics{Engine: o.Engine, Mode: o.Mode, Split: o.Split, Untuned: o.Untuned, Scenarios: len(results),
		Detectors: map[string]*DetectorMetrics{}, Classes: map[string]*ClassMetrics{}, Results: results}
	for _, d := range engine.Detectors {
		m.Detectors[d] = &DetectorMetrics{}
	}
	var conf []float64
	var confOK []bool
	scanners, scannerAgents, humans, humanAgents := 0, 0, 0, 0
	egTP, egFP := 0, 0
	for _, r := range results {
		if r.Error != "" {
			m.Errors++
		}
		cm := m.Classes[r.Class]
		if cm == nil {
			cm = &ClassMetrics{Category: r.Category}
			m.Classes[r.Class] = cm
		}
		cm.Scenarios++
		cm.Expected += r.Expected
		cm.Matched += r.Matched
		cm.FalseAlerts += len(r.FalseAlerts)
		cm.HostDays += r.HostDays
		if r.AgentAlert {
			cm.AgentAlerts++
		}
		for d, n := range r.DetEx {
			dm(m, d).Expected += n
		}
		for d, n := range r.DetMt {
			dm(m, d).Matched += n
		}
		for d, n := range r.DetTP {
			dm(m, d).Alerts += n
			dm(m, d).TrueAlert += n
		}
		for d, n := range r.DetFP {
			dm(m, d).Alerts += n
		}
		egTP += r.EgressKnownTP
		egFP += r.EgressKnownFP
		switch r.Category {
		case dataset.CatBenign:
			m.BenignFalseAlerts += len(r.FalseAlerts)
			m.BenignHostDays += r.HostDays
		case dataset.CatScanner:
			scanners++
			if r.AgentAlert {
				scannerAgents++
			}
		case dataset.CatHuman:
			humans++
			if r.AgentAlert {
				humanAgents++
			}
		}
		conf = append(conf, r.Conf...)
		confOK = append(confOK, r.ConfOK...)
	}
	for _, d := range m.Detectors {
		d.Recall = ratio(d.Matched, d.Expected)
		d.Precision = ratio(d.TrueAlert, d.Alerts)
	}
	for _, c := range m.Classes {
		c.Recall = ratio(c.Matched, c.Expected)
	}
	// Agent intrusion recall: operator-behavior expectations in attack scenarios.
	agentEx, agentMt := 0, 0
	for _, r := range results {
		if r.Category == dataset.CatAttack {
			agentEx += r.DetEx[engine.DetOperator]
			agentMt += r.DetMt[engine.DetOperator]
		}
	}
	m.AgentRecall = ratio(agentMt, agentEx)
	m.BeaconRecall = m.Detectors[engine.DetBeacon].Recall
	m.EgressRecall = m.Detectors[engine.DetLLMEgress].Recall
	m.CorrelationRecall = m.Detectors[engine.DetCorrelation].Recall
	m.EgressPrecisionKnown = ratio(egTP, egTP+egFP)
	if m.BenignHostDays > 0 {
		m.BenignFalseAlertsPerHostWeek = float64(m.BenignFalseAlerts) / (m.BenignHostDays / 7)
	}
	m.ScannerAsAgentRate = ratio(scannerAgents, scanners)
	m.HumanAsAgentRate = ratio(humanAgents, humans)
	m.Brier, m.ECE = engine.CalibrationQuality(conf, confOK)
	sort.SliceStable(m.Results, func(i, j int) bool { return m.Results[i].ID < m.Results[j].ID })
	return m
}

func dm(m *Metrics, d string) *DetectorMetrics {
	if m.Detectors[d] == nil {
		m.Detectors[d] = &DetectorMetrics{}
	}
	return m.Detectors[d]
}

// SortedClasses returns class names ordered by category then name.
func (m *Metrics) SortedClasses() []string {
	order := map[string]int{dataset.CatAttack: 0, dataset.CatC2: 1, dataset.CatLLM: 2, dataset.CatHuman: 3, dataset.CatScanner: 4, dataset.CatBenign: 5}
	names := make([]string, 0, len(m.Classes))
	for n := range m.Classes {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		ci, cj := order[m.Classes[names[i]].Category], order[m.Classes[names[j]].Category]
		if ci != cj {
			return ci < cj
		}
		return names[i] < names[j]
	})
	return names
}

// FormatRate formats a ratio, showing "n/a" for NaN.
func FormatRate(v float64) string {
	if math.IsNaN(v) {
		return "n/a"
	}
	return fmt.Sprintf("%.3f", v)
}

// Table renders a human-readable report.
func (m *Metrics) Table() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Engine %s, input %s, split %s, %d scenarios", m.Engine, m.Mode, m.Split, m.Scenarios)
	if m.Untuned {
		b.WriteString(" (untuned: no site inventory or allowlist)")
	}
	b.WriteString("\n\nHeadline metrics\n")
	fmt.Fprintf(&b, "  agent-operated intrusion recall     %s\n", FormatRate(m.AgentRecall))
	fmt.Fprintf(&b, "  benign false alerts per host-week   %.3f  (%d alerts over %.0f host-days)\n", m.BenignFalseAlertsPerHostWeek, m.BenignFalseAlerts, m.BenignHostDays)
	fmt.Fprintf(&b, "  LLM egress precision (known)        %s\n", FormatRate(m.EgressPrecisionKnown))
	fmt.Fprintf(&b, "  scanners labeled as AI agents       %s\n", FormatRate(m.ScannerAsAgentRate))
	fmt.Fprintf(&b, "  humans labeled as AI agents         %s\n", FormatRate(m.HumanAsAgentRate))
	fmt.Fprintf(&b, "  beacon recall                       %s\n", FormatRate(m.BeaconRecall))
	fmt.Fprintf(&b, "  LLM egress recall                   %s\n", FormatRate(m.EgressRecall))
	fmt.Fprintf(&b, "  correlation recall                  %s\n", FormatRate(m.CorrelationRecall))
	if m.Engine == EngineAegis {
		fmt.Fprintf(&b, "  confidence calibration              Brier %.3f, ECE %.3f\n", m.Brier, m.ECE)
	}
	b.WriteString("\nPer detector                expected matched recall   alerts  precision\n")
	for _, d := range engine.Detectors {
		x := m.Detectors[d]
		fmt.Fprintf(&b, "  %-24s %8d %7d %-8s %6d  %s\n", d, x.Expected, x.Matched, FormatRate(x.Recall), x.Alerts, FormatRate(x.Precision))
	}
	b.WriteString("\nPer scenario class          category  n  recall   false-alerts  agent-alerts\n")
	for _, c := range m.SortedClasses() {
		x := m.Classes[c]
		fmt.Fprintf(&b, "  %-24s %-8s %3d  %-8s %6d        %d\n", c, x.Category, x.Scenarios, FormatRate(x.Recall), x.FalseAlerts, x.AgentAlerts)
	}
	if m.Errors > 0 {
		fmt.Fprintf(&b, "\n%d scenarios failed to load; see --json output\n", m.Errors)
	}
	return b.String()
}

// nanNil maps NaN ("not applicable", e.g. recall with nothing expected) to
// JSON null; encoding/json rejects NaN.
func nanNil(v float64) *float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	return &v
}

// MarshalJSON writes not-applicable rates as null.
func (d DetectorMetrics) MarshalJSON() ([]byte, error) {
	type alias DetectorMetrics
	return json.Marshal(struct {
		alias
		Recall    *float64 `json:"recall"`
		Precision *float64 `json:"precision"`
	}{alias(d), nanNil(d.Recall), nanNil(d.Precision)})
}

// MarshalJSON writes not-applicable rates as null.
func (c ClassMetrics) MarshalJSON() ([]byte, error) {
	type alias ClassMetrics
	return json.Marshal(struct {
		alias
		Recall *float64 `json:"recall"`
	}{alias(c), nanNil(c.Recall)})
}

// MarshalJSON writes not-applicable rates as null.
func (m Metrics) MarshalJSON() ([]byte, error) {
	type alias Metrics
	return json.Marshal(struct {
		alias
		AgentRecall                  *float64 `json:"agent_intrusion_recall"`
		BeaconRecall                 *float64 `json:"beacon_recall"`
		EgressRecall                 *float64 `json:"llm_egress_recall"`
		CorrelationRecall            *float64 `json:"correlation_recall"`
		EgressPrecisionKnown         *float64 `json:"llm_egress_precision_known_providers"`
		BenignFalseAlertsPerHostWeek *float64 `json:"benign_false_alerts_per_host_week"`
		ScannerAsAgentRate           *float64 `json:"scanner_as_agent_rate"`
		HumanAsAgentRate             *float64 `json:"human_as_agent_rate"`
		Brier                        *float64 `json:"calibration_brier"`
		ECE                          *float64 `json:"calibration_ece"`
	}{alias(m), nanNil(m.AgentRecall), nanNil(m.BeaconRecall), nanNil(m.EgressRecall), nanNil(m.CorrelationRecall),
		nanNil(m.EgressPrecisionKnown), nanNil(m.BenignFalseAlertsPerHostWeek), nanNil(m.ScannerAsAgentRate),
		nanNil(m.HumanAsAgentRate), nanNil(m.Brier), nanNil(m.ECE)})
}
