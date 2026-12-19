// Package pipeline runs the Aegis analysis phases over a set of flows:
// cadence analysis, rule evaluation, optional LLM threat analysis and alert
// generation. It is shared by the CLI (analyze, monitor) and the MCP server.
package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
	"github.com/loudmumble/aegis/internal/llm"
)

// LLMStatus values reported in Result.LLMStatus.
const (
	LLMSkipped      = "skipped (--skip-llm)"
	LLMNotNeeded    = "not run (no suspicious flows)"
	LLMUnavailable  = "unavailable"
	LLMFailed       = "failed"
	LLMCompleted    = "completed"
	llmNoticePrefix = "LLM threat analysis "
)

// Generator abstracts the LLM call so tests can inject a fake.
type Generator interface {
	IsAvailable() bool
	GenerateJSON(prompt, system, model string) (map[string]interface{}, error)
}

// Options controls a pipeline run.
type Options struct {
	SkipLLM bool
	// LLM overrides the Ollama client (tests). When nil and SkipLLM is false,
	// a client is created from cfg.Ollama.
	LLM Generator
	// Source labels alerts with where the traffic came from.
	Source string
	// Engine reuses a detection engine (and its store) across runs, as
	// live monitoring does. When nil, one is created from cfg.Detect.
	Engine *engine.Engine
}

// Result is the outcome of one pipeline run.
type Result struct {
	Source         string           `json:"source"`
	Inputs         map[string]int   `json:"input_records"`
	FlowsExtracted int              `json:"flows_extracted"`
	FlowsAnalyzed  int              `json:"flows_analyzed"`
	TotalPackets   int              `json:"total_packets"`
	Report         *engine.Report   `json:"-"`
	Findings       []engine.Finding `json:"-"`
	ResearchMode   bool             `json:"research_mode"`
	// Research mode (legacy token-cadence rules) only:
	Cadence         []*detection.CadenceResult `json:"-"`
	Classification  map[string]int             `json:"cadence_classification"`
	Suspicious      []*detection.CadenceResult `json:"-"`
	RuleMatches     []detection.RuleMatch      `json:"-"`
	Verdict         *detection.ThreatVerdict   `json:"-"`
	LLMStatus       string                     `json:"llm_status"`
	LLMError        string                     `json:"llm_error,omitempty"`
	Alerts          []alerting.Alert           `json:"-"`
	RuleLoadErrors  []string                   `json:"rule_load_errors,omitempty"`
	ProfilesLoaded  int                        `json:"custom_profiles_loaded"`
	DurationSeconds float64                    `json:"analysis_seconds"`
}

// Summary returns a JSON-friendly summary including findings and alerts.
func (r *Result) Summary() map[string]interface{} {
	findings := r.Findings
	if findings == nil {
		findings = []engine.Finding{}
	}
	alerts := r.Alerts
	if alerts == nil {
		alerts = []alerting.Alert{}
	}
	out := map[string]interface{}{
		"source":           r.Source,
		"input_records":    r.Inputs,
		"flows_extracted":  r.FlowsExtracted,
		"total_packets":    r.TotalPackets,
		"findings":         findings,
		"findings_count":   len(findings),
		"alerts":           alerts,
		"alerts_generated": len(alerts),
		"research_mode":    r.ResearchMode,
		"llm_status":       r.LLMStatus,
		"analysis_seconds": r.DurationSeconds,
	}
	if r.Report != nil {
		out["flow_tags"] = r.Report.Tags
		out["suppressed"] = r.Report.Suppressed
	}
	if r.ResearchMode {
		matches := make([]map[string]interface{}, 0, len(r.RuleMatches))
		for _, m := range r.RuleMatches {
			matches = append(matches, m.ToDict())
		}
		cad := make([]map[string]interface{}, 0, len(r.Cadence))
		for _, c := range r.Cadence {
			cad = append(cad, c.ToDict())
		}
		out["flows_analyzed"] = r.FlowsAnalyzed
		out["cadence_classification"] = r.Classification
		out["suspicious_flows"] = len(r.Suspicious)
		out["cadence_results"] = cad
		out["rule_matches"] = matches
		out["custom_profiles_loaded"] = r.ProfilesLoaded
	}
	if r.LLMError != "" {
		out["llm_error"] = r.LLMError
	}
	if r.Verdict != nil {
		out["threat_verdict"] = r.Verdict.ToDict()
	}
	if len(r.RuleLoadErrors) > 0 {
		out["rule_load_errors"] = r.RuleLoadErrors
	}
	return out
}

// Run converts tracked flows (with no payload metadata) into events and runs
// the pipeline. Prefer RunEvents with ingest output when you have it.
func Run(flows []*capture.NetworkFlow, cfg config.AegisConfig, opts Options) (*Result, error) {
	return RunEvents(ingest.FlowsToEvents(flows, opts.Source), flows, cfg, opts)
}

// RunEvents runs the detectors on normalized events, the legacy cadence
// rules on flows when research mode is on, the optional LLM threat
// analysis, and builds (but does not route) alerts.
func RunEvents(set *events.Set, flows []*capture.NetworkFlow, cfg config.AegisConfig, opts Options) (*Result, error) {
	start := time.Now()
	res := &Result{Source: opts.Source, Inputs: set.Counts(), FlowsExtracted: len(flows), Classification: map[string]int{},
		ResearchMode: cfg.Detect.ResearchMode}
	if len(flows) == 0 {
		res.FlowsExtracted = len(set.Conns)
	}
	for _, f := range flows {
		res.TotalPackets += f.PacketCount()
	}

	eng := opts.Engine
	if eng == nil {
		var err error
		store, err := OpenStore(cfg.Detect.StorePath)
		if err != nil {
			return nil, err
		}
		defer func() { _ = store.Close() }()
		eng, err = engine.New(cfg.Detect, store)
		if err != nil {
			return nil, fmt.Errorf("detectors: %w", err)
		}
	}
	rep, err := eng.Run(set)
	if err != nil {
		return nil, err
	}
	res.Report = rep
	res.Findings = rep.Findings

	if cfg.Detect.ResearchMode {
		if err := runResearch(res, flows, cfg); err != nil {
			return nil, err
		}
	}

	// LLM threat analysis, only when something alert-worthy was found.
	alertWorthy := len(rep.Alerts()) > 0 || len(res.Suspicious) > 0
	switch {
	case opts.SkipLLM:
		res.LLMStatus = LLMSkipped
	case !alertWorthy:
		res.LLMStatus = LLMNotNeeded
	default:
		gen := opts.LLM
		if gen == nil {
			gen = llm.NewClient(cfg.Ollama)
		}
		if !gen.IsAvailable() {
			res.LLMStatus = LLMUnavailable
			res.LLMError = fmt.Sprintf("Ollama not reachable at %s", cfg.Ollama.BaseURL)
		} else {
			prompt := BuildFindingsContext(rep.Alerts())
			if len(res.Suspicious) > 0 {
				prompt += "\n\n" + detection.BuildAnalysisContext(res.Suspicious, res.Cadence, flows)
			}
			data, err := gen.GenerateJSON(prompt, detection.ThreatAnalysisSystemPrompt, cfg.Ollama.Model)
			if err != nil {
				res.LLMStatus = LLMFailed
				res.LLMError = err.Error()
			} else {
				v := detection.ParseThreatVerdict(data)
				v.AnalysisTime = time.Since(start).Seconds()
				res.Verdict = &v
				res.LLMStatus = LLMCompleted
			}
		}
	}

	ap := alerting.NewAlertPipeline(cfg.Alerts)
	res.Alerts = ap.FromFindings(res.Findings, res.Verdict, opts.Source)
	res.DurationSeconds = time.Since(start).Seconds()
	return res, nil
}

// runResearch runs the legacy per-flow token-cadence analysis and rules and
// adds their matches as research findings.
func runResearch(res *Result, flows []*capture.NetworkFlow, cfg config.AegisConfig) error {
	analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
	n, err := analyzer.LoadProfiles(cfg.Cadence.ITTProfilesDir)
	if err != nil {
		return fmt.Errorf("loading ITT profiles: %w", err)
	}
	res.ProfilesLoaded = n
	res.Cadence = analyzer.AnalyzeFlows(flows)
	res.FlowsAnalyzed = len(res.Cadence)
	for _, r := range res.Cadence {
		res.Classification[string(r.Classification)]++
		if r.Classification == detection.ClassificationAgent || r.Classification == detection.ClassificationMixed {
			res.Suspicious = append(res.Suspicious, r)
		}
	}
	rules := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
	for _, e := range rules.LoadErrors {
		res.RuleLoadErrors = append(res.RuleLoadErrors, e.Error())
	}
	res.RuleMatches = rules.EvaluateAll(res.Cadence, flows)
	res.Findings = append(res.Findings, ResearchFindings(res.Cadence, res.RuleMatches, flows)...)
	sort.SliceStable(res.Findings, func(i, j int) bool {
		return engine.SeverityRank(res.Findings[i].Severity) < engine.SeverityRank(res.Findings[j].Severity)
	})
	return nil
}

// ResearchFindings turns legacy rule matches into findings: one per flow,
// with the most severe rule as the title.
func ResearchFindings(cad []*detection.CadenceResult, matches []detection.RuleMatch, flows []*capture.NetworkFlow) []engine.Finding {
	byFlow := map[string][]detection.RuleMatch{}
	var order []string
	for _, m := range matches {
		if _, ok := byFlow[m.FlowKey]; !ok {
			order = append(order, m.FlowKey)
		}
		byFlow[m.FlowKey] = append(byFlow[m.FlowKey], m)
	}
	cadBy := map[string]*detection.CadenceResult{}
	for _, c := range cad {
		cadBy[c.FlowKeyStr] = c
	}
	flowBy := map[string]*capture.NetworkFlow{}
	for _, f := range flows {
		flowBy[f.Label()] = f
	}
	var out []engine.Finding
	for _, key := range order {
		ms := byFlow[key]
		top := ms[0]
		for _, m := range ms[1:] {
			if detection.SeverityOrder(m.Severity) < detection.SeverityOrder(top.Severity) {
				top = m
			}
		}
		f := engine.Finding{Detector: "research_cadence", RuleID: top.Rule.ID, Severity: top.Severity, Title: top.Rule.Name + " (research mode)",
			Summary: top.Details + " Research-mode token-cadence rules are not validated; treat as a lead only.", Tags: []string{"research"}}
		if c := cadBy[key]; c != nil {
			f.Class = string(c.Classification)
			f.Score = c.Confidence
			f.Confidence = c.Confidence
			f.Evidence = append(f.Evidence, c.Evidence...)
		}
		for _, m := range ms {
			f.Evidence = append(f.Evidence, m.Rule.ID+": "+strings.Join(m.MatchedConditions, ", "))
		}
		if fl := flowBy[key]; fl != nil {
			f.Host, f.Peer, f.FirstSeen, f.LastSeen = fl.ClientIP, fl.ServerIP(), fl.StartTime, fl.LastSeen
		}
		f.Triage = engine.Triage{Why: "Legacy token-cadence rule matched (research mode).",
			NextSteps: []string{"Corroborate with the main detectors before acting; these rules raise false alarms on regular traffic"},
			Suppress:  "Turn off detect.research_mode."}
		f.Day = ""
		out = append(out, engine.FinalizeFinding(f))
	}
	return out
}

// BuildFindingsContext summarizes findings for the LLM threat analysis.
func BuildFindingsContext(findings []engine.Finding) string {
	var b strings.Builder
	b.WriteString("=== AEGIS FINDINGS ===\n")
	fmt.Fprintf(&b, "%d findings at severity low or above.\n\n", len(findings))
	for i, f := range findings {
		if i >= 40 {
			fmt.Fprintf(&b, "... %d more findings omitted\n", len(findings)-i)
			break
		}
		fmt.Fprintf(&b, "--- Finding %d: [%s] %s ---\n", i+1, f.Severity, f.Title)
		fmt.Fprintf(&b, "Detector: %s/%s, host %s, peer %s %s, confidence %.2f\n", f.Detector, f.Class, f.Host, f.Peer, f.PeerName, f.Confidence)
		fmt.Fprintf(&b, "Summary: %s\n", f.Summary)
		for _, e := range f.Evidence {
			fmt.Fprintf(&b, "  - %s\n", e)
		}
		b.WriteString("\n")
	}
	b.WriteString("Assess these findings. Is this an agent-operated intrusion, unapproved LLM use, or benign? What is the intent?")
	return b.String()
}

// LLMNotice returns a one-line human-readable description of the LLM phase.
func (r *Result) LLMNotice() string {
	if r.LLMError != "" {
		return llmNoticePrefix + r.LLMStatus + ": " + r.LLMError
	}
	return llmNoticePrefix + r.LLMStatus
}

// AnalysesLogPath is where analysis summaries are appended: analyses.jsonl
// next to the alert log.
func AnalysesLogPath(cfg config.AegisConfig) string {
	return filepath.Join(filepath.Dir(cfg.Alerts.JSONLogPath), "analyses.jsonl")
}

// RecordAnalysis appends a compact summary of res to AnalysesLogPath when the
// JSON alert log is enabled. The dashboard's /api/analyses reads this file.
func RecordAnalysis(cfg config.AegisConfig, res *Result) error {
	if !cfg.Alerts.JSONLogEnabled {
		return nil
	}
	path := AnalysesLogPath(cfg)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	rec := map[string]interface{}{
		"timestamp":              time.Now().UTC().Format(time.RFC3339),
		"source":                 res.Source,
		"input_records":          res.Inputs,
		"flows_extracted":        res.FlowsExtracted,
		"flows_analyzed":         res.FlowsAnalyzed,
		"total_packets":          res.TotalPackets,
		"findings":               len(res.Findings),
		"research_mode":          res.ResearchMode,
		"cadence_classification": res.Classification,
		"suspicious_flows":       len(res.Suspicious),
		"rule_matches":           len(res.RuleMatches),
		"alerts_generated":       len(res.Alerts),
		"llm_status":             res.LLMStatus,
	}
	if res.Verdict != nil {
		rec["threat_severity"] = res.Verdict.Severity
		rec["threat_summary"] = res.Verdict.Summary
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
