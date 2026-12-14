// Package pipeline runs the Aegis analysis phases over a set of flows:
// cadence analysis, rule evaluation, optional LLM threat analysis and alert
// generation. It is shared by the CLI (analyze, monitor) and the MCP server.
package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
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
}

// Result is the outcome of one pipeline run.
type Result struct {
	Source          string                     `json:"source"`
	FlowsExtracted  int                        `json:"flows_extracted"`
	FlowsAnalyzed   int                        `json:"flows_analyzed"`
	TotalPackets    int                        `json:"total_packets"`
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

// Summary returns a JSON-friendly summary including rule matches and alerts.
func (r *Result) Summary() map[string]interface{} {
	matches := make([]map[string]interface{}, 0, len(r.RuleMatches))
	for _, m := range r.RuleMatches {
		matches = append(matches, m.ToDict())
	}
	cad := make([]map[string]interface{}, 0, len(r.Cadence))
	for _, c := range r.Cadence {
		cad = append(cad, c.ToDict())
	}
	out := map[string]interface{}{
		"source":                 r.Source,
		"flows_extracted":        r.FlowsExtracted,
		"flows_analyzed":         r.FlowsAnalyzed,
		"total_packets":          r.TotalPackets,
		"cadence_classification": r.Classification,
		"suspicious_flows":       len(r.Suspicious),
		"cadence_results":        cad,
		"rule_matches":           matches,
		"alerts":                 r.Alerts,
		"alerts_generated":       len(r.Alerts),
		"llm_status":             r.LLMStatus,
		"analysis_seconds":       r.DurationSeconds,
		"custom_profiles_loaded": r.ProfilesLoaded,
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

// Run executes the analysis phases and builds (but does not route) alerts.
func Run(flows []*capture.NetworkFlow, cfg config.AegisConfig, opts Options) (*Result, error) {
	start := time.Now()
	res := &Result{Source: opts.Source, FlowsExtracted: len(flows), Classification: map[string]int{}}
	for _, f := range flows {
		res.TotalPackets += f.PacketCount()
	}

	// Phase 2: cadence analysis
	analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
	n, err := analyzer.LoadProfiles(cfg.Cadence.ITTProfilesDir)
	if err != nil {
		return nil, fmt.Errorf("loading ITT profiles: %w", err)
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

	// Phase 3: rules
	engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
	for _, e := range engine.LoadErrors {
		res.RuleLoadErrors = append(res.RuleLoadErrors, e.Error())
	}
	res.RuleMatches = engine.EvaluateAll(res.Cadence, flows)

	// Phase 4: LLM threat analysis, only for suspicious traffic.
	switch {
	case opts.SkipLLM:
		res.LLMStatus = LLMSkipped
	case len(res.Suspicious) == 0:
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
			prompt := detection.BuildAnalysisContext(res.Suspicious, res.Cadence, flows)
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

	// Phase 5: alerts
	ap := alerting.NewAlertPipeline(cfg.Alerts)
	res.Alerts = ap.Build(res.Cadence, res.RuleMatches, res.Verdict, opts.Source)
	res.DurationSeconds = time.Since(start).Seconds()
	return res, nil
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
		"flows_extracted":        res.FlowsExtracted,
		"flows_analyzed":         res.FlowsAnalyzed,
		"total_packets":          res.TotalPackets,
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
