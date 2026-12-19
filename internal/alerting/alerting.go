// Package alerting turns detection results into alerts and routes them to the
// console, a JSONL log and an optional webhook.
package alerting

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/output"
)

// SeverityOrder maps severity names to sort order (lower is more severe).
var SeverityOrder = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
}

func severityName(order int) string {
	for name, v := range SeverityOrder {
		if v == order {
			return name
		}
	}
	return "info"
}

func severityRank(s string) int {
	if v, ok := SeverityOrder[s]; ok {
		return v
	}
	return 5
}

// Alert is a structured alert ready for output.
type Alert struct {
	AlertID       string                   `json:"alert_id"`
	Timestamp     string                   `json:"timestamp"`
	Severity      string                   `json:"severity"`
	Type          string                   `json:"type"` // detector class (or cadence classification in research mode)
	Title         string                   `json:"title"`
	Description   string                   `json:"description"`
	Source        string                   `json:"source,omitempty"` // capture file, log directory or interface
	Flow          string                   `json:"flow"`
	RuleID        string                   `json:"rule_id,omitempty"`
	Detector      string                   `json:"detector,omitempty"`
	Host          string                   `json:"host,omitempty"`
	Peer          string                   `json:"peer,omitempty"`
	PeerName      string                   `json:"peer_name,omitempty"`
	Confidence    float64                  `json:"confidence,omitempty"`
	FindingID     string                   `json:"finding_id,omitempty"`
	FirstSeen     float64                  `json:"first_seen,omitempty"`
	LastSeen      float64                  `json:"last_seen,omitempty"`
	Triage        *engine.Triage           `json:"triage,omitempty"`
	MITRE         []string                 `json:"mitre,omitempty"`
	Related       []string                 `json:"related,omitempty"`
	Process       string                   `json:"process,omitempty"`
	RuleMatches   []map[string]interface{} `json:"rule_matches,omitempty"`
	CadenceData   map[string]interface{}   `json:"cadence,omitempty"`
	ThreatVerdict map[string]interface{}   `json:"threat"`
	Evidence      []string                 `json:"evidence"`
	// Finding is the underlying finding (used for ECS/OCSF output).
	Finding *engine.Finding `json:"-"`
}

// FromFindings builds one alert per finding at or above min_severity, most
// severe first. It has no side effects.
func (p *AlertPipeline) FromFindings(findings []engine.Finding, verdict *detection.ThreatVerdict, source string) []Alert {
	minSev, ok := SeverityOrder[p.Config.MinSeverity]
	if !ok {
		minSev = SeverityOrder["low"]
	}
	var threat map[string]interface{}
	if verdict != nil {
		threat = verdict.ToDict()
	}
	var alerts []Alert
	for i := range findings {
		f := findings[i]
		if severityRank(f.Severity) > minSev {
			continue
		}
		flow := f.Host
		if dst := firstNonEmpty(f.PeerName, f.Peer); dst != "" {
			flow = f.Host + " → " + dst
		}
		tr := f.Triage
		alerts = append(alerts, Alert{
			AlertID: f.ID, Timestamp: time.Now().UTC().Format(time.RFC3339), Severity: f.Severity, Type: f.Class,
			Title: f.Title, Description: f.Summary, Source: source, Flow: flow, RuleID: f.RuleID, Detector: f.Detector,
			Host: f.Host, Peer: f.Peer, PeerName: f.PeerName, Confidence: f.Confidence, FindingID: f.ID,
			FirstSeen: f.FirstSeen, LastSeen: f.LastSeen, Triage: &tr, MITRE: f.MITRE, Related: f.Related, Process: f.Process,
			ThreatVerdict: threat, Evidence: f.Evidence, Finding: &findings[i],
		})
	}
	sort.SliceStable(alerts, func(i, j int) bool {
		return severityRank(alerts[i].Severity) < severityRank(alerts[j].Severity)
	})
	return alerts
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// payload returns what is written for an alert in the configured format.
func (p *AlertPipeline) payload(alert Alert) interface{} {
	if alert.Finding == nil || p.Config.OutputFormat == "" || p.Config.OutputFormat == "native" {
		return alert
	}
	v, err := output.Convert(*alert.Finding, p.Config.OutputFormat)
	if err != nil {
		return alert
	}
	return v
}

// AlertPipeline builds alerts and routes them to configured outputs.
type AlertPipeline struct {
	Config config.AlertConfig
	// Console receives human-readable alert lines when Config.ConsoleEnabled.
	// Defaults to os.Stdout.
	Console io.Writer
	// HTTPClient is used for webhooks; defaults to a client with a 10s timeout.
	HTTPClient   *http.Client
	alertCounter int
	runID        string
}

// NewAlertPipeline creates a new AlertPipeline.
func NewAlertPipeline(cfg config.AlertConfig) *AlertPipeline {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return &AlertPipeline{
		Config:     cfg,
		Console:    os.Stdout,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
		runID:      hex.EncodeToString(b),
	}
}

// Build groups rule matches into one alert per flow (deduplicated, taking the
// highest severity), applies min_severity, and returns alerts most severe
// first. It has no side effects.
func (p *AlertPipeline) Build(cadenceResults []*detection.CadenceResult, ruleMatches []detection.RuleMatch, verdict *detection.ThreatVerdict, source string) []Alert {
	flowMatches := make(map[string][]detection.RuleMatch)
	var order []string
	for _, match := range ruleMatches {
		if _, seen := flowMatches[match.FlowKey]; !seen {
			order = append(order, match.FlowKey)
		}
		flowMatches[match.FlowKey] = append(flowMatches[match.FlowKey], match)
	}
	cadenceMap := make(map[string]*detection.CadenceResult)
	for _, cr := range cadenceResults {
		cadenceMap[cr.FlowKeyStr] = cr
	}
	minSev, ok := SeverityOrder[p.Config.MinSeverity]
	if !ok {
		minSev = SeverityOrder["low"]
	}

	var alerts []Alert
	for _, flowKey := range order {
		matches := flowMatches[flowKey]
		topMatch := matches[0]
		for _, m := range matches[1:] {
			if severityRank(m.Severity) < severityRank(topMatch.Severity) {
				topMatch = m
			}
		}
		top := severityRank(topMatch.Severity)
		if top > minSev {
			continue
		}

		p.alertCounter++
		now := time.Now().UTC()
		cadence := cadenceMap[flowKey]

		var evidence []string
		var cadenceData map[string]interface{}
		alertType := "unknown"
		if cadence != nil {
			evidence = append(evidence, cadence.Evidence...)
			cadenceData = cadence.ToDict()
			alertType = string(cadence.Classification)
		}
		ruleDicts := make([]map[string]interface{}, 0, len(matches))
		for _, m := range matches {
			evidence = append(evidence, m.Rule.ID+": "+strings.Join(m.MatchedConditions, ", "))
			ruleDicts = append(ruleDicts, m.ToDict())
		}
		var threat map[string]interface{}
		if verdict != nil {
			threat = verdict.ToDict()
		}

		alerts = append(alerts, Alert{
			AlertID:       fmt.Sprintf("AEGIS-%s-%s-%04d", now.Format("20060102"), p.runID, p.alertCounter),
			Timestamp:     now.Format(time.RFC3339),
			Severity:      severityName(top),
			Type:          alertType,
			Title:         topMatch.Rule.Name,
			Description:   topMatch.Details,
			Source:        source,
			Flow:          flowKey,
			RuleMatches:   ruleDicts,
			CadenceData:   cadenceData,
			ThreatVerdict: threat,
			Evidence:      evidence,
		})
	}
	sort.SliceStable(alerts, func(i, j int) bool {
		return severityRank(alerts[i].Severity) < severityRank(alerts[j].Severity)
	})
	return alerts
}

// Route sends alerts to the console, JSONL log and webhook as configured and
// returns any delivery errors (it does not stop on the first one).
func (p *AlertPipeline) Route(alerts []Alert) []error {
	var errs []error
	for _, alert := range alerts {
		if p.Config.ConsoleEnabled && p.Console != nil {
			fmt.Fprintf(p.Console, "ALERT [%s] %s — %s (%s)\n", strings.ToUpper(alert.Severity), alert.Title, alert.Flow, alert.AlertID)
		}
		if p.Config.JSONLogEnabled {
			if err := p.writeJSONLog(alert); err != nil {
				errs = append(errs, fmt.Errorf("alert log %s: %w", p.Config.JSONLogPath, err))
			}
		}
		if p.Config.WebhookEnabled && p.Config.WebhookURL != "" {
			if err := p.sendWebhook(alert); err != nil {
				errs = append(errs, fmt.Errorf("webhook: %w", err))
			}
		}
	}
	return errs
}

// Process builds alerts and routes them. Delivery errors are returned alongside.
func (p *AlertPipeline) Process(cadenceResults []*detection.CadenceResult, ruleMatches []detection.RuleMatch, verdict *detection.ThreatVerdict) []Alert {
	alerts := p.Build(cadenceResults, ruleMatches, verdict, "")
	p.Route(alerts)
	return alerts
}

func (p *AlertPipeline) writeJSONLog(alert Alert) error {
	if err := os.MkdirAll(filepath.Dir(p.Config.JSONLogPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p.Config.JSONLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	data, err := json.Marshal(p.payload(alert))
	if err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (p *AlertPipeline) sendWebhook(alert Alert) error {
	data, err := json.Marshal(p.payload(alert))
	if err != nil {
		return err
	}
	client := p.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Post(p.Config.WebhookURL, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s returned HTTP %d", p.Config.WebhookURL, resp.StatusCode)
	}
	return nil
}
