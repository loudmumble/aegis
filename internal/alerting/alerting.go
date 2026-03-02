// Package alerting provides the alert pipeline for routing detection results.
package alerting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
)

// SeverityOrder maps severity names to sort order.
var SeverityOrder = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
}

// Alert is a structured alert ready for output.
type Alert struct {
	AlertID       string                   `json:"alert_id"`
	Timestamp     string                   `json:"timestamp"`
	Severity      string                   `json:"severity"`
	Title         string                   `json:"title"`
	Description   string                   `json:"description"`
	Flow          string                   `json:"flow"`
	RuleMatches   []map[string]interface{} `json:"rule_matches"`
	CadenceData   map[string]interface{}   `json:"cadence"`
	ThreatVerdict map[string]interface{}   `json:"threat"`
	Evidence      []string                 `json:"evidence"`
}

// AlertPipeline routes alerts to console, JSON log, and webhooks.
type AlertPipeline struct {
	Config       config.AlertConfig
	alertCounter int
}

// NewAlertPipeline creates a new AlertPipeline.
func NewAlertPipeline(cfg config.AlertConfig) *AlertPipeline {
	return &AlertPipeline{Config: cfg}
}

// Process processes detection results into alerts and routes to outputs.
func (p *AlertPipeline) Process(cadenceResults []*detection.CadenceResult, ruleMatches []detection.RuleMatch, verdict *detection.ThreatVerdict) []Alert {
	var alerts []Alert

	// Group rule matches by flow
	flowMatches := make(map[string][]detection.RuleMatch)
	for _, match := range ruleMatches {
		flowMatches[match.FlowKey] = append(flowMatches[match.FlowKey], match)
	}

	// Build cadence lookup
	cadenceMap := make(map[string]*detection.CadenceResult)
	for _, cr := range cadenceResults {
		cadenceMap[cr.FlowKeyStr] = cr
	}

	// Create one alert per suspicious flow
	for flowKey, matches := range flowMatches {
		highestSeverity := 4
		for _, m := range matches {
			sev := SeverityOrder[m.Severity]
			if sev < highestSeverity {
				highestSeverity = sev
			}
		}

		severityName := ""
		for k, v := range SeverityOrder {
			if v == highestSeverity {
				severityName = k
				break
			}
		}

		// Skip if below minimum severity
		minSev := SeverityOrder[p.Config.MinSeverity]
		if highestSeverity > minSev {
			continue
		}

		p.alertCounter++
		now := time.Now().UTC()
		alertID := fmt.Sprintf("AEGIS-%s-%04d", now.Format("20060102"), p.alertCounter)

		// Find highest-severity rule
		topMatch := matches[0]
		topSev := SeverityOrder[topMatch.Severity]
		for _, m := range matches[1:] {
			if SeverityOrder[m.Severity] < topSev {
				topMatch = m
				topSev = SeverityOrder[m.Severity]
			}
		}

		cadence := cadenceMap[flowKey]

		var evidence []string
		if cadence != nil {
			evidence = append(evidence, cadence.Evidence...)
		}
		for _, m := range matches {
			evidence = append(evidence, m.MatchedConditions...)
		}

		ruleMatchDicts := make([]map[string]interface{}, 0, len(matches))
		for _, m := range matches {
			ruleMatchDicts = append(ruleMatchDicts, m.ToDict())
		}

		var cadenceData map[string]interface{}
		if cadence != nil {
			cadenceData = cadence.ToDict()
		}

		var threatData map[string]interface{}
		if verdict != nil {
			threatData = verdict.ToDict()
		}

		alert := Alert{
			AlertID:       alertID,
			Timestamp:     now.Format(time.RFC3339),
			Severity:      severityName,
			Title:         topMatch.Rule.Name,
			Description:   topMatch.Details,
			Flow:          flowKey,
			RuleMatches:   ruleMatchDicts,
			CadenceData:   cadenceData,
			ThreatVerdict: threatData,
			Evidence:      evidence,
		}
		alerts = append(alerts, alert)
	}

	// Route to outputs
	for _, alert := range alerts {
		if p.Config.JSONLogEnabled {
			p.writeJSONLog(alert)
		}
		if p.Config.WebhookEnabled && p.Config.WebhookURL != "" {
			p.sendWebhook(alert)
		}
	}

	return alerts
}

func (p *AlertPipeline) writeJSONLog(alert Alert) {
	dir := filepath.Dir(p.Config.JSONLogPath)
	os.MkdirAll(dir, 0o755)
	f, err := os.OpenFile(p.Config.JSONLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	data, _ := json.Marshal(alert)
	f.Write(data)
	f.WriteString("\n")
}

func (p *AlertPipeline) sendWebhook(alert Alert) {
	data, _ := json.Marshal(alert)
	http.Post(p.Config.WebhookURL, "application/json", bytes.NewReader(data))
}
