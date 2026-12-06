// Package alerting provides the alert pipeline for routing detection results.
package alerting

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
)

// SeverityOrder maps severity names to sort order.
var SeverityOrder = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
}

func severityRank(sev string, fallback int) int {
	if rank, ok := SeverityOrder[sev]; ok {
		return rank
	}
	return fallback
}

// ValidateWebhookURL checks that a webhook URL uses http/https and does not
// target link-local or cloud metadata IP addresses (SSRF protection).
func ValidateWebhookURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported webhook URL scheme: %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("webhook URL missing host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("blocked webhook target IP: %s", ip.String())
		}
		return nil
	}
	if ips, err := net.LookupIP(host); err == nil {
		for _, ip := range ips {
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				return fmt.Errorf("blocked webhook resolved IP: %s", ip.String())
			}
		}
	}
	return nil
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

// ToECS formats the alert as an Elastic Common Schema (ECS) JSON object.
func (a Alert) ToECS() map[string]interface{} {
	sevNum := 25
	switch strings.ToLower(a.Severity) {
	case "critical":
		sevNum = 95
	case "high":
		sevNum = 75
	case "medium":
		sevNum = 50
	case "low":
		sevNum = 25
	default:
		sevNum = 10
	}
	return map[string]interface{}{
		"@timestamp": a.Timestamp,
		"ecs":        map[string]string{"version": "8.11.0"},
		"event": map[string]interface{}{
			"id":       a.AlertID,
			"kind":     "alert",
			"category": []string{"network", "intrusion_detection"},
			"severity": sevNum,
			"module":   "aegis",
		},
		"rule": map[string]interface{}{
			"name":        a.Title,
			"description": a.Description,
		},
		"network": map[string]interface{}{
			"flow": a.Flow,
		},
		"aegis": map[string]interface{}{
			"severity":     a.Severity,
			"rule_matches": a.RuleMatches,
			"cadence":      a.CadenceData,
			"threat":       a.ThreatVerdict,
			"evidence":     a.Evidence,
		},
	}
}

func escapeCEFHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	return s
}

func escapeCEFExt(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `=`, `\=`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

// ToCEF formats the alert as a Common Event Format (CEF) syslog string.
func (a Alert) ToCEF() string {
	sev := 3
	switch strings.ToLower(a.Severity) {
	case "critical":
		sev = 10
	case "high":
		sev = 8
	case "medium":
		sev = 5
	case "low":
		sev = 3
	default:
		sev = 1
	}
	return fmt.Sprintf(
		"CEF:0|Aegis|BehavioralIDS|0.3.0|%s|%s|%d|externalId=%s msg=%s cs1=%s cs1Label=Flow",
		escapeCEFHeader(a.AlertID),
		escapeCEFHeader(a.Title),
		sev,
		escapeCEFExt(a.AlertID),
		escapeCEFExt(a.Description),
		escapeCEFExt(a.Flow),
	)
}

// IsAllowlisted checks whether a flow key, SNI, or process name matches allowlist rules.
func IsAllowlisted(al config.AllowlistConfig, flowKey, serverName, processName string) bool {
	if len(al.CIDRs) == 0 && len(al.IPs) == 0 && len(al.Ports) == 0 && len(al.SNIs) == 0 && len(al.Processes) == 0 {
		return false
	}
	// Process name check
	if processName != "" {
		for _, proc := range al.Processes {
			if strings.EqualFold(proc, processName) {
				return true
			}
		}
	}
	// SNI / hostname check (exact or wildcard suffix "*.example.com")
	if serverName != "" {
		sni := strings.ToLower(serverName)
		for _, pat := range al.SNIs {
			p := strings.ToLower(strings.TrimSpace(pat))
			if p == "" {
				continue
			}
			if strings.HasPrefix(p, "*.") {
				suffix := p[1:] // ".example.com"
				if strings.HasSuffix(sni, suffix) || sni == p[2:] {
					return true
				}
			} else if sni == p {
				return true
			}
		}
	}
	// Parse IPs & ports from flowKey ("srcIP:srcPort → dstIP:dstPort (proto)")
	ips, ports := parseFlowEndpoints(flowKey)
	for _, port := range ports {
		for _, ap := range al.Ports {
			if port == ap {
				return true
			}
		}
	}
	for _, ipStr := range ips {
		for _, aip := range al.IPs {
			if ipStr == aip {
				return true
			}
		}
		parsedIP := net.ParseIP(ipStr)
		if parsedIP != nil {
			for _, cidr := range al.CIDRs {
				if _, network, err := net.ParseCIDR(cidr); err == nil && network.Contains(parsedIP) {
					return true
				}
			}
		}
	}
	return false
}

func parseFlowEndpoints(flowKey string) ([]string, []int) {
	cleaned := strings.ReplaceAll(flowKey, "→", "->")
	parts := strings.Split(cleaned, "->")
	var ips []string
	var ports []int
	for _, part := range parts {
		ep := strings.TrimSpace(strings.Split(part, "(")[0])
		if ep == "" {
			continue
		}
		lastColon := strings.LastIndex(ep, ":")
		if lastColon > 0 {
			ip := strings.Trim(ep[:lastColon], "[]")
			if ip != "" {
				ips = append(ips, ip)
			}
			if p, err := strconv.Atoi(ep[lastColon+1:]); err == nil {
				ports = append(ports, p)
			}
		}
	}
	return ips, ports
}

// AlertPipeline routes alerts to console, JSON log, and webhooks.
type AlertPipeline struct {
	Config        config.AlertConfig
	alertCounter  int
	mu            sync.Mutex
	webhookClient *http.Client
	lastAlerted   map[string]time.Time
}

// NewAlertPipeline creates a new AlertPipeline.
func NewAlertPipeline(cfg config.AlertConfig) *AlertPipeline {
	return &AlertPipeline{
		Config:      cfg,
		lastAlerted: make(map[string]time.Time),
		webhookClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Process processes detection results into alerts and routes to outputs.
func (p *AlertPipeline) Process(cadenceResults []*detection.CadenceResult, ruleMatches []detection.RuleMatch, verdict *detection.ThreatVerdict) []Alert {
	return p.ProcessWithChains(cadenceResults, ruleMatches, verdict, nil)
}

// ProcessWithChains processes detection results including deterministic multi-flow intent chains.
func (p *AlertPipeline) ProcessWithChains(cadenceResults []*detection.CadenceResult, ruleMatches []detection.RuleMatch, verdict *detection.ThreatVerdict, intentChains []detection.IntentChain) []Alert {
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
			sev := severityRank(m.Severity, 4)
			if sev < highestSeverity {
				highestSeverity = sev
			}
		}

		severityName := "info"
		for k, v := range SeverityOrder {
			if v == highestSeverity {
				severityName = k
				break
			}
		}

		// Skip if below minimum severity
		minSev := severityRank(p.Config.MinSeverity, 3)
		if highestSeverity > minSev {
			continue
		}

		// Skip allowlisted flows
		cadence := cadenceMap[flowKey]
		serverName := ""
		if cadence != nil {
			serverName = cadence.ServerName
		}
		if IsAllowlisted(p.Config.Allowlist, flowKey, serverName, "") {
			continue
		}

		// Find highest-severity rule
		topMatch := matches[0]
		topSev := severityRank(topMatch.Severity, 4)
		for _, m := range matches[1:] {
			if s := severityRank(m.Severity, 4); s < topSev {
				topMatch = m
				topSev = s
			}
		}

		now := time.Now().UTC()
		// Enforce per-(flow, rule) cooldown deduplication when configured
		if p.Config.CooldownSeconds > 0 {
			cdKey := flowKey + "|" + topMatch.Rule.ID
			p.mu.Lock()
			if p.lastAlerted == nil {
				p.lastAlerted = make(map[string]time.Time)
			}
			last, seen := p.lastAlerted[cdKey]
			if seen && now.Sub(last).Seconds() < p.Config.CooldownSeconds {
				p.mu.Unlock()
				continue
			}
			p.lastAlerted[cdKey] = now
			p.mu.Unlock()
		}

		p.mu.Lock()
		p.alertCounter++
		counter := p.alertCounter
		p.mu.Unlock()
		alertID := fmt.Sprintf("AEGIS-%s-%04d", now.Format("20060102"), counter)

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

	// Also emit alert if LLM verdict indicates a threat even without rule matches
	if len(alerts) == 0 && verdict != nil {
		vSev := severityRank(verdict.Severity, 4)
		minSev := severityRank(p.Config.MinSeverity, 3)
		if verdict.Classification != "human" && verdict.Classification != "benign" && verdict.Classification != "clean" && vSev <= minSev {
			p.mu.Lock()
			p.alertCounter++
			counter := p.alertCounter
			p.mu.Unlock()
			now := time.Now().UTC()
			alerts = append(alerts, Alert{
				AlertID:       fmt.Sprintf("AEGIS-%s-%04d", now.Format("20060102"), counter),
				Timestamp:     now.Format(time.RFC3339),
				Severity:      verdict.Severity,
				Title:         "LLM Threat Verdict: " + verdict.Classification,
				Description:   verdict.Summary,
				Flow:          "multi-flow",
				ThreatVerdict: verdict.ToDict(),
				Evidence:      verdict.RecommendedActions,
			})
		}
	}

	// Emit high-severity alerts for correlated multi-flow intent chains
	for _, ch := range intentChains {
		minSev := severityRank(p.Config.MinSeverity, 3)
		if severityRank("high", 1) > minSev {
			continue
		}
		var ev []string
		for _, step := range ch.Steps {
			if act := step["action"]; act != "" {
				ev = append(ev, act)
			}
		}
		p.mu.Lock()
		p.alertCounter++
		counter := p.alertCounter
		p.mu.Unlock()
		now := time.Now().UTC()
		alerts = append(alerts, Alert{
			AlertID:     fmt.Sprintf("AEGIS-%s-%04d", now.Format("20060102"), counter),
			Timestamp:   now.Format(time.RFC3339),
			Severity:    "high",
			Title:       "Correlated Intent Chain: " + ch.AttackType,
			Description: fmt.Sprintf("Multi-flow correlation %s (%d steps, confidence %.0f%%)", ch.ChainID, len(ch.Steps), ch.Confidence*100),
			Flow:        ch.ChainID,
			Evidence:    ev,
		})
	}

	// Route to outputs
	for _, alert := range alerts {
		if p.Config.ConsoleEnabled {
			fmt.Printf("[%s] %s %s (%s)\n", alert.Severity, alert.AlertID, alert.Title, alert.Flow)
		}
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
	p.mu.Lock()
	defer p.mu.Unlock()
	dir := filepath.Dir(p.Config.JSONLogPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(p.Config.JSONLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	var line []byte
	switch strings.ToLower(p.Config.OutputFormat) {
	case "ecs":
		data, err := json.Marshal(alert.ToECS())
		if err != nil {
			return
		}
		line = data
	case "cef":
		line = []byte(alert.ToCEF())
	default:
		data, err := json.Marshal(alert)
		if err != nil {
			return
		}
		line = data
	}
	_, _ = f.Write(line)
	_, _ = f.WriteString("\n")
}

func (p *AlertPipeline) sendWebhook(alert Alert) {
	if err := ValidateWebhookURL(p.Config.WebhookURL); err != nil {
		return
	}
	data, err := json.Marshal(alert)
	if err != nil {
		return
	}
	client := p.webhookClient
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Post(p.Config.WebhookURL, "application/json", bytes.NewReader(data))
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
}

// AppendAnalysisSummary appends an analysis summary JSON object to analyses.jsonl
// co-located in the same directory as alertLogPath (0600 permissions).
func AppendAnalysisSummary(alertLogPath string, summary map[string]interface{}) {
	if alertLogPath == "" || summary == nil {
		return
	}
	dir := filepath.Dir(alertLogPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	analysesPath := filepath.Join(dir, "analyses.jsonl")
	f, err := os.OpenFile(analysesPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if _, hasTS := summary["timestamp"]; !hasTS {
		summary["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	}
	if data, err := json.Marshal(summary); err == nil {
		_, _ = f.Write(data)
		_, _ = f.WriteString("\n")
	}
}
