// Package output converts Aegis findings into SIEM formats: Elastic Common
// Schema (ECS), the Open Cybersecurity Schema Framework (OCSF) Detection
// Finding class, and Sigma rules that match Aegis findings in a SIEM.
package output

import (
	"fmt"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/version"
)

// Formats lists supported output formats.
var Formats = []string{"native", "ecs", "ocsf"}

// ValidFormat reports whether f is a supported output format.
func ValidFormat(f string) bool {
	for _, x := range Formats {
		if x == f {
			return true
		}
	}
	return false
}

// ECS versions and OCSF schema versions targeted.
const (
	ECSVersion  = "8.11.0"
	OCSFVersion = "1.1.0"
)

var severityNum = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// riskScore maps severity to ECS's 0–100 risk score.
var riskScore = map[string]float64{"info": 10, "low": 25, "medium": 50, "high": 75, "critical": 95}

func rfc3339(ts float64) string {
	if ts <= 0 {
		return time.Now().UTC().Format(time.RFC3339Nano)
	}
	return time.Unix(0, int64(ts*1e9)).UTC().Format(time.RFC3339Nano)
}

func isIP(s string) bool {
	if s == "" {
		return false
	}
	return strings.Count(s, ".") == 3 || strings.Contains(s, ":")
}

// ECS converts a finding to an ECS document.
func ECS(f engine.Finding) map[string]interface{} {
	doc := map[string]interface{}{
		"@timestamp": rfc3339(f.LastSeen),
		"message":    f.Summary,
		"ecs":        map[string]interface{}{"version": ECSVersion},
		"event": map[string]interface{}{
			"kind": "alert", "category": []string{"network", "intrusion_detection"}, "type": []string{"indicator"},
			"module": "aegis", "dataset": "aegis.finding", "severity": severityNum[f.Severity], "risk_score": riskScore[f.Severity],
			"start": rfc3339(f.FirstSeen), "end": rfc3339(f.LastSeen), "id": f.ID, "reason": f.Triage.Why,
		},
		"rule":     map[string]interface{}{"id": f.RuleID, "name": f.Title, "category": f.Detector, "ruleset": "aegis", "description": f.Summary},
		"observer": map[string]interface{}{"vendor": "Aegis", "product": "aegis", "type": "ids", "version": version.Version},
		"source":   map[string]interface{}{"ip": f.Host},
		"labels":   map[string]interface{}{"aegis_detector": f.Detector, "aegis_class": f.Class},
		"tags":     f.Tags,
		"aegis": map[string]interface{}{
			"finding_id": f.ID, "detector": f.Detector, "class": f.Class, "severity": f.Severity, "score": f.Score,
			"confidence": f.Confidence, "evidence": f.Evidence, "metrics": f.Metrics, "related": f.Related, "day": f.Day,
			"triage": map[string]interface{}{"why": f.Triage.Why, "next_steps": f.Triage.NextSteps, "suppress": f.Triage.Suppress},
		},
	}
	if !isIP(f.Host) {
		doc["source"] = map[string]interface{}{"address": f.Host}
	}
	dst := map[string]interface{}{}
	if f.Peer != "" {
		if isIP(f.Peer) {
			dst["ip"] = f.Peer
		} else {
			dst["address"] = f.Peer
		}
	}
	if f.PeerName != "" {
		dst["domain"] = f.PeerName
	}
	if len(dst) > 0 {
		doc["destination"] = dst
	}
	if f.Process != "" {
		doc["process"] = map[string]interface{}{"name": f.Process}
	}
	if len(f.MITRE) > 0 {
		doc["threat"] = map[string]interface{}{"framework": "MITRE ATT&CK", "technique": map[string]interface{}{"id": f.MITRE}}
	}
	return doc
}

// OCSF converts a finding to an OCSF Detection Finding (class 2004).
func OCSF(f engine.Finding) map[string]interface{} {
	sev := severityNum[f.Severity]
	ms := func(ts float64) int64 { return int64(ts * 1000) }
	ev := map[string]interface{}{"src_endpoint": map[string]interface{}{"ip": f.Host}}
	if f.Peer != "" || f.PeerName != "" {
		dst := map[string]interface{}{}
		if f.Peer != "" {
			dst["ip"] = f.Peer
		}
		if f.PeerName != "" {
			dst["hostname"] = f.PeerName
		}
		ev["dst_endpoint"] = dst
	}
	if f.Process != "" {
		ev["process"] = map[string]interface{}{"name": f.Process}
	}
	var attacks []map[string]interface{}
	for _, t := range f.MITRE {
		attacks = append(attacks, map[string]interface{}{"technique": map[string]interface{}{"uid": t}, "version": "15"})
	}
	doc := map[string]interface{}{
		"category_uid": 2, "category_name": "Findings", "class_uid": 2004, "class_name": "Detection Finding",
		"activity_id": 1, "activity_name": "Create", "type_uid": 200401, "type_name": "Detection Finding: Create",
		"severity_id": sev, "severity": strings.Title(f.Severity), //nolint:staticcheck // ASCII severity names
		"status_id": 1, "status": "New", "time": ms(f.LastSeen),
		"confidence_score": int(f.Confidence*100 + 0.5),
		"message":          f.Summary,
		"metadata": map[string]interface{}{"version": OCSFVersion, "product": map[string]interface{}{"name": "Aegis", "vendor_name": "Aegis", "version": version.Version},
			"uid": f.ID, "labels": f.Tags},
		"finding_info": map[string]interface{}{
			"uid": f.ID, "title": f.Title, "desc": f.Summary, "types": []string{f.Detector, f.Class},
			"first_seen_time": ms(f.FirstSeen), "last_seen_time": ms(f.LastSeen), "related_events_count": len(f.Related),
			"analytic": map[string]interface{}{"uid": f.RuleID, "name": f.Title, "type_id": 1, "type": "Rule", "category": f.Detector},
			"attacks":  attacks,
		},
		"evidences":   []map[string]interface{}{ev},
		"remediation": map[string]interface{}{"desc": f.Triage.Suppress, "kb_article_list": []interface{}{}},
		"unmapped": map[string]interface{}{"aegis_evidence": f.Evidence, "aegis_metrics": f.Metrics, "aegis_triage_why": f.Triage.Why,
			"aegis_next_steps": f.Triage.NextSteps, "aegis_score": f.Score, "aegis_related": f.Related},
	}
	return doc
}

// Convert renders a finding in the given format ("native" returns the finding itself).
func Convert(f engine.Finding, format string) (interface{}, error) {
	switch format {
	case "", "native":
		return f, nil
	case "ecs":
		return ECS(f), nil
	case "ocsf":
		return OCSF(f), nil
	}
	return nil, fmt.Errorf("unknown output format %q (use %s)", format, strings.Join(Formats, ", "))
}
