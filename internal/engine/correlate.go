package engine

import (
	"fmt"
	"sort"
	"strings"
)

// signalOf returns which correlation signal a finding provides, or "".
func signalOf(f *Finding) string {
	if !IsAlert(f.Severity) {
		return ""
	}
	switch {
	case f.Detector == DetLLMEgress && f.Class != ClassChatUI && f.Class != ClassDNSOnly:
		return DetLLMEgress
	case f.Detector == DetOperator && f.Class == ClassAgent:
		return DetOperator
	case f.Detector == DetBeacon && (f.Class == ClassBeacon || f.Class == ClassSessionBeacon):
		return DetBeacon
	}
	return ""
}

// correlate joins signals per host: LLM egress plus operator behavior or
// beaconing is a high-confidence lead; all three is critical; operator
// behavior plus beaconing without LLM egress is medium.
func (e *Engine) correlate(current []Finding) ([]Finding, error) {
	window := float64(e.Cfg.Correlation.WindowDays) * 86400
	byHost := map[string][]Finding{}
	for _, f := range current {
		if signalOf(&f) != "" {
			byHost[f.Host] = append(byHost[f.Host], f)
		}
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var out []Finding
	for _, h := range hosts {
		cur := byHost[h]
		latest := 0.0
		for _, f := range cur {
			if f.LastSeen > latest {
				latest = f.LastSeen
			}
		}
		stored, err := e.Store.HostFindings(h, latest-window)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		var all []Finding
		for _, f := range append(cur, stored...) {
			if signalOf(&f) == "" || seen[f.Key()] {
				continue
			}
			seen[f.Key()] = true
			all = append(all, f)
		}
		signals := map[string][]Finding{}
		for _, f := range all {
			s := signalOf(&f)
			signals[s] = append(signals[s], f)
		}
		_, egress := signals[DetLLMEgress]
		_, op := signals[DetOperator]
		_, bc := signals[DetBeacon]
		var sev string
		switch {
		case egress && op && bc:
			sev = "critical"
		case egress && (op || bc):
			sev = "high"
		case op && bc:
			sev = "medium"
		default:
			continue
		}
		var names []string
		var related []string
		first, last := 0.0, 0.0
		conf := 1.0
		score := 0.0
		for _, s := range []string{DetLLMEgress, DetOperator, DetBeacon} {
			fs := signals[s]
			if len(fs) == 0 {
				continue
			}
			names = append(names, s)
			best := fs[0]
			for _, f := range fs {
				related = append(related, f.ID)
				if first == 0 || f.FirstSeen < first {
					first = f.FirstSeen
				}
				if f.LastSeen > last {
					last = f.LastSeen
				}
				if f.Confidence > best.Confidence {
					best = f
				}
			}
			conf *= 1 - best.Confidence
			score += best.Score
		}
		sort.Strings(related)
		f := Finding{Detector: DetCorrelation, Class: strings.Join(names, "+"), RuleID: "AEGIS-C01", Severity: sev,
			Host: h, FirstSeen: first, LastSeen: last, Related: related,
			Score: score / float64(len(names)), Confidence: 1 - conf,
			Title:   "Correlated lead: " + describeSignals(names),
			Summary: fmt.Sprintf("%s shows %d independent signals within %d days: %s.", h, len(names), e.Cfg.Correlation.WindowDays, describeSignals(names)),
			Tags:    []string{"correlation"}, MITRE: []string{"T1071"}}
		for _, s := range names {
			for _, rf := range signals[s] {
				f.Evidence = append(f.Evidence, fmt.Sprintf("%s [%s] %s (%s, confidence %.2f)", rf.ID, rf.Severity, rf.Title, rf.Day, rf.Confidence))
			}
		}
		// The signals are not fully independent (one compromise can cause
		// several), so the combined confidence is capped below certainty.
		if f.Confidence > 0.99 {
			f.Confidence = 0.99
		}
		f.finalize()
		f.Confidence = round3(f.Confidence)
		// A correlation is keyed per host and window start day so repeated
		// runs update one record.
		out = append(out, f)
	}
	return out, nil
}

func describeSignals(names []string) string {
	var parts []string
	for _, n := range names {
		switch n {
		case DetLLMEgress:
			parts = append(parts, "unapproved LLM egress")
		case DetOperator:
			parts = append(parts, "agent-like operator behavior")
		case DetBeacon:
			parts = append(parts, "beaconing")
		}
	}
	return strings.Join(parts, " + ")
}
