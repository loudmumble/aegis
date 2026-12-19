package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/pipeline"
)

// printResult writes the human-readable analysis summary.
func printResult(w io.Writer, res *pipeline.Result, verbose bool) {
	fmt.Fprintf(w, "Source: %s\n", res.Source)
	fmt.Fprintf(w, "Connections: %d", res.FlowsExtracted)
	if res.Report != nil && len(res.Report.Tags) > 0 {
		var tags []string
		for _, t := range []string{"media", "bulk", "keepalive"} {
			if n := res.Report.Tags[t]; n > 0 {
				tags = append(tags, fmt.Sprintf("%d %s", n, t))
			}
		}
		fmt.Fprintf(w, " (tagged and excluded from timing analysis: %s)", strings.Join(tags, ", "))
	}
	fmt.Fprintln(w)
	if res.Report != nil && len(res.Report.Suppressed) > 0 {
		keys := make([]string, 0, len(res.Report.Suppressed))
		for k := range res.Report.Suppressed {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d", k, res.Report.Suppressed[k]))
		}
		fmt.Fprintf(w, "Suppressed: %s\n", strings.Join(parts, ", "))
	}

	alerts, infos := 0, 0
	for _, f := range res.Findings {
		if engine.IsAlert(f.Severity) {
			alerts++
		} else {
			infos++
		}
	}
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, "\nNo findings.")
	} else {
		fmt.Fprintf(w, "\nFindings: %d alerts, %d informational\n", alerts, infos)
		for _, f := range res.Findings {
			dst := f.PeerName
			if dst == "" {
				dst = f.Peer
			}
			arrow := f.Host
			if dst != "" {
				arrow += " → " + dst
			}
			fmt.Fprintf(w, "  [%s] %s %s — %s (confidence %.2f)\n", f.Severity, f.RuleID, f.Title, arrow, f.Confidence)
			if verbose || f.Detector == engine.DetCorrelation {
				fmt.Fprintf(w, "      %s\n", f.Summary)
			}
			if verbose {
				for _, ev := range f.Evidence {
					fmt.Fprintf(w, "      - %s\n", ev)
				}
				if f.Triage.Why != "" {
					fmt.Fprintf(w, "      Why: %s\n", f.Triage.Why)
					for _, s := range f.Triage.NextSteps {
						fmt.Fprintf(w, "      Next: %s\n", s)
					}
					fmt.Fprintf(w, "      Suppress: %s\n", f.Triage.Suppress)
				}
			}
		}
	}

	if res.ResearchMode {
		fmt.Fprintf(w, "\nResearch mode (legacy token-cadence rules): %d flows analyzed, %d rule matches\n", res.FlowsAnalyzed, len(res.RuleMatches))
		classes := make([]string, 0, len(res.Classification))
		for c := range res.Classification {
			classes = append(classes, c)
		}
		sort.Strings(classes)
		for _, c := range classes {
			fmt.Fprintf(w, "  %-10s %d\n", c, res.Classification[c])
		}
	}

	fmt.Fprintf(w, "\n%s\n", res.LLMNotice())
	if v := res.Verdict; v != nil {
		fmt.Fprintf(w, "Threat verdict: [%s] %s (confidence %.0f%%)\n", v.Severity, v.Classification, v.Confidence*100)
		if v.Summary != "" {
			fmt.Fprintf(w, "  %s\n", v.Summary)
		}
		for _, c := range v.IntentChains {
			fmt.Fprintf(w, "  Intent chain %s: %s (%d steps)\n", c.ChainID, c.AttackType, len(c.Steps))
		}
	}

	for _, e := range res.RuleLoadErrors {
		fmt.Fprintf(os.Stderr, "warning: custom rule skipped: %s\n", e)
	}
}

// routeAlerts sends alerts to the configured outputs and records the analysis.
func routeAlerts(w io.Writer, cfg config.AegisConfig, res *pipeline.Result) {
	if len(res.Alerts) > 0 {
		fmt.Fprintf(w, "\nAlerts (%d):\n", len(res.Alerts))
	}
	ap := alerting.NewAlertPipeline(cfg.Alerts)
	ap.Console = w
	for _, err := range ap.Route(res.Alerts) {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	if cfg.Alerts.JSONLogEnabled && len(res.Alerts) > 0 {
		fmt.Fprintf(w, "Alerts appended to %s\n", cfg.Alerts.JSONLogPath)
	}
	if err := pipeline.RecordAnalysis(cfg, res); err != nil {
		fmt.Fprintf(os.Stderr, "warning: recording analysis: %v\n", err)
	}
}

func printJSON(w io.Writer, v interface{}) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		// Never print nothing: say why the summary could not be encoded.
		data, _ = json.Marshal(map[string]string{"error": "encoding JSON summary: " + err.Error()})
	}
	fmt.Fprintln(w, string(data))
}

func patternList() string { return strings.Join([]string{"agent", "human", "mixed", "beacon"}, ", ") }
