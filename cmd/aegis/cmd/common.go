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
	"github.com/loudmumble/aegis/internal/pipeline"
)

// printResult writes the human-readable analysis summary.
func printResult(w io.Writer, res *pipeline.Result, verbose bool) {
	fmt.Fprintf(w, "Source: %s\n", res.Source)
	fmt.Fprintf(w, "Flows: %d extracted, %d with enough data packets to analyze; Packets: %d\n",
		res.FlowsExtracted, res.FlowsAnalyzed, res.TotalPackets)

	fmt.Fprintf(w, "\nCadence Classification:\n")
	if len(res.Classification) == 0 {
		fmt.Fprintln(w, "  (no flows analyzed)")
	}
	classes := make([]string, 0, len(res.Classification))
	for c := range res.Classification {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	for _, c := range classes {
		fmt.Fprintf(w, "  %-10s %d\n", c, res.Classification[c])
	}
	fmt.Fprintf(w, "Suspicious flows: %d\n", len(res.Suspicious))

	if verbose {
		for _, r := range res.Cadence {
			fmt.Fprintf(w, "\n  %s\n    %s (%.0f%%), mean IAT %.1fms, CV %.3f, regularity %.3f, periodicity %.3f\n",
				r.FlowKeyStr, r.Classification, r.Confidence*100, r.MeanIATMs, r.CV, r.RegularityScore, r.AutocorrelationPeak)
			for _, ev := range r.Evidence {
				fmt.Fprintf(w, "    - %s\n", ev)
			}
		}
	}

	if len(res.RuleMatches) > 0 {
		fmt.Fprintf(w, "\nRule Matches (%d):\n", len(res.RuleMatches))
		for _, m := range res.RuleMatches {
			fmt.Fprintf(w, "  [%s] %s %s — %s\n", m.Severity, m.Rule.ID, m.Rule.Name, m.FlowKey)
		}
	} else {
		fmt.Fprintln(w, "\nNo rules triggered.")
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
	data, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(w, string(data))
}

func patternList() string { return strings.Join([]string{"agent", "human", "mixed", "beacon"}, ", ") }
