package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/llm"
	"github.com/spf13/cobra"
)

var analyzePattern string
var analyzeSkipLLM bool
var analyzeConfigPath string
var analyzeVerbose bool
var analyzeReportMD string

var analyzeCmd = &cobra.Command{
	Use:   "analyze [PCAP_PATH]",
	Short: "Analyze a PCAP file (or synthetic flows) for agentic traffic patterns",
	Long: `Runs the 5-phase analysis pipeline on a PCAP file (or synthetic test flows when
no PCAP_PATH is provided):
  1. Flow extraction
  2. Cadence analysis (ITT fingerprinting & transition detection)
  3. Rule evaluation (built-in + custom YAML/JSON rules)
  4. Optional Ollama LLM threat & intent-chain reasoning
  5. Alert generation (console, JSONL log, webhook)`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := config.DefaultConfig()
		if analyzeConfigPath != "" {
			loaded, err := config.FromFile(analyzeConfigPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			cfg = loaded
		}
		cfg.Verbose = analyzeVerbose

		var flows []*capture.NetworkFlow
		var err error
		sourceLabel := analyzePattern

		if len(args) == 1 {
			sourceLabel = args[0]
			tracker := capture.NewFlowTracker(cfg.Capture.FlowTimeout)
			flows, err = capture.ReadPCAP(args[0], tracker)
			if err != nil {
				return fmt.Errorf("reading pcap %s: %w", args[0], err)
			}
		} else {
			capture.ResetPseudoSeed()
			flows, err = capture.GenerateTestFlows(analyzePattern)
			if err != nil {
				return fmt.Errorf("generating flows: %w", err)
			}
		}

		if len(flows) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No flows extracted.")
			return nil
		}

		totalPkts := 0
		for _, f := range flows {
			totalPkts += f.PacketCount()
		}

		if len(args) == 1 {
			fmt.Fprintf(cmd.OutOrStdout(), "PCAP: %s\n", sourceLabel)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Pattern: %s\n", analyzePattern)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Flows: %d, Packets: %d\n", len(flows), totalPkts)

		// Phase 2: Cadence analysis
		analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
		cadenceResults := analyzer.AnalyzeFlows(flows)

		cadenceSummary := map[string]int{}
		var suspicious []*detection.CadenceResult
		for _, r := range cadenceResults {
			cadenceSummary[string(r.Classification)]++
			if r.Classification == detection.ClassificationAgent || r.Classification == detection.ClassificationMixed {
				suspicious = append(suspicious, r)
			}
		}

		fmt.Fprintf(cmd.OutOrStdout(), "\nCadence Classification:\n")
		for cls, count := range cadenceSummary {
			fmt.Fprintf(cmd.OutOrStdout(), "  %-10s %d\n", cls, count)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Suspicious flows: %d\n", len(suspicious))

		// Phase 3: Rule evaluation
		engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
		ruleMatches := engine.EvaluateAll(cadenceResults, flows)

		if len(ruleMatches) > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "\nRule Matches (%d):\n", len(ruleMatches))
			for _, m := range ruleMatches {
				fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %s — %s\n", m.Severity, m.Rule.Name, m.FlowKey)
			}
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "\nNo rules triggered.")
		}

		// Phase 3b: Deterministic multi-flow intent correlation (works even with --skip-llm)
		intentChains := detection.CorrelateIntentChains(cadenceResults, flows)
		if len(intentChains) > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "\nCorrelated Intent Chains (%d):\n", len(intentChains))
			for _, ch := range intentChains {
				fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %s (confidence: %.0f%%)\n", ch.ChainID, ch.AttackType, ch.Confidence*100)
			}
		}

		// Phase 4: Optional LLM threat analysis
		var verdict *detection.ThreatVerdict
		if !analyzeSkipLLM && len(suspicious) > 0 {
			client := llm.NewClient(cfg.Ollama)
			if client.IsAvailable() {
				ctxText := detection.BuildAnalysisContext(suspicious, cadenceResults, flows)
				model := cfg.Ollama.Model
				if len(suspicious) > 1 && cfg.Ollama.ReasoningModel != "" {
					model = cfg.Ollama.ReasoningModel
				}
				if parsed, err := client.GenerateJSON(ctxText, detection.ThreatAnalysisSystemPrompt, model); err == nil {
					v := detection.ParseThreatVerdict(parsed)
					verdict = &v
					fmt.Fprintf(cmd.OutOrStdout(), "\nThreat Verdict: [%s] %s (confidence: %.0f%%)\n",
						verdict.Severity, verdict.Classification, verdict.Confidence*100)
					if verdict.Summary != "" {
						fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", verdict.Summary)
					}
				}
			}
		}

		// Phase 5: Alert generation (only emit to disk/webhook when analyzing a real PCAP
		// or when explicitly configured via config file, avoiding test workspace pollution)
		var alerts []alerting.Alert
		if len(args) == 1 || analyzeConfigPath != "" {
			alertCfg := cfg.Alerts
			alertCfg.ConsoleEnabled = false // CLI already renders formatted summary above
			pipeline := alerting.NewAlertPipeline(alertCfg)
			alerts = pipeline.ProcessWithChains(cadenceResults, ruleMatches, verdict, intentChains)
			if len(alerts) > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "\nAlerts generated: %d\n", len(alerts))
			}
			if alertCfg.JSONLogEnabled && alertCfg.JSONLogPath != "" {
				alerting.AppendAnalysisSummary(alertCfg.JSONLogPath, map[string]interface{}{
					"target":           sourceLabel,
					"status":           "completed",
					"flows_extracted":  len(flows),
					"total_packets":    totalPkts,
					"suspicious_flows": len(suspicious),
					"rule_matches":     len(ruleMatches),
					"intent_chains":    len(intentChains),
					"alerts_generated": len(alerts),
				})
			}
		}

		if analyzeReportMD != "" {
			md := detection.RenderMarkdownReport(
				sourceLabel, len(flows), totalPkts, cadenceResults, ruleMatches, intentChains, verdict, len(alerts),
			)
			if err := detection.WriteMarkdownReport(analyzeReportMD, md); err != nil {
				return fmt.Errorf("writing markdown report: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Report written: %s\n", analyzeReportMD)
		}

		if analyzeVerbose {
			result := map[string]interface{}{
				"source":                 sourceLabel,
				"pattern":                analyzePattern,
				"flows_extracted":        len(flows),
				"total_packets":          totalPkts,
				"cadence_classification": cadenceSummary,
				"suspicious_flows":       len(suspicious),
				"rule_matches":           len(ruleMatches),
				"alerts_generated":       len(alerts),
			}
			if verdict != nil {
				result["threat_verdict"] = verdict.ToDict()
			}
			data, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), "\n"+string(data))
		}

		return nil
	},
}

func init() {
	analyzeCmd.Flags().StringVarP(&analyzePattern, "pattern", "p", "agent", "Synthetic traffic pattern when no PCAP_PATH is given (agent, human, mixed)")
	analyzeCmd.Flags().BoolVar(&analyzeSkipLLM, "skip-llm", false, "Skip LLM threat analysis")
	analyzeCmd.Flags().StringVarP(&analyzeConfigPath, "config", "c", "", "Path to aegis config YAML or JSON file")
	analyzeCmd.Flags().BoolVarP(&analyzeVerbose, "verbose", "v", false, "Verbose output")
	analyzeCmd.Flags().StringVar(&analyzeReportMD, "report-md", "", "Optional path to write a Markdown SOC incident report")
	rootCmd.AddCommand(analyzeCmd)
}
