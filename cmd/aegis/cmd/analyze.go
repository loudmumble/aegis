package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/spf13/cobra"
)

var analyzePattern string
var analyzeSkipLLM bool
var analyzeConfigPath string
var analyzeVerbose bool

var analyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Analyze synthetic network flows for agentic traffic patterns",
	Long: `Analyze synthetic network flows using cadence analysis and rule evaluation.
Generates test flows matching the specified pattern and runs the full detection pipeline.

Patterns:
  agent  — Regular, low-jitter timing (LLM-driven)
  human  — Irregular, high-jitter timing (human interaction)
  mixed  — Combination of agent and human patterns`,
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

		capture.ResetPseudoSeed()
		flows, err := capture.GenerateTestFlows(analyzePattern)
		if err != nil {
			return fmt.Errorf("generating flows: %w", err)
		}

		if len(flows) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No flows generated.")
			return nil
		}

		totalPkts := 0
		for _, f := range flows {
			totalPkts += f.PacketCount()
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Pattern: %s\n", analyzePattern)
		fmt.Fprintf(cmd.OutOrStdout(), "Flows: %d, Packets: %d\n", len(flows), totalPkts)

		// Cadence analysis
		analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
		cadenceResults := analyzer.AnalyzeFlows(flows)

		cadenceSummary := map[string]int{}
		suspiciousCount := 0
		for _, r := range cadenceResults {
			cadenceSummary[string(r.Classification)]++
			if r.Classification == detection.ClassificationAgent || r.Classification == detection.ClassificationMixed {
				suspiciousCount++
			}
		}

		fmt.Fprintf(cmd.OutOrStdout(), "\nCadence Classification:\n")
		for cls, count := range cadenceSummary {
			fmt.Fprintf(cmd.OutOrStdout(), "  %-10s %d\n", cls, count)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Suspicious flows: %d\n", suspiciousCount)

		// Rule evaluation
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

		if analyzeVerbose {
			result := map[string]interface{}{
				"pattern":                analyzePattern,
				"flows_extracted":        len(flows),
				"total_packets":          totalPkts,
				"cadence_classification": cadenceSummary,
				"suspicious_flows":       suspiciousCount,
				"rule_matches":           len(ruleMatches),
			}
			data, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), "\n"+string(data))
		}

		return nil
	},
}

func init() {
	analyzeCmd.Flags().StringVarP(&analyzePattern, "pattern", "p", "agent", "Traffic pattern to analyze (agent, human, mixed)")
	analyzeCmd.Flags().BoolVar(&analyzeSkipLLM, "skip-llm", true, "Skip LLM threat analysis")
	analyzeCmd.Flags().StringVarP(&analyzeConfigPath, "config", "c", "", "Path to aegis config JSON file")
	analyzeCmd.Flags().BoolVarP(&analyzeVerbose, "verbose", "v", false, "Verbose output")
	rootCmd.AddCommand(analyzeCmd)
}
