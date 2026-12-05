package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/spf13/cobra"
)

var generatePattern string
var generateOutput string

var generateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate synthetic PCAP for testing cadence detection",
	Long: `Generate a synthetic PCAP file with a controlled traffic pattern
for testing cadence detection and validating rules.

Patterns:
  agent  — Regular, low-jitter timing (LLM-driven)
  human  — Irregular, high-jitter timing (human interaction)
  mixed  — Combination of agent and human patterns`,
	RunE: func(cmd *cobra.Command, args []string) error {
		capture.ResetPseudoSeed()
		var flows []*capture.NetworkFlow
		var err error
		if generateOutput != "" {
			flows, err = capture.WriteTestPCAP(generateOutput, generatePattern)
		} else {
			flows, err = capture.GenerateTestFlows(generatePattern)
		}
		if err != nil {
			return fmt.Errorf("generating flows: %w", err)
		}

		totalPkts := 0
		for _, f := range flows {
			totalPkts += f.PacketCount()
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Generated %s traffic:\n", generatePattern)
		if generateOutput != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "  Output: %s\n", generateOutput)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  Flows: %d\n", len(flows))
		fmt.Fprintf(cmd.OutOrStdout(), "  Total packets: %d\n", totalPkts)

		for i, f := range flows {
			fmt.Fprintf(cmd.OutOrStdout(), "  Flow %d: %s (%d packets, %.1fs)\n",
				i+1, f.Key.String(), f.PacketCount(), f.Duration())
		}

		if generateOutput != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "\nRun: aegis analyze %s\n", generateOutput)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "\nRun: aegis analyze --pattern %s\n", generatePattern)
		}
		return nil
	},
}

func init() {
	generateCmd.Flags().StringVarP(&generatePattern, "pattern", "p", "agent", "Traffic pattern (agent, human, mixed)")
	generateCmd.Flags().StringVarP(&generateOutput, "output", "o", "", "Output PCAP file path (e.g. ./aegis-data/test.pcap)")
	rootCmd.AddCommand(generateCmd)
}
