package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/spf13/cobra"
)

var generatePattern string
var generateOutput string
var generateSeed int64

var generateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate a synthetic pcap file for testing detection",
	Long: `Generate a synthetic single-session TCP capture with a controlled timing pattern
and write it as a pcap file (Ethernet/IPv4/TCP, zero-filled payloads).

Patterns:
  agent  — LLM-style token streaming: server data every ~45ms ± 3ms
  human  — think time (exponential, mean 2s) and 50ms–2s response delays
  mixed  — 50 human exchanges, then agent streaming (human→agent handoff)
  beacon — client callback every 5s ± 10% (C2 beaconing)

Output is deterministic for a given --seed.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		pkts, err := capture.GeneratePackets(generatePattern, generateSeed)
		if err != nil {
			return err
		}
		if dir := filepath.Dir(generateOutput); dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
		}
		if err := capture.WritePcapFile(generateOutput, pkts); err != nil {
			return fmt.Errorf("writing %s: %w", generateOutput, err)
		}
		out := cmd.OutOrStdout()
		first, last := pkts[0].Timestamp, pkts[len(pkts)-1].Timestamp
		fmt.Fprintf(out, "Generated %s traffic (seed %d): %d packets, %.1fs\n", generatePattern, generateSeed, len(pkts), last-first)
		fmt.Fprintf(out, "Wrote %s\n", generateOutput)
		fmt.Fprintf(out, "\nRun: aegis analyze %s --skip-llm\n", generateOutput)
		return nil
	},
}

func init() {
	generateCmd.Flags().StringVarP(&generatePattern, "pattern", "p", "agent", "Traffic pattern ("+patternList()+")")
	generateCmd.Flags().StringVarP(&generateOutput, "output", "o", "./aegis-data/test.pcap", "Output pcap path")
	generateCmd.Flags().Int64Var(&generateSeed, "seed", capture.DefaultSeed, "RNG seed")
	rootCmd.AddCommand(generateCmd)
}
