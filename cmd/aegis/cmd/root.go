// Package cmd implements the Aegis CLI using Cobra.
package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/aegis/internal/version"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:          "aegis",
	Version:      version.Version,
	SilenceUsage: true,
	Short:        "Aegis — Agentic Intrusion Detection System",
	Long: `Aegis detects LLM-driven and agentic traffic patterns in network flows
using packet-timing (cadence) analysis, rule-based detection, and optional
Ollama LLM reasoning.

Features:
  - pcap/pcapng analysis and live capture (via tcpdump)
  - Cadence classification: agent / human / mixed (human→agent handoff)
  - Timing-profile matching against configurable LLM and C2 profiles
    (built-in profiles are illustrative and uncalibrated)
  - 9 built-in detection rules plus custom YAML/JSON rules
  - Synthetic pcap generation for testing (agent, human, mixed, beacon)
  - Alerts to console, JSONL log and webhook
  - MCP stdio server and read-only web dashboard`,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print aegis version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Fprintf(cmd.OutOrStdout(), "aegis v%s\n", version.Version)
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// GetRootCmd returns the root command for testing.
func GetRootCmd() *cobra.Command {
	return rootCmd
}
