// Package cmd implements the Aegis CLI using Cobra.
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var version = "0.3.0"

var rootCmd = &cobra.Command{
	Use:   "aegis",
	Short: "Aegis — Agentic Intrusion Detection System",
	Long: `Aegis detects LLM-driven and agentic traffic patterns in network flows
using cadence analysis, rule-based detection, and optional Ollama LLM reasoning.

Features:
  - Inter-Token Timing (ITT) fingerprinting for LLM model identification
  - C2 beaconing detection via cadence regularity analysis
  - 9 built-in detection rules (high-regularity, model match, C2 patterns)
  - Synthetic flow generation for testing (agent, human, mixed patterns)
  - MCP stdio server for agentic tool integration
  - Web dashboard with REST API for alert/rule/analysis monitoring`,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print aegis version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Fprintf(cmd.OutOrStdout(), "aegis v%s\n", version)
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
