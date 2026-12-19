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
	Long: `Aegis is a network detector for AI-operated intrusions. It reads packet
captures, Zeek logs, Suricata EVE, web access logs and sshd auth logs, and
reports:

  - hosts using LLM APIs, proxies or inference servers they are not approved for
  - AI agents driving attacks (machine pacing plus adaptive retries over HTTP,
    whole commands without typing over SSH), kept apart from scanners and people
  - beaconing scored per source/destination pair across connections and days
  - hosts where these signals coincide, with triage text on every alert

Start with 'aegis analyze PATH' on a capture or Zeek log directory, or
'aegis watch' on a live Zeek log directory. 'aegis eval' and 'aegis bench'
measure the detectors on a labeled dataset.`,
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
