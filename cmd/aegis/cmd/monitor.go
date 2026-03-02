package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var monitorInterface string
var monitorFilter string
var monitorInterval float64
var monitorConfigPath string
var monitorSkipLLM bool
var monitorVerbose bool

var monitorCmd = &cobra.Command{
	Use:   "monitor",
	Short: "Live network monitoring for agentic traffic patterns",
	Long: `Live network monitoring captures packets in real-time and analyzes them
for C2 beaconing, LLM-driven traffic, and other agentic attack indicators.

Note: Live packet capture requires elevated privileges (sudo) and pcap libraries.
This command is a placeholder — use 'aegis analyze' with synthetic flows for testing.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Fprintln(cmd.OutOrStdout(), "Aegis Live Monitor")
		fmt.Fprintf(cmd.OutOrStdout(), "  Interface: %s\n", monitorInterface)
		fmt.Fprintf(cmd.OutOrStdout(), "  BPF filter: %s\n", monitorFilter)
		fmt.Fprintf(cmd.OutOrStdout(), "  Interval: %.1fs\n", monitorInterval)
		fmt.Fprintln(cmd.OutOrStdout(), "")
		fmt.Fprintln(cmd.OutOrStdout(), "Live packet capture requires pcap libraries (libpcap) and CGO.")
		fmt.Fprintln(cmd.OutOrStdout(), "Use 'aegis analyze' with synthetic flows for cadence testing.")
		fmt.Fprintln(cmd.OutOrStdout(), "Use 'aegis serve' to start the web dashboard.")
		return nil
	},
}

func init() {
	monitorCmd.Flags().StringVarP(&monitorInterface, "interface", "i", "any", "Network interface to capture on")
	monitorCmd.Flags().StringVarP(&monitorFilter, "filter", "f", "tcp", "BPF filter expression")
	monitorCmd.Flags().Float64Var(&monitorInterval, "interval", 10.0, "Analysis interval in seconds")
	monitorCmd.Flags().StringVarP(&monitorConfigPath, "config", "c", "", "Path to aegis config JSON file")
	monitorCmd.Flags().BoolVar(&monitorSkipLLM, "skip-llm", false, "Skip LLM threat analysis")
	monitorCmd.Flags().BoolVarP(&monitorVerbose, "verbose", "v", false, "Verbose output")
	rootCmd.AddCommand(monitorCmd)
}
