package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/pipeline"
	"github.com/spf13/cobra"
)

var analyzePattern string
var analyzeSkipLLM bool
var analyzeConfigPath string
var analyzeVerbose bool
var analyzeJSON bool

var analyzeCmd = &cobra.Command{
	Use:   "analyze [PCAP_PATH]",
	Short: "Analyze a pcap/pcapng file (or a synthetic pattern) for agentic traffic",
	Long: `Run the 5-phase pipeline on a capture file: flow extraction, cadence analysis,
rule evaluation, LLM threat analysis (Ollama), and alert generation.

Supported inputs: classic pcap (micro/nanosecond) and pcapng, with Ethernet,
VLAN, Linux cooked (SLL/SLL2), raw IP and BSD loopback framing; TCP and UDP
over IPv4/IPv6.

Without PCAP_PATH, --pattern analyzes an in-memory synthetic session instead
(agent, human, mixed, beacon).

Side effects: alerts go to the console, are appended to alerts.json_log_path
(default ./aegis-data/alerts.jsonl) and, if enabled, POSTed to the webhook; a
summary line is appended to analyses.jsonl next to the alert log. When
suspicious flows are found and --skip-llm is not set, flow statistics (no
payloads) are sent to the configured Ollama server.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(analyzeConfigPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		cfg.Verbose = analyzeVerbose
		out := cmd.OutOrStdout()

		var flows []*capture.NetworkFlow
		var source string
		if len(args) == 1 {
			if cmd.Flags().Changed("pattern") {
				return fmt.Errorf("give either a PCAP_PATH or --pattern, not both")
			}
			var st capture.ReadStats
			flows, st, err = capture.FlowsFromFile(args[0], cfg.Capture.FlowTimeout)
			if err != nil {
				return fmt.Errorf("reading capture: %w", err)
			}
			source = args[0]
			if !analyzeJSON {
				fmt.Fprintf(out, "Read %d packets (%d TCP/UDP, %d skipped)\n", st.Records, st.Decoded, st.Skipped)
			}
		} else {
			flows, err = capture.GenerateTestFlows(analyzePattern)
			if err != nil {
				return err
			}
			source = "synthetic:" + analyzePattern
		}

		res, err := pipeline.Run(flows, cfg, pipeline.Options{SkipLLM: analyzeSkipLLM, Source: source})
		if err != nil {
			return err
		}

		if analyzeJSON {
			printJSON(out, res.Summary())
			quiet := cfg
			quiet.Alerts.ConsoleEnabled = false
			routeAlerts(cmd.ErrOrStderr(), quiet, res)
			return nil
		}
		printResult(out, res, analyzeVerbose)
		routeAlerts(out, cfg, res)
		if analyzeVerbose {
			fmt.Fprintln(out)
			printJSON(out, res.Summary())
		}
		return nil
	},
}

func init() {
	analyzeCmd.Flags().StringVarP(&analyzePattern, "pattern", "p", "agent", "Synthetic pattern to analyze when no PCAP_PATH is given ("+patternList()+")")
	analyzeCmd.Flags().BoolVar(&analyzeSkipLLM, "skip-llm", false, "Skip LLM threat analysis (cadence + rules only)")
	analyzeCmd.Flags().StringVarP(&analyzeConfigPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	analyzeCmd.Flags().BoolVarP(&analyzeVerbose, "verbose", "v", false, "Per-flow details and JSON summary")
	analyzeCmd.Flags().BoolVar(&analyzeJSON, "json", false, "Print only the JSON summary to stdout")
	rootCmd.AddCommand(analyzeCmd)
}
