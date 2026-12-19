package cmd

import (
	"fmt"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
	"github.com/loudmumble/aegis/internal/output"
	"github.com/loudmumble/aegis/internal/pipeline"
	"github.com/spf13/cobra"
)

var (
	analyzePattern      string
	analyzeSkipLLM      bool
	analyzeConfigPath   string
	analyzeVerbose      bool
	analyzeJSON         bool
	analyzeFormat       string
	analyzeWebHost      string
	analyzeAuthYear     int
	analyzeStore        string
	analyzeResearch     bool
	analyzeInventory    string
	analyzeAllowlist    string
	analyzeOutputFormat string
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze [PATH...]",
	Short: "Analyze captures and logs for agent-operated intrusions, unapproved LLM use and beaconing",
	Long: `Analyze reads network evidence and runs the detectors:

  LLM egress          hosts talking to LLM providers, proxies or self-hosted
                      inference servers without being in the approved inventory
                      (TLS SNI, DNS answers, provider IP ranges, JA4, HTTP paths,
                      and a stream-shape classifier for unknown endpoints)
  operator behavior   an AI agent driving an attack at a target: sustained
                      machine pacing with no rests plus adaptive retries,
                      request variants and enumeration (HTTP), or whole commands
                      without typing (SSH); scripted scanners are kept apart
  beaconing           periodic callbacks scored per source→destination pair
                      across connections and days, after media streams, bulk
                      transfers, keepalives and allowlisted traffic are removed
  correlation         LLM egress plus operator behavior or beaconing on one host

Inputs (PATH may be files or directories, mixed freely; the format is
detected per file, or forced with --format):
  pcap / pcapng captures, Zeek logs (conn, http, dns, ssl, ssh; TSV or JSON),
  Suricata EVE JSON, Apache/nginx access logs, sshd auth logs, and host-mode
  process events (JSON lines from a host sensor).

Without PATH, --pattern analyzes an in-memory synthetic session
(agent, human, mixed, beacon).

Side effects: alerts go to the console, are appended to alerts.json_log_path
(default ./aegis-data/alerts.jsonl) in alerts.output_format, and, if enabled,
POSTed to the webhook; a summary line is appended to analyses.jsonl. With
--store (or detect.store_path), connection history and findings are kept in
SQLite so beaconing and correlation work across runs and days. When findings
exist and --skip-llm is not set, finding summaries (no payloads) are sent to
the configured Ollama server.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(analyzeConfigPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		cfg.Verbose = analyzeVerbose
		applyDetectFlags(cmd, &cfg)
		if err := cfg.Validate(); err != nil {
			return err
		}
		out := cmd.OutOrStdout()

		var set *events.Set
		var flows []*capture.NetworkFlow
		var source string
		if len(args) > 0 {
			if cmd.Flags().Changed("pattern") {
				return fmt.Errorf("give either input paths or --pattern, not both")
			}
			res, err := ingest.Load(args, ingest.Options{Format: analyzeFormat, FlowTimeout: cfg.Capture.FlowTimeout, WebHost: analyzeWebHost, AuthYear: analyzeAuthYear})
			if err != nil {
				return fmt.Errorf("reading input: %w", err)
			}
			var failed []string
			for _, f := range res.Files {
				if f.Error != "" {
					failed = append(failed, fmt.Sprintf("%s: %s", f.Path, f.Error))
				}
			}
			if len(failed) > 0 && res.Events.Empty() {
				return fmt.Errorf("no usable input:\n  %s", strings.Join(failed, "\n  "))
			}
			for _, f := range failed {
				fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", f)
			}
			set, flows = res.Events, res.Flows
			source = strings.Join(args, ",")
			if !analyzeJSON {
				for _, f := range res.Files {
					if f.Error == "" {
						fmt.Fprintf(out, "Read %s (%s): %s\n", f.Path, f.Format, describeCounts(f.Records, f.Skipped))
					}
				}
			}
		} else {
			flows, err = capture.GenerateTestFlows(analyzePattern)
			if err != nil {
				return err
			}
			set = ingest.FlowsToEvents(flows, "synthetic:"+analyzePattern)
			source = "synthetic:" + analyzePattern
		}

		res, err := pipeline.RunEvents(set, flows, cfg, pipeline.Options{SkipLLM: analyzeSkipLLM, Source: source})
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

// applyDetectFlags overlays detector flags shared by analyze and watch.
func applyDetectFlags(cmd *cobra.Command, cfg *config.AegisConfig) {
	if cmd.Flags().Changed("store") {
		cfg.Detect.StorePath = analyzeStore
	}
	if cmd.Flags().Changed("research") {
		cfg.Detect.ResearchMode = analyzeResearch
	}
	if cmd.Flags().Changed("inventory") {
		cfg.Detect.Egress.InventoryFile = analyzeInventory
	}
	if cmd.Flags().Changed("allowlist") {
		cfg.Detect.Allowlist.File = analyzeAllowlist
	}
	if cmd.Flags().Changed("output-format") {
		cfg.Alerts.OutputFormat = analyzeOutputFormat
	}
}

func addDetectFlags(c *cobra.Command) {
	c.Flags().StringVar(&analyzeStore, "store", "", "SQLite file for history across runs (overrides detect.store_path)")
	c.Flags().BoolVar(&analyzeResearch, "research", false, "Also run the legacy token-cadence rules (research mode)")
	c.Flags().StringVar(&analyzeInventory, "inventory", "", "Approved LLM host inventory file (overrides detect.egress.inventory_file)")
	c.Flags().StringVar(&analyzeAllowlist, "allowlist", "", "Allowlist file (overrides detect.allowlist.file)")
	c.Flags().StringVar(&analyzeOutputFormat, "output-format", "", "Alert log format: "+strings.Join(output.Formats, ", "))
	c.Flags().StringVar(&analyzeFormat, "format", "auto", "Input format: "+strings.Join(ingest.Formats, ", "))
	c.Flags().StringVar(&analyzeWebHost, "web-host", "web", "Server name for web access logs (they do not record it)")
	c.Flags().IntVar(&analyzeAuthYear, "auth-year", 0, "Year for classic syslog timestamps in auth logs (default: current year)")
}

func describeCounts(c map[string]int, skipped int) string {
	var parts []string
	for _, k := range []string{"conn", "http", "dns", "tls", "ssh", "auth", "proc"} {
		if c[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[k], k))
		}
	}
	if len(parts) == 0 {
		parts = append(parts, "no records")
	}
	s := strings.Join(parts, ", ")
	if skipped > 0 {
		s += fmt.Sprintf(" (%d lines/packets skipped)", skipped)
	}
	return s
}

func init() {
	analyzeCmd.Flags().StringVarP(&analyzePattern, "pattern", "p", "agent", "Synthetic pattern to analyze when no PATH is given ("+patternList()+")")
	analyzeCmd.Flags().BoolVar(&analyzeSkipLLM, "skip-llm", false, "Skip LLM threat analysis")
	analyzeCmd.Flags().StringVarP(&analyzeConfigPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	analyzeCmd.Flags().BoolVarP(&analyzeVerbose, "verbose", "v", false, "Triage text for every alert and the JSON summary")
	analyzeCmd.Flags().BoolVar(&analyzeJSON, "json", false, "Print only the JSON summary to stdout")
	addDetectFlags(analyzeCmd)
	rootCmd.AddCommand(analyzeCmd)
}
