package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/llm"
	"github.com/spf13/cobra"
)

var monitorInterface string
var monitorFilter string
var monitorInterval float64
var monitorConfigPath string
var monitorSkipLLM bool
var monitorVerbose bool
var monitorPcapDir string
var monitorPreserve bool

var monitorCmd = &cobra.Command{
	Use:   "monitor",
	Short: "Live network monitoring for agentic traffic patterns",
	Long: `Live network monitoring captures packets in real-time using Linux AF_PACKET
raw sockets (zero CGO/libpcap dependency) and runs rolling cadence analysis,
rule evaluation, optional LLM threat analysis, and alert routing.

Requires CAP_NET_RAW capability or elevated privileges (sudo).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := config.DefaultConfig()
		if monitorConfigPath != "" {
			loaded, err := config.FromFile(monitorConfigPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			cfg = loaded
		}
		if cmd.Flags().Changed("interface") {
			cfg.Capture.Interface = monitorInterface
		} else if cfg.Capture.Interface == "" {
			cfg.Capture.Interface = monitorInterface
		}
		if cmd.Flags().Changed("filter") {
			cfg.Capture.BPFFilter = monitorFilter
		} else if cfg.Capture.BPFFilter == "" {
			cfg.Capture.BPFFilter = monitorFilter
		}
		pcapDir := monitorPcapDir
		if !cmd.Flags().Changed("pcap-dir") && cfg.Capture.PcapDir != "" {
			pcapDir = filepath.Join(cfg.Capture.PcapDir, "live")
		}

		if err := capture.ValidateInterfaceName(cfg.Capture.Interface); err != nil {
			return err
		}

		engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
		analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
		alertCfg := cfg.Alerts
		alertCfg.ConsoleEnabled = false
		if alertCfg.CooldownSeconds <= 0 {
			alertCfg.CooldownSeconds = 60.0 // Default live-mode deduplication cooldown
		}
		pipeline := alerting.NewAlertPipeline(alertCfg)

		var llmClient *llm.Client
		if !monitorSkipLLM {
			c := llm.NewClient(cfg.Ollama)
			if c.IsAvailable() {
				llmClient = c
			}
		}

		fmt.Fprintln(cmd.OutOrStdout(), "Aegis Live Monitor")
		fmt.Fprintf(cmd.OutOrStdout(), "  Interface: %s\n", cfg.Capture.Interface)
		fmt.Fprintf(cmd.OutOrStdout(), "  BPF filter: %s\n", cfg.Capture.BPFFilter)
		fmt.Fprintf(cmd.OutOrStdout(), "  Interval: %.1fs\n", monitorInterval)
		fmt.Fprintf(cmd.OutOrStdout(), "  Rules loaded: %d\n", len(engine.Rules))
		if monitorPreserve {
			fmt.Fprintf(cmd.OutOrStdout(), "  PCAP preserve dir: %s\n", pcapDir)
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		pktCh := make(chan capture.LivePacket, 4096)
		errCh := make(chan error, 1)
		go func() {
			errCh <- capture.OpenRawPacketStream(ctx, cfg.Capture.Interface, cfg.Capture.SnapLength+64, pktCh)
		}()

		// Wait briefly for immediate socket permission/interface error
		select {
		case err := <-errCh:
			if errors.Is(err, capture.ErrPermissionDenied) {
				fmt.Fprintln(cmd.OutOrStdout(), "")
				fmt.Fprintln(cmd.OutOrStdout(), "Permission denied: live packet capture requires CAP_NET_RAW or sudo.")
				fmt.Fprintln(cmd.OutOrStdout(), "Tip: sudo setcap cap_net_raw=ep ./build/aegis  (or run with sudo)")
				return nil
			}
			if err != nil {
				return err
			}
			return nil
		case <-time.After(150 * time.Millisecond):
		}

		tracker := capture.NewThreadSafeFlowTracker(cfg.Capture.FlowTimeout)
		intervalDur := time.Duration(monitorInterval * float64(time.Second))
		if intervalDur < 500*time.Millisecond {
			intervalDur = 500 * time.Millisecond
		}
		ticker := time.NewTicker(intervalDur)
		defer ticker.Stop()

		fmt.Fprintln(cmd.OutOrStdout(), "\nLive capture active. Press Ctrl+C to stop.")
		for {
			select {
			case pkt := <-pktCh:
				tracker.IngestRaw(pkt, cfg.Capture.BPFFilter)
			case <-ticker.C:
				flows := tracker.SnapshotAndExpire(cfg.Cadence.MinPacketsForAnalysis)
				if len(flows) == 0 {
					continue
				}
				results := analyzer.AnalyzeFlows(flows)
				if len(results) == 0 {
					continue
				}
				matches := engine.EvaluateAll(results, flows)
				chains := detection.CorrelateIntentChains(results, flows)
				var verdict *detection.ThreatVerdict
				if llmClient != nil {
					var suspicious []*detection.CadenceResult
					for _, r := range results {
						if r.Classification == detection.ClassificationAgent || r.Classification == detection.ClassificationMixed {
							suspicious = append(suspicious, r)
						}
					}
					if len(suspicious) > 0 {
						ctxText := detection.BuildAnalysisContext(suspicious, results, flows)
						if parsed, err := llmClient.GenerateJSON(ctxText, detection.ThreatAnalysisSystemPrompt, cfg.Ollama.Model); err == nil {
							v := detection.ParseThreatVerdict(parsed)
							verdict = &v
						}
					}
				}
				alerts := pipeline.ProcessWithChains(results, matches, verdict, chains)
				for _, m := range matches {
					fmt.Fprintf(cmd.OutOrStdout(), "  [%s] ALERT: %s — %s\n", m.Severity, m.Rule.Name, m.FlowKey)
				}
				for _, ch := range chains {
					fmt.Fprintf(cmd.OutOrStdout(), "  [high] INTENT CHAIN %s: %s\n", ch.ChainID, ch.AttackType)
				}
				if monitorPreserve && len(alerts) > 0 {
					if path, err := capture.PreserveFlowsPCAP(pcapDir, flows); err == nil {
						fmt.Fprintf(cmd.OutOrStdout(), "  Preserved PCAP: %s\n", path)
					}
				}
			case err := <-errCh:
				if err != nil && !errors.Is(err, context.Canceled) {
					return err
				}
				return nil
			case <-ctx.Done():
				fmt.Fprintf(cmd.OutOrStdout(), "\nMonitoring stopped. Packets captured: %d\n", tracker.PacketCount())
				return nil
			}
		}
	},
}

func init() {
	monitorCmd.Flags().StringVarP(&monitorInterface, "interface", "i", "any", "Network interface to capture on")
	monitorCmd.Flags().StringVarP(&monitorFilter, "filter", "f", "tcp", "BPF filter expression")
	monitorCmd.Flags().Float64Var(&monitorInterval, "interval", 10.0, "Analysis interval in seconds")
	monitorCmd.Flags().StringVarP(&monitorConfigPath, "config", "c", "", "Path to aegis config YAML or JSON file")
	monitorCmd.Flags().BoolVar(&monitorSkipLLM, "skip-llm", false, "Skip LLM threat analysis")
	monitorCmd.Flags().BoolVarP(&monitorVerbose, "verbose", "v", false, "Verbose output")
	monitorCmd.Flags().StringVar(&monitorPcapDir, "pcap-dir", "./aegis-data/pcap/live", "Directory for preserved PCAP segments")
	monitorCmd.Flags().BoolVar(&monitorPreserve, "preserve", false, "Preserve PCAP segments when alerts trigger")
	rootCmd.AddCommand(monitorCmd)
}
