package cmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/monitor"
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
	Long: `Capture packets live and analyze them every --interval seconds with the same
pipeline as 'aegis analyze' (cadence, rules, optional LLM, alerts).

Capture is done by running tcpdump (must be installed and on PATH) with
'-w -' and reading its pcap stream, so it needs the privileges tcpdump needs
(root or CAP_NET_RAW). The BPF filter is applied by tcpdump.

Alerts are deduplicated per flow and rule: a flow that keeps matching the same
rule alerts once. With --preserve, each interval's packets are written to a
pcap segment in --pcap-dir; segments for intervals that raised alerts are
kept and all others are deleted. Stop with Ctrl-C (a final analysis runs).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(monitorConfigPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		if !cmd.Flags().Changed("interface") {
			monitorInterface = cfg.Capture.Interface
		}
		if !cmd.Flags().Changed("filter") {
			monitorFilter = cfg.Capture.BPFFilter
		}
		if !cmd.Flags().Changed("pcap-dir") {
			monitorPcapDir = filepath.Join(cfg.Capture.PcapDir, "live")
		}
		if monitorInterval <= 0 {
			return fmt.Errorf("--interval must be > 0")
		}
		if _, err := exec.LookPath("tcpdump"); err != nil {
			return fmt.Errorf("tcpdump not found on PATH: live capture requires tcpdump")
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		tcpdump := monitor.TcpdumpCommand(ctx, monitorInterface, monitorFilter, cfg.Capture.SnapLength)
		tcpdump.Stderr = os.Stderr
		stdout, err := tcpdump.StdoutPipe()
		if err != nil {
			return err
		}
		if err := tcpdump.Start(); err != nil {
			return fmt.Errorf("starting tcpdump: %w", err)
		}
		defer func() {
			if tcpdump.Process != nil {
				_ = tcpdump.Process.Signal(syscall.SIGTERM)
			}
			_ = tcpdump.Wait() // exits non-zero after SIGTERM
		}()

		src, err := capture.NewPacketSource(stdout)
		if err != nil {
			waitErr := tcpdump.Wait()
			return fmt.Errorf("tcpdump produced no capture stream (%v); check interface name and privileges: %w", waitErr, err)
		}

		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Aegis live monitor on %s (filter %q), analyzing every %.1fs. Ctrl-C to stop.\n", monitorInterface, monitorFilter, monitorInterval)
		if monitorPreserve {
			fmt.Fprintf(out, "Preserving pcap segments for alerting intervals in %s\n", monitorPcapDir)
		}
		m := monitor.New(cfg, monitor.Options{
			Interval: time.Duration(monitorInterval * float64(time.Second)),
			SkipLLM:  monitorSkipLLM,
			Verbose:  monitorVerbose,
			Preserve: monitorPreserve,
			PcapDir:  monitorPcapDir,
			Source:   "live:" + monitorInterface,
		}, out)
		err = m.Run(ctx, src)
		fmt.Fprintf(out, "Stopped after %d intervals, %d alerts.\n", m.Intervals, m.AlertsRaised)
		return err
	},
}

func init() {
	monitorCmd.Flags().StringVarP(&monitorInterface, "interface", "i", "any", "Network interface to capture on (overrides capture.interface)")
	monitorCmd.Flags().StringVarP(&monitorFilter, "filter", "f", "tcp", "BPF filter expression (overrides capture.bpf_filter)")
	monitorCmd.Flags().Float64Var(&monitorInterval, "interval", 10.0, "Analysis interval in seconds")
	monitorCmd.Flags().StringVarP(&monitorConfigPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	monitorCmd.Flags().BoolVar(&monitorSkipLLM, "skip-llm", false, "Skip LLM threat analysis")
	monitorCmd.Flags().BoolVarP(&monitorVerbose, "verbose", "v", false, "Verbose output")
	monitorCmd.Flags().StringVar(&monitorPcapDir, "pcap-dir", "./aegis-data/pcap/live", "Directory for preserved pcap segments (overrides capture.pcap_dir + /live)")
	monitorCmd.Flags().BoolVar(&monitorPreserve, "preserve", false, "Keep pcap segments for intervals that raise alerts")
	rootCmd.AddCommand(monitorCmd)
}
