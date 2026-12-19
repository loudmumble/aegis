package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/loudmumble/aegis/internal/alerting"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/engine"
	"github.com/loudmumble/aegis/internal/ingest"
	"github.com/loudmumble/aegis/internal/pipeline"
	"github.com/loudmumble/aegis/internal/watch"
	"github.com/spf13/cobra"
)

var (
	watchConfigPath string
	watchInterval   time.Duration
	watchWindow     time.Duration
	watchOnce       bool
	watchQuiet      bool
)

const defaultWatchStore = "./aegis-data/aegis.db"

var watchCmd = &cobra.Command{
	Use:   "watch PATH...",
	Short: "Follow Zeek / Suricata / access / auth logs and alert on new findings",
	Long: `Watch follows log files as they grow (for example Zeek's logs/current
directory or Suricata's eve.json), runs the detectors over a sliding window
of recent evidence on every poll, and raises each finding once: a finding
alerts again only if it becomes more severe.

History is kept in SQLite (--store, detect.store_path, default
` + defaultWatchStore + `) so beaconing is scored across days and signals
on one host are correlated across the correlation window, also across
restarts.

Rotated (compressed) logs and captures are skipped. Alerts go to the console,
the JSON alert log (alerts.output_format: native, ecs or ocsf) and the
webhook, as configured.

  aegis watch /opt/zeek/logs/current
  aegis watch /var/log/suricata/eve.json --output-format ecs
  aegis watch /nsm/zeek/logs/current --once     # one pass, for cron or a test`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(watchConfigPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		applyDetectFlags(cmd, &cfg)
		if cfg.Detect.StorePath == "" {
			cfg.Detect.StorePath = defaultWatchStore
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
		if err := cfg.EnsureDirs(); err != nil {
			return err
		}
		for _, p := range args {
			if _, err := os.Stat(p); err != nil {
				return err
			}
		}
		st, err := pipeline.OpenStore(cfg.Detect.StorePath)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		eng, err := engine.New(cfg.Detect, st)
		if err != nil {
			return err
		}
		t := watch.NewTailer(args, ingest.Options{Format: analyzeFormat, WebHost: analyzeWebHost, AuthYear: analyzeAuthYear})
		w := watch.NewWatcher(t, eng, watchWindow.Seconds())
		out := cmd.OutOrStdout()
		ap := alerting.NewAlertPipeline(cfg.Alerts)
		ap.Console = out

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if !watchQuiet {
			fmt.Fprintf(out, "Watching %v (poll every %s, window %s, store %s)\n", args, watchInterval, watchWindow, cfg.Detect.StorePath)
		}
		total := 0
		for {
			res, err := w.Step()
			if err != nil {
				return err
			}
			for _, f := range res.Files {
				if f.Error != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s: %s\n", f.Path, f.Error)
				}
			}
			if len(res.Fresh) > 0 {
				alerts := ap.FromFindings(res.Fresh, nil, "watch")
				for _, e := range ap.Route(alerts) {
					fmt.Fprintf(cmd.ErrOrStderr(), "warning: %v\n", e)
				}
				total += len(alerts)
			}
			if !watchQuiet && res.New > 0 {
				fmt.Fprintf(out, "[%s] read %d records, %d in window, %d new alerts\n", time.Now().Format("15:04:05"), res.New, res.Buffered, len(res.Fresh))
			}
			if watchOnce {
				if !watchQuiet {
					fmt.Fprintf(out, "%d alerts\n", total)
				}
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(watchInterval):
			}
		}
	},
}

func init() {
	watchCmd.Flags().StringVarP(&watchConfigPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	watchCmd.Flags().DurationVar(&watchInterval, "interval", 30*time.Second, "Poll interval")
	watchCmd.Flags().DurationVar(&watchWindow, "window", 6*time.Hour, "Recent evidence re-analyzed on every poll")
	watchCmd.Flags().BoolVar(&watchOnce, "once", false, "Poll once and exit")
	watchCmd.Flags().BoolVarP(&watchQuiet, "quiet", "q", false, "Print alerts only")
	addDetectFlags(watchCmd)
	rootCmd.AddCommand(watchCmd)
}
