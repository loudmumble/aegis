package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/api"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/pipeline"
	"github.com/spf13/cobra"
)

var serveAddr string
var serveConfigPath string

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the read-only Aegis web dashboard",
	Long: `Start the web dashboard and read-only REST API. It displays the alerts and
analysis records that 'aegis analyze' and 'aegis monitor' append to
alerts.json_log_path and analyses.jsonl (re-read on each request), and the
rules loaded from the config. It does not capture or analyze traffic itself.

Endpoints (GET only):
  /             — HTML dashboard
  /health       — Health check
  /api/alerts   — Most recent alerts (?limit=N, default 50)
  /api/rules    — Loaded detection rules
  /api/analyses — Analysis history
  /api/stats    — Alert counts by severity and type

There is no authentication: keep the default loopback address unless the
network is trusted.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(serveConfigPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		store := api.GlobalStore
		store.AlertsPath = cfg.Alerts.JSONLogPath
		store.AnalysesPath = pipeline.AnalysesLogPath(cfg)
		engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
		store.LoadRules(api.RulesToMaps(engine.Rules))
		fmt.Fprintf(cmd.ErrOrStderr(), "Reading alerts from %s\n", store.AlertsPath)
		return api.StartServer(serveAddr, store)
	},
}

func init() {
	serveCmd.Flags().StringVar(&serveAddr, "addr", "127.0.0.1:8080", "Listen address (host:port)")
	serveCmd.Flags().StringVarP(&serveConfigPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	rootCmd.AddCommand(serveCmd)
}
