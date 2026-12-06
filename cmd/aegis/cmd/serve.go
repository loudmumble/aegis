package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/loudmumble/aegis/internal/api"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/spf13/cobra"
)

var serveAddr string
var serveConfigPath string

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the Aegis web dashboard",
	Long: `Start the Aegis web dashboard with REST API endpoints.

Endpoints:
  /             — HTML dashboard
  /health       — Health check
  /api/alerts   — Alert listing (GET ?limit=N) and ingestion (POST)
  /api/rules    — Detection rules (built-in + custom)
  /api/analyses — Analysis results
  /api/stats    — Dashboard statistics`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := config.DefaultConfig()
		if serveConfigPath != "" {
			loaded, err := config.FromFile(serveConfigPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			cfg = loaded
		}

		store := api.GlobalStore
		store.LoadRulesFromEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if cfg.Alerts.JSONLogEnabled && cfg.Alerts.JSONLogPath != "" {
			_ = store.LoadAlertsFromJSONL(cfg.Alerts.JSONLogPath)
			store.StartJSONLTailer(ctx, cfg.Alerts.JSONLogPath, time.Second)
			analysesPath := filepath.Join(filepath.Dir(cfg.Alerts.JSONLogPath), "analyses.jsonl")
			_ = store.LoadAnalysesFromJSONL(analysesPath)
			store.StartAnalysesTailer(ctx, analysesPath, time.Second)
		}

		fmt.Fprintf(os.Stderr, "aegis web dashboard starting at http://%s\n", serveAddr)
		return api.StartServer(serveAddr, store)
	},
}

func init() {
	serveCmd.Flags().StringVar(&serveAddr, "addr", "127.0.0.1:8080", "Listen address (host:port)")
	serveCmd.Flags().StringVarP(&serveConfigPath, "config", "c", "", "Path to aegis config YAML or JSON file")
	rootCmd.AddCommand(serveCmd)
}
