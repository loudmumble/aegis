package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/aegis/internal/api"
	"github.com/spf13/cobra"
)

var serveAddr string

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the Aegis web dashboard",
	Long: `Start the Aegis web dashboard with REST API endpoints.

Endpoints:
  /           — HTML dashboard
  /health     — Health check
  /api/alerts — Alert listing (with ?limit=N)
  /api/rules  — Detection rules
  /api/analyses — Analysis results
  /api/stats  — Dashboard statistics`,
	RunE: func(cmd *cobra.Command, args []string) error {
		store := api.GlobalStore
		fmt.Fprintf(os.Stderr, "aegis web dashboard starting at http://%s\n", serveAddr)
		return api.StartServer(serveAddr, store)
	},
}

func init() {
	serveCmd.Flags().StringVar(&serveAddr, "addr", "127.0.0.1:8080", "Listen address (host:port)")
	rootCmd.AddCommand(serveCmd)
}
