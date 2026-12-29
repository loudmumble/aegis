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

	"github.com/loudmumble/aegis/internal/fleet"
	"github.com/spf13/cobra"
)

func newFleetWorkerCmd() *cobra.Command {
	var (
		marshaldURL   string
		darkwardenURL string
		joinToken     string
		trustCAFile   string
		dataDir       string
		publicURL     string
		pollInterval  time.Duration
		requireScope  bool
	)

	cmd := &cobra.Command{
		Use:   "fleet-worker",
		Short: "Run Aegis as a Marshald fleet worker over mTLS",
		Long:  "Enrolls with Darkwarden (when configured), registers Aegis defensive policy and guardrail verification capabilities with Marshald, sends periodic heartbeats, and executes scoped tasks.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if marshaldURL == "" {
				marshaldURL = os.Getenv("MARSHALD_URL")
			}
			if marshaldURL == "" {
				return errors.New("--marshald-url or MARSHALD_URL is required")
			}
			if darkwardenURL == "" {
				darkwardenURL = os.Getenv("DARKWARDEN_URL")
			}
			if joinToken == "" {
				joinToken = os.Getenv("DARKWARDEN_JOIN_TOKEN")
			}
			if trustCAFile == "" {
				trustCAFile = os.Getenv("DARKWARDEN_CA_CERT")
			}
			if dataDir == "" {
				dataDir = os.Getenv("AEGIS_DATA_DIR")
			}
			if dataDir == "" {
				if home, err := os.UserHomeDir(); err == nil {
					dataDir = filepath.Join(home, ".aegis")
				}
			}

			var trustCA []byte
			if trustCAFile != "" {
				var err error
				trustCA, err = os.ReadFile(trustCAFile)
				if err != nil {
					return fmt.Errorf("read trust CA %s: %w", trustCAFile, err)
				}
			}

			worker := fleet.NewWorker(fleet.Config{
				MarshaldURL:   marshaldURL,
				DarkwardenURL: darkwardenURL,
				JoinToken:     joinToken,
				TrustCA:       trustCA,
				DataDir:       dataDir,
				PublicURL:     publicURL,
				PollInterval:  pollInterval,
				RequireScope:  requireScope,
			})
			if worker == nil {
				return errors.New("failed to initialize fleet worker")
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			err := worker.Run(ctx)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		},
	}

	cmd.Flags().StringVar(&marshaldURL, "marshald-url", "", "Marshald control plane URL (env: MARSHALD_URL)")
	cmd.Flags().StringVar(&darkwardenURL, "darkwarden-url", "", "Darkwarden identity authority URL (env: DARKWARDEN_URL)")
	cmd.Flags().StringVar(&joinToken, "join-token", "", "Darkwarden single-use enrollment token (env: DARKWARDEN_JOIN_TOKEN)")
	cmd.Flags().StringVar(&trustCAFile, "trust-ca", "", "Path to Darkwarden trust CA PEM file (env: DARKWARDEN_CA_CERT)")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "Directory for SVID and Marshald key persistence (env: AEGIS_DATA_DIR)")
	cmd.Flags().StringVar(&publicURL, "public-url", "", "Public URL advertised to Marshald (env: AEGIS_PUBLIC_URL)")
	cmd.Flags().DurationVar(&pollInterval, "poll-interval", 5*time.Second, "Task polling and heartbeat interval")
	cmd.Flags().BoolVar(&requireScope, "require-scope", true, "Fail closed if target-bearing tasks omit an engagement scope envelope")

	return cmd
}

func init() {
	rootCmd.AddCommand(newFleetWorkerCmd())
}
