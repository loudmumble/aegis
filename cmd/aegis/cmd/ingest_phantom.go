package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/spf13/cobra"
)

var phantomConfigPath string
var phantomDryRun bool

var ingestPhantomCmd = &cobra.Command{
	Use:   "ingest-phantom FINDINGS_JSON",
	Short: "Ingest Phantom vulnerability findings to generate custom detection rules",
	Long: `Parse vulnerability findings exported by Phantom (JSON) and generate scoped
YAML detection rules in Aegis's configured rules_dir.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := config.DefaultConfig()
		if phantomConfigPath != "" {
			loaded, err := config.FromFile(phantomConfigPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			cfg = loaded
		}

		rules, written, err := detection.IngestPhantomFindings(args[0], cfg.Rules.RulesDir, phantomDryRun)
		if err != nil {
			return err
		}

		if phantomDryRun {
			fmt.Fprintf(cmd.OutOrStdout(), "Dry run: %d rule(s) would be generated from Phantom findings:\n", len(rules))
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Generated %d rule(s) in %s:\n", len(written), cfg.Rules.RulesDir)
		}
		for _, r := range rules {
			fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %s — %s\n", r.Severity, r.ID, r.Name)
		}
		return nil
	},
}

func init() {
	ingestPhantomCmd.Flags().StringVarP(&phantomConfigPath, "config", "c", "", "Path to aegis config YAML or JSON file")
	ingestPhantomCmd.Flags().BoolVar(&phantomDryRun, "dry-run", false, "Validate and preview rules without writing files")
	rootCmd.AddCommand(ingestPhantomCmd)
}
