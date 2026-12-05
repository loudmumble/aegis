package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/spf13/cobra"
)

var configShowPath string

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Show or export Aegis configuration",
	Long:  "Display the current Aegis configuration (defaults or loaded from file) as JSON.",
	RunE: func(cmd *cobra.Command, args []string) error {
		var cfg config.AegisConfig
		if configShowPath != "" {
			loaded, err := config.FromFile(configShowPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			cfg = loaded
		} else {
			cfg = config.DefaultConfig()
		}

		data, err := cfg.ToJSON()
		if err != nil {
			return fmt.Errorf("serializing config: %w", err)
		}
		fmt.Fprintln(cmd.OutOrStdout(), data)
		return nil
	},
}

func init() {
	configCmd.Flags().StringVarP(&configShowPath, "file", "f", "", "Path to config YAML or JSON file to display")
	rootCmd.AddCommand(configCmd)
}
