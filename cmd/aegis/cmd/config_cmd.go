package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/spf13/cobra"
)

var configShowPath string
var configFormat string

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Show the effective Aegis configuration",
	Long: `Print the effective configuration: built-in defaults, overlaid with the config
file (if given), overlaid with environment variables (OLLAMA_URL, AEGIS_MODEL).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(configShowPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		var data string
		switch configFormat {
		case "yaml":
			data, err = cfg.ToYAML()
		case "json":
			data, err = cfg.ToJSON()
		default:
			return fmt.Errorf("unknown --format %q (use yaml or json)", configFormat)
		}
		if err != nil {
			return fmt.Errorf("serializing config: %w", err)
		}
		fmt.Fprintln(cmd.OutOrStdout(), data)
		return nil
	},
}

func init() {
	configCmd.Flags().StringVarP(&configShowPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	configCmd.Flags().StringVar(&configFormat, "format", "yaml", "Output format: yaml or json")
	rootCmd.AddCommand(configCmd)
}
