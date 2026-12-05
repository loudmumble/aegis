package cmd

import (
	"fmt"
	"strings"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/spf13/cobra"
)

var rulesConfigPath string

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List all detection rules",
	Long:  "Display all built-in and custom Aegis detection rules with their IDs, severities, and tags.",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := config.DefaultConfig()
		if rulesConfigPath != "" {
			loaded, err := config.FromFile(rulesConfigPath)
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}
			cfg = loaded
		}

		engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
		rules := engine.Rules

		fmt.Fprintln(cmd.OutOrStdout(), "Aegis Detection Rules")
		fmt.Fprintf(cmd.OutOrStdout(), "%-12s %-38s %-10s %s\n", "ID", "Name", "Severity", "Tags")
		fmt.Fprintln(cmd.OutOrStdout(), strings.Repeat("-", 80))

		for _, r := range rules {
			fmt.Fprintf(cmd.OutOrStdout(), "%-12s %-38s %-10s %s\n",
				r.ID, r.Name, strings.ToUpper(r.Severity), strings.Join(r.Tags, ", "))
		}

		fmt.Fprintf(cmd.OutOrStdout(), "\n%d rules loaded\n", len(rules))
		return nil
	},
}

func init() {
	rulesCmd.Flags().StringVarP(&rulesConfigPath, "config", "c", "", "Path to aegis config YAML or JSON file")
	rootCmd.AddCommand(rulesCmd)
}
