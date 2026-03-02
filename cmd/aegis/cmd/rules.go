package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/detection"
	"github.com/spf13/cobra"
)

var rulesConfigPath string

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List all detection rules",
	Long:  "Display all loaded Aegis detection rules with their ID, severity, tags, and enabled status.",
	RunE: func(cmd *cobra.Command, args []string) error {
		rules := detection.BuiltinRules()

		fmt.Fprintf(cmd.OutOrStdout(), "Aegis Detection Rules (%d):\n\n", len(rules))
		fmt.Fprintf(cmd.OutOrStdout(), "%-30s %-10s %-30s %s\n", "ID", "Severity", "Name", "Enabled")
		fmt.Fprintf(cmd.OutOrStdout(), "%-30s %-10s %-30s %s\n", "---", "---", "---", "---")

		for _, r := range rules {
			enabled := "yes"
			if !r.Enabled {
				enabled = "no"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-30s %-10s %-30s %s\n", r.ID, r.Severity, r.Name, enabled)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "\n%d rules loaded\n", len(rules))
		return nil
	},
}

func init() {
	rulesCmd.Flags().StringVarP(&rulesConfigPath, "config", "c", "", "Path to aegis config JSON file")
	rootCmd.AddCommand(rulesCmd)
}
