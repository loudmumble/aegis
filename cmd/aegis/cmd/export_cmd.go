package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/loudmumble/aegis/internal/output"
	"github.com/spf13/cobra"
)

var exportOut string

var exportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export SIEM content (Sigma rules)",
}

var exportSigmaCmd = &cobra.Command{
	Use:   "sigma",
	Short: "Write one Sigma rule per Aegis detection (match Aegis ECS alerts by rule.id)",
	Long: `Sigma writes a Sigma rule for each Aegis detection. The rules match Aegis
alerts in ECS form (alerts.output_format: ecs) by rule.id, so teams can route
and manage Aegis alerts with their existing Sigma tooling and backends.

Without --output the rules are printed as one multi-document YAML stream.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if exportOut == "" {
			for i, r := range output.SigmaRules {
				if i > 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "---")
				}
				fmt.Fprint(cmd.OutOrStdout(), r.Sigma())
			}
			return nil
		}
		if err := os.MkdirAll(exportOut, 0o755); err != nil {
			return err
		}
		for _, r := range output.SigmaRules {
			p := filepath.Join(exportOut, strings.ToLower(r.RuleID)+".yml")
			if err := os.WriteFile(p, []byte(r.Sigma()), 0o644); err != nil {
				return err
			}
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote %d Sigma rules to %s\n", len(output.SigmaRules), exportOut)
		return nil
	},
}

func init() {
	exportSigmaCmd.Flags().StringVarP(&exportOut, "output", "o", "", "Directory to write one .yml file per rule")
	exportCmd.AddCommand(exportSigmaCmd)
	rootCmd.AddCommand(exportCmd)
}
