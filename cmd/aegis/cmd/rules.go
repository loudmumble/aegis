package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/spf13/cobra"
)

var rulesConfigPath string

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List the research-mode token-cadence rules (off by default)",
	Long: `Display the legacy token-cadence rules (built-in AEGIS-001..009 plus custom
YAML/JSON rules from rules.rules_dir) with their ID, severity, tags, enabled
status and source. Custom rule files that fail validation are reported on
stderr.

These rules only run in research mode (detect.research_mode or analyze
--research). They are not validated: on the labeled dataset they find no
agent intrusions and flag every hand-driven attack as AI (see eval/
baseline-legacy.json). The default detectors are described in
'aegis analyze --help'.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(rulesConfigPath)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
		out := cmd.OutOrStdout()

		fmt.Fprintf(out, "Aegis Detection Rules (%d):\n\n", len(engine.Rules))
		fmt.Fprintf(out, "%-14s %-9s %-36s %-8s %-40s %s\n", "ID", "Severity", "Name", "Enabled", "Tags", "Source")
		for _, r := range engine.Rules {
			enabled := "yes"
			if !r.Enabled {
				enabled = "no"
			}
			fmt.Fprintf(out, "%-14s %-9s %-36s %-8s %-40s %s\n", r.ID, r.Severity, r.Name, enabled, strings.Join(r.Tags, ","), r.Source)
		}
		for _, e := range engine.LoadErrors {
			fmt.Fprintf(os.Stderr, "warning: custom rule skipped: %v\n", e)
		}
		fmt.Fprintf(out, "\n%d rules loaded\n", len(engine.Rules))
		return nil
	},
}

func init() {
	rulesCmd.Flags().StringVarP(&rulesConfigPath, "config", "c", "", "Path to aegis config file (YAML or JSON)")
	rootCmd.AddCommand(rulesCmd)
}
