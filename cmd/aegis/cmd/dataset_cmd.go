package cmd

import (
	"fmt"
	"strings"

	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/spf13/cobra"
)

var datasetCmd = &cobra.Command{
	Use:   "dataset",
	Short: "Build, label and publish labeled datasets for evaluation",
}

var (
	dsFull     bool
	dsOut      string
	dsSeed     int64
	dsPerClass int
	dsClasses  []string
	dsSplits   []string
)

var datasetGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate the synthetic labeled scenario corpus (pcap + Zeek logs + labels)",
	Long: `Generate writes a labeled dataset of synthetic scenarios: AI-agent web and SSH
intrusions, compromised hosts, beaconing implants, unapproved LLM use, people
attacking by hand, scripted scanners and ordinary traffic (VoIP, video calls,
games, websockets, downloads, updates, streaming, browsing, approved LLM use,
chat sites, telemetry, health checks, server-sent events, SSH admin and
automation).

Each scenario has capture.pcap, Zeek logs derived from it, and labels.json.
The train and test splits use disjoint seeds; tune on train, report on test.

The corpus is synthetic. It exists so the scorer and gates can run in CI;
real lab captures labeled with 'aegis dataset label' should replace it.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		m, err := dataset.Generate(dsOut, dataset.GenOptions{Seed: dsSeed, PerClass: dsPerClass, Classes: dsClasses, Splits: dsSplits, FullPayload: dsFull})
		if err != nil {
			return err
		}
		total := 0
		for _, ids := range m.Splits {
			total += len(ids)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote %d scenarios (%d classes, splits %s) to %s\n", total, len(m.Classes), strings.Join(dsSplits, ", "), dsOut)
		return nil
	},
}

var datasetClassesCmd = &cobra.Command{
	Use:   "classes",
	Short: "List the synthetic scenario classes",
	Run: func(cmd *cobra.Command, args []string) {
		for _, c := range dataset.Classes {
			fmt.Fprintf(cmd.OutOrStdout(), "%-24s %-8s %s\n", c.Name, c.Category, c.Description)
		}
	},
}

func init() {
	datasetGenerateCmd.Flags().StringVarP(&dsOut, "output", "o", "./aegis-dataset", "Output directory")
	datasetGenerateCmd.Flags().Int64Var(&dsSeed, "seed", 1, "Random seed (same seed, same dataset)")
	datasetGenerateCmd.Flags().IntVar(&dsPerClass, "per-class", 8, "Scenarios per class per split")
	datasetGenerateCmd.Flags().StringSliceVar(&dsClasses, "class", nil, "Only these classes (repeatable; default all)")
	datasetGenerateCmd.Flags().StringSliceVar(&dsSplits, "splits", []string{"train", "test"}, "Splits to generate")
	datasetGenerateCmd.Flags().BoolVar(&dsFull, "full-payload", false, "Write untruncated captures (larger; needed to run real Zeek or Suricata on them)")
	datasetCmd.AddCommand(datasetGenerateCmd, datasetClassesCmd)
	rootCmd.AddCommand(datasetCmd)
}
