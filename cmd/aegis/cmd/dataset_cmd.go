package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/loudmumble/aegis/internal/engine"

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

var datasetCheckCmd = &cobra.Command{
	Use:   "check DIR",
	Short: "Validate a dataset's manifest, labels and inputs (and SHA256SUMS when present)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		problems, err := dataset.Check(args[0])
		if err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(args[0], dataset.SumsFile)); err == nil {
			p, err := dataset.VerifySums(args[0])
			if err != nil {
				return err
			}
			problems = append(problems, p...)
		}
		for _, p := range problems {
			fmt.Fprintln(cmd.OutOrStdout(), p)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%d problems", len(problems))
		}
		fmt.Fprintln(cmd.OutOrStdout(), "dataset OK")
		return nil
	},
}

var datasetPackCmd = &cobra.Command{
	Use:   "pack DIR OUTPUT.tar.gz",
	Short: "Check a dataset, write SHA256SUMS and pack it into a reproducible archive for release",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := dataset.Pack(args[0], args[1]); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Packed %s into %s\n", args[0], args[1])
		return nil
	},
}

var (
	lbDataset, lbSplit, lbID, lbClass, lbCategory, lbDesc, lbNotes, lbZeekDir string
	lbHosts, lbExpect                                                         []string
	lbHostDays                                                                float64
)

var datasetLabelCmd = &cobra.Command{
	Use:   "label FILE...",
	Short: "Add a real capture or log set to a dataset as a labeled scenario",
	Long: `Label copies a capture (pcap/pcapng becomes capture.pcap), a directory of Zeek or
Suricata logs (becomes zeek/) and host logs (go to logs/) into the dataset as
a new scenario with the labels given, and lists it in the manifest.

Each --expect is detector:host[:peer[:class]], for example
  --expect operator_behavior:10.0.0.5:10.0.0.9:agent
  --expect beacon:10.0.0.5:203.0.113.7
  --expect llm_egress:10.0.0.5
Benign, human and scanner scenarios take no --expect.

Example:
  aegis dataset label -d ./aegis-dataset --split test --id lab-agent-001 \
    --class agent_web --category attack --host 10.0.0.5 --host-days 1 \
    --expect operator_behavior:10.0.0.5:10.0.0.9:agent lab/agent-001.pcap`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		l := dataset.Labels{ID: lbID, Class: lbClass, Category: lbCategory, Description: lbDesc, Notes: lbNotes, Hosts: lbHosts, HostDays: lbHostDays}
		for _, e := range lbExpect {
			parts := strings.Split(e, ":")
			if len(parts) < 2 || len(parts) > 4 {
				return fmt.Errorf("--expect %q: want detector:host[:peer[:class]]", e)
			}
			if !knownDetector(parts[0]) {
				return fmt.Errorf("--expect %q: unknown detector %q", e, parts[0])
			}
			x := dataset.Expectation{Detector: parts[0], Host: parts[1]}
			if len(parts) > 2 {
				x.Peer = parts[2]
			}
			if len(parts) > 3 {
				x.Class = parts[3]
			}
			l.Expect = append(l.Expect, x)
		}
		dir, err := dataset.Add(lbDataset, dataset.AddOptions{Split: lbSplit, Labels: l, Files: args, ZeekDir: lbZeekDir})
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Added %s\n", dir)
		return nil
	},
}

func knownDetector(d string) bool {
	switch d {
	case engine.DetBeacon, engine.DetLLMEgress, engine.DetOperator, engine.DetCorrelation:
		return true
	}
	return false
}

func init() {
	datasetGenerateCmd.Flags().StringVarP(&dsOut, "output", "o", "./aegis-dataset", "Output directory")
	datasetGenerateCmd.Flags().Int64Var(&dsSeed, "seed", 1, "Random seed (same seed, same dataset)")
	datasetGenerateCmd.Flags().IntVar(&dsPerClass, "per-class", 8, "Scenarios per class per split")
	datasetGenerateCmd.Flags().StringSliceVar(&dsClasses, "class", nil, "Only these classes (repeatable; default all)")
	datasetGenerateCmd.Flags().StringSliceVar(&dsSplits, "splits", []string{"train", "test"}, "Splits to generate")
	datasetGenerateCmd.Flags().BoolVar(&dsFull, "full-payload", false, "Write untruncated captures (larger; needed to run real Zeek or Suricata on them)")
	datasetLabelCmd.Flags().StringVarP(&lbDataset, "dataset", "d", "./aegis-dataset", "Dataset directory")
	datasetLabelCmd.Flags().StringVar(&lbSplit, "split", "test", "Split to add the scenario to")
	datasetLabelCmd.Flags().StringVar(&lbID, "id", "", "Scenario id (unique in the dataset)")
	datasetLabelCmd.Flags().StringVar(&lbClass, "class", "", "Scenario class, e.g. agent_web or benign_voip")
	datasetLabelCmd.Flags().StringVar(&lbCategory, "category", "", "attack, c2, llm, human, scanner or benign")
	datasetLabelCmd.Flags().StringVar(&lbDesc, "description", "", "What the capture shows")
	datasetLabelCmd.Flags().StringVar(&lbNotes, "notes", "", "Free-form notes (how it was recorded)")
	datasetLabelCmd.Flags().StringVar(&lbZeekDir, "log-dir", "zeek", "Scenario subdirectory for a log directory input")
	datasetLabelCmd.Flags().StringSliceVar(&lbHosts, "host", nil, "Internal host observed (repeatable)")
	datasetLabelCmd.Flags().StringArrayVar(&lbExpect, "expect", nil, "Expected detection detector:host[:peer[:class]] (repeatable)")
	datasetLabelCmd.Flags().Float64Var(&lbHostDays, "host-days", 1, "Host-days of observation in the capture")
	datasetCmd.AddCommand(datasetGenerateCmd, datasetClassesCmd, datasetCheckCmd, datasetPackCmd, datasetLabelCmd)
	rootCmd.AddCommand(datasetCmd)
}
