package cmd

import (
	"fmt"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/eval"
	"github.com/spf13/cobra"
)

var (
	bnDataset  string
	bnSplit    string
	bnMode     string
	bnLogDir   string
	bnStockDir string
	bnRitaDir  string
	bnConfig   string
	bnLegacy   bool
	bnJSON     bool
)

var benchCmd = &cobra.Command{
	Use:   "bench",
	Short: "Compare Aegis with RITA and stock Zeek notices on a labeled dataset",
	Long: `Bench runs Aegis on every scenario of a split and compares it with the output
of other tools that was saved beside each scenario:

  <scenario>/zeek-stock/notice.log   stock Zeek with its site policy
                                     (STOCK=1 OUT=zeek-stock EXTRA=local scripts/run-zeek.sh)
  <scenario>/rita/rita.csv           RITA v5 on those logs (scripts/run-rita.sh)

For agent attacks, C2 and unapproved LLM use, a scenario counts as detected
when a system alerts on any host the labels name, whatever the alert says.
For benign scenarios every alert counts against the system. See
docs/benchmark.md for how to read the numbers.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(bnConfig)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		ds, err := dataset.Open(bnDataset)
		if err != nil {
			return err
		}
		res, err := eval.Bench(ds, eval.BenchOptions{
			Options:  eval.Options{Split: bnSplit, Mode: bnMode, LogDir: bnLogDir, Detect: cfg.Detect, Cadence: cfg.Cadence},
			StockDir: bnStockDir, RitaDir: bnRitaDir, Legacy: bnLegacy,
		})
		if err != nil {
			return err
		}
		if bnJSON {
			printJSON(cmd.OutOrStdout(), res)
		} else {
			fmt.Fprint(cmd.OutOrStdout(), res.Table())
		}
		for _, s := range res.Systems {
			if len(s.Errors) > 0 {
				return fmt.Errorf("%s failed on %d scenarios", s.Name, len(s.Errors))
			}
		}
		return nil
	},
}

func init() {
	benchCmd.Flags().StringVarP(&bnDataset, "dataset", "d", "./aegis-dataset", "Dataset directory")
	benchCmd.Flags().StringVar(&bnSplit, "split", "test", "Split to score (test, train or all)")
	benchCmd.Flags().StringVar(&bnMode, "input", "zeek", "Input Aegis reads: zeek or pcap")
	benchCmd.Flags().StringVar(&bnLogDir, "log-dir", "zeek-real", "Scenario subdirectory Aegis reads with --input zeek")
	benchCmd.Flags().StringVar(&bnStockDir, "stock-dir", "zeek-stock", "Scenario subdirectory with stock Zeek logs (notice.log)")
	benchCmd.Flags().StringVar(&bnRitaDir, "rita-dir", "rita", "Scenario subdirectory with rita.csv")
	benchCmd.Flags().StringVarP(&bnConfig, "config", "c", "", "Aegis config file (detector settings)")
	benchCmd.Flags().BoolVar(&bnLegacy, "legacy", true, "Also run the pre-roadmap cadence engine on the pcaps")
	benchCmd.Flags().BoolVar(&bnJSON, "json", false, "Print JSON")
	rootCmd.AddCommand(benchCmd)
}
