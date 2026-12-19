package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/eval"
	"github.com/spf13/cobra"
)

var (
	evLogDir         string
	evDataset        string
	evSplit          string
	evMode           string
	evEngine         string
	evConfig         string
	evJSON           bool
	evUntuned        bool
	evBaseline       string
	evWriteBaseline  string
	evLegacyBaseline string
	evGates          bool
	evTolerance      float64
	evDetails        bool
)

var evalCmd = &cobra.Command{
	Use:   "eval",
	Short: "Score detections against a labeled dataset (precision, recall, false alerts per host-week)",
	Long: `Eval runs Aegis (or the legacy cadence engine) on every scenario of a split and
compares the alerts (severity low or above) with the labels.

It reports recall and precision per detector and per scenario class, false
alerts per host-week on the benign set, LLM egress precision on known
providers, and how often scanners and people are labeled as AI agents.

  --baseline FILE        exit 1 if any metric is worse than FILE (CI regression gate)
  --write-baseline FILE  save this run's metrics as a baseline
  --gates                exit 1 unless the roadmap's Phase 1 and 2 gates pass
  --legacy-baseline FILE legacy-engine metrics for the "beacon recall unchanged" gate`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := config.Load(evConfig)
		if err != nil {
			return fmt.Errorf("loading config: %w", err)
		}
		ds, err := dataset.Open(evDataset)
		if err != nil {
			return err
		}
		m, err := eval.Run(ds, eval.Options{Split: evSplit, Mode: evMode, Engine: evEngine, Detect: cfg.Detect, Cadence: cfg.Cadence, Untuned: evUntuned, LogDir: evLogDir})
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		var gates []eval.Gate
		if evGates {
			var legacy *eval.Metrics
			if evLegacyBaseline != "" {
				b, err := eval.ReadBaseline(evLegacyBaseline)
				if err != nil {
					return fmt.Errorf("legacy baseline: %w", err)
				}
				legacy = eval.LegacyMetricsFromBaseline(b)
			}
			gates = eval.Gates(m, legacy, eval.DefaultThresholds())
		}
		var regressions []string
		if evBaseline != "" {
			b, err := eval.ReadBaseline(evBaseline)
			if err != nil {
				return fmt.Errorf("baseline: %w", err)
			}
			regressions = eval.Regressions(m, b, evTolerance)
		}
		if evJSON {
			if !evDetails {
				m.Results = nil
			}
			printJSON(out, map[string]interface{}{"metrics": m, "gates": gates, "regressions": regressions, "snapshot": m.Snapshot().Metrics})
		} else {
			fmt.Fprint(out, m.Table())
			if evDetails {
				for _, r := range m.Results {
					if len(r.Missed) == 0 && len(r.FalseAlerts) == 0 && r.Error == "" {
						continue
					}
					fmt.Fprintf(out, "\n%s (%s)\n", r.ID, r.Class)
					for _, x := range r.Missed {
						fmt.Fprintf(out, "  missed: %s\n", x)
					}
					for _, x := range r.FalseAlerts {
						fmt.Fprintf(out, "  false alert: %s\n", x)
					}
					if r.Error != "" {
						fmt.Fprintf(out, "  error: %s\n", r.Error)
					}
				}
			}
			if gates != nil {
				fmt.Fprintf(out, "\n%s", eval.FormatGates(gates))
			}
			for _, r := range regressions {
				fmt.Fprintf(out, "REGRESSION: %s\n", r)
			}
		}
		if evWriteBaseline != "" {
			if err := eval.WriteBaseline(evWriteBaseline, m.Snapshot()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "baseline written to %s\n", evWriteBaseline)
		}
		if m.Errors > 0 {
			return fmt.Errorf("%d scenarios failed to load", m.Errors)
		}
		if len(regressions) > 0 {
			return fmt.Errorf("%d metrics regressed against %s", len(regressions), evBaseline)
		}
		if gates != nil && !eval.AllPass(gates) {
			return fmt.Errorf("gates failed")
		}
		return nil
	},
}

var (
	calDataset string
	calSplit   string
	calMode    string
	calOut     string
)

var calibrateCmd = &cobra.Command{
	Use:   "calibrate",
	Short: "Fit confidence calibration on a labeled split (default: train)",
	Long: `Calibrate runs the detectors on a labeled split, labels every scored candidate
as a true or false detection, and fits a logistic curve per detector that
maps raw scores to probabilities. Use the output with
detect.calibration_file, or commit it as the built-in calibration.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		ds, err := dataset.Open(calDataset)
		if err != nil {
			return err
		}
		cal, report, err := eval.Calibrate(ds, calSplit, calMode, config.DefaultDetectConfig())
		if err != nil {
			return err
		}
		data, _ := json.MarshalIndent(cal, "", "  ")
		if calOut == "" || calOut == "-" {
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
		} else if err := os.WriteFile(calOut, append(data, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Fprint(cmd.ErrOrStderr(), report)
		return nil
	},
}

func init() {
	evalCmd.Flags().StringVarP(&evDataset, "dataset", "d", "./aegis-dataset", "Dataset directory")
	evalCmd.Flags().StringVar(&evSplit, "split", "test", "Split to score (test, train or all)")
	evalCmd.Flags().StringVar(&evMode, "input", "pcap", "Input to read from each scenario: pcap or zeek")
	evalCmd.Flags().StringVar(&evLogDir, "log-dir", "zeek", "Scenario subdirectory read with --input zeek: zeek (Aegis-derived logs), or zeek-real / suricata-real (see scripts/run-zeek.sh, scripts/run-suricata.sh)")
	evalCmd.Flags().StringVar(&evEngine, "engine", "aegis", "Engine: aegis or legacy (the pre-roadmap cadence rules)")
	evalCmd.Flags().StringVarP(&evConfig, "config", "c", "", "Aegis config file (detector settings)")
	evalCmd.Flags().BoolVar(&evJSON, "json", false, "Print JSON")
	evalCmd.Flags().BoolVar(&evUntuned, "untuned", false, "Ignore the dataset's site inventory and allowlist")
	evalCmd.Flags().StringVar(&evBaseline, "baseline", "", "Fail if metrics are worse than this baseline file")
	evalCmd.Flags().StringVar(&evWriteBaseline, "write-baseline", "", "Write this run's metrics as a baseline file")
	evalCmd.Flags().StringVar(&evLegacyBaseline, "legacy-baseline", "", "Legacy-engine baseline for the beacon-recall gate")
	evalCmd.Flags().BoolVar(&evGates, "gates", false, "Check the roadmap gates and fail if any is missed")
	evalCmd.Flags().Float64Var(&evTolerance, "tolerance", 0.0001, "Allowed slack before a metric counts as a regression")
	evalCmd.Flags().BoolVar(&evDetails, "details", false, "List misses and false alerts per scenario")
	calibrateCmd.Flags().StringVarP(&calDataset, "dataset", "d", "./aegis-dataset", "Dataset directory")
	calibrateCmd.Flags().StringVar(&calSplit, "split", "train", "Split to fit on")
	calibrateCmd.Flags().StringVar(&calMode, "input", "pcap", "Input mode: pcap or zeek")
	calibrateCmd.Flags().StringVarP(&calOut, "output", "o", "", "Output file (default stdout)")
	rootCmd.AddCommand(evalCmd, calibrateCmd)
}
