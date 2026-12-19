package eval

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
	"github.com/loudmumble/aegis/internal/engine"
)

// Calibrate fits per-detector confidence curves on a labeled split, using
// the scored candidates that became findings.
func Calibrate(ds *dataset.Dataset, split, mode string, det config.DetectConfig) (engine.Calibration, string, error) {
	det.CalibrationFile = ""
	m, err := Run(ds, Options{Split: split, Mode: mode, Engine: EngineAegis, Detect: det})
	if err != nil {
		return engine.Calibration{}, "", err
	}
	xs := map[string][]float64{}
	ys := map[string][]bool{}
	for _, r := range m.Results {
		for i, c := range r.Cands {
			// Confidence is only shown on findings, so fit on the
			// candidates that became findings.
			if !c.Fired {
				continue
			}
			key := c.Detector
			if c.Detector == engine.DetLLMEgress {
				key = c.Detector + "/" + c.Class
			}
			xs[key] = append(xs[key], c.Score)
			ys[key] = append(ys[key], r.CandOK[i])
		}
	}
	cal := engine.Calibration{Version: "1", Source: fmt.Sprintf("aegis calibrate on %s split %s (%s input)", ds.Manifest.Name, split, mode), Params: map[string]engine.CalibParams{}}
	keys := make([]string, 0, len(xs))
	for k := range xs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		p, err := engine.FitLogistic(xs[k], ys[k])
		pos := 0
		for _, y := range ys[k] {
			if y {
				pos++
			}
		}
		if err != nil {
			fmt.Fprintf(&b, "%-40s skipped: %v\n", k, err)
			continue
		}
		cal.Params[k] = p
		var probs []float64
		for _, x := range xs[k] {
			probs = append(probs, sigmoid(p.A*x+p.B))
		}
		brier, ece := engine.CalibrationQuality(probs, ys[k])
		fmt.Fprintf(&b, "%-40s n=%-5d positives=%-5d a=%.3f b=%.3f brier=%.3f ece=%.3f\n", k, len(xs[k]), pos, p.A, p.B, brier, ece)
	}
	return cal, b.String(), nil
}

func sigmoid(x float64) float64 { return 1 / (1 + math.Exp(-x)) }
