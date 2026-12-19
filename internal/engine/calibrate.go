package engine

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
)

// CalibParams maps a raw score s to a probability sigmoid(A·s + B).
type CalibParams struct {
	A float64 `json:"a"`
	B float64 `json:"b"`
	N int     `json:"n"` // samples used to fit
}

// Calibration holds per-detector parameters keyed by "detector" or
// "detector/class" (the more specific key wins).
type Calibration struct {
	Version string                 `json:"version"`
	Source  string                 `json:"source"`
	Params  map[string]CalibParams `json:"params"`
}

//go:embed calibration_default.json
var defaultCalibration []byte

// LoadCalibration loads a calibration file, or the built-in one when path is empty.
func LoadCalibration(path string) (Calibration, error) {
	data := defaultCalibration
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Calibration{}, fmt.Errorf("calibration: %w", err)
		}
		data = b
	}
	var c Calibration
	if err := json.Unmarshal(data, &c); err != nil {
		return Calibration{}, fmt.Errorf("calibration %s: %w", path, err)
	}
	if c.Params == nil {
		c.Params = map[string]CalibParams{}
	}
	return c, nil
}

// Confidence maps a raw score to a calibrated probability.
func (c Calibration) Confidence(detector, class string, score float64) float64 {
	p, ok := c.Params[detector+"/"+class]
	if !ok {
		p, ok = c.Params[detector]
	}
	if !ok {
		return score // uncalibrated: report the raw score
	}
	return sigmoid(p.A*score + p.B)
}

func (e *Engine) applyCalibration(f *Finding) {
	f.Confidence = e.Calibration.Confidence(f.Detector, f.Class, f.Score)
}

// FitLogistic fits sigmoid(a·x + b) to binary labels by Newton's method,
// using Platt's smoothed targets ((N₊+1)/(N₊+2) and 1/(N₋+2)) and a small
// ridge penalty. The smoothing keeps separable or single-label data finite:
// a set where every sample is a true detection fits a flat curve at the
// smoothed hit rate rather than claiming certainty.
func FitLogistic(x []float64, y []bool) (CalibParams, error) {
	if len(x) != len(y) || len(x) < 4 {
		return CalibParams{}, fmt.Errorf("need at least 4 samples, have %d", len(x))
	}
	pos := 0
	for _, v := range y {
		if v {
			pos++
		}
	}
	neg := len(y) - pos
	tPos := float64(pos+1) / float64(pos+2)
	tNeg := 1 / float64(neg+2)
	a, b := 0.0, 0.0
	const lambda = 0.01
	for iter := 0; iter < 100; iter++ {
		var ga, gb, haa, hab, hbb float64
		for i := range x {
			p := sigmoid(a*x[i] + b)
			t := tNeg
			if y[i] {
				t = tPos
			}
			ga += (p - t) * x[i]
			gb += p - t
			w := p * (1 - p)
			haa += w * x[i] * x[i]
			hab += w * x[i]
			hbb += w
		}
		ga += lambda * a
		haa += lambda
		hbb += 1e-9
		det := haa*hbb - hab*hab
		if math.Abs(det) < 1e-12 {
			break
		}
		da := (hbb*ga - hab*gb) / det
		db := (haa*gb - hab*ga) / det
		a -= da
		b -= db
		if math.Abs(da) < 1e-8 && math.Abs(db) < 1e-8 {
			break
		}
	}
	if a < 0 {
		// A higher raw score must never lower confidence. When the data
		// says otherwise (too few or unrepresentative errors), fall back to
		// a flat curve at the smoothed hit rate.
		rate := (float64(pos) + 1) / (float64(len(y)) + 2)
		a, b = 0, math.Log(rate/(1-rate))
	}
	return CalibParams{A: round3(a), B: round3(b), N: len(x)}, nil
}

// CalibrationQuality reports the Brier score and expected calibration error
// (10 equal-width bins) of predicted probabilities p against labels y.
func CalibrationQuality(p []float64, y []bool) (brier, ece float64) {
	if len(p) == 0 {
		return 0, 0
	}
	type bin struct{ sumP, sumY, n float64 }
	bins := make([]bin, 10)
	for i := range p {
		t := 0.0
		if y[i] {
			t = 1
		}
		brier += (p[i] - t) * (p[i] - t)
		k := int(p[i] * 10)
		if k > 9 {
			k = 9
		}
		if k < 0 {
			k = 0
		}
		bins[k].sumP += p[i]
		bins[k].sumY += t
		bins[k].n++
	}
	n := float64(len(p))
	for _, b := range bins {
		if b.n > 0 {
			ece += b.n / n * math.Abs(b.sumP/b.n-b.sumY/b.n)
		}
	}
	return brier / n, ece
}

// SortedKeys returns the calibration keys in order.
func (c Calibration) SortedKeys() []string {
	keys := make([]string, 0, len(c.Params))
	for k := range c.Params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
