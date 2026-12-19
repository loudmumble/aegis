package engine

import (
	"math"
	"sort"
	"strconv"
)

func sortedCopy(v []float64) []float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s
}

// quantile returns the q-quantile (0..1) of v using linear interpolation.
func quantile(v []float64, q float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := sortedCopy(v)
	return quantileSorted(s, q)
}

func quantileSorted(s []float64, q float64) float64 {
	if len(s) == 0 {
		return 0
	}
	if q <= 0 {
		return s[0]
	}
	if q >= 1 {
		return s[len(s)-1]
	}
	pos := q * float64(len(s)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	frac := pos - float64(lo)
	return s[lo]*(1-frac) + s[hi]*frac
}

func median(v []float64) float64 { return quantile(v, 0.5) }

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	t := 0.0
	for _, x := range v {
		t += x
	}
	return t / float64(len(v))
}

func stddev(v []float64) float64 {
	if len(v) < 2 {
		return 0
	}
	m := mean(v)
	t := 0.0
	for _, x := range v {
		t += (x - m) * (x - m)
	}
	return math.Sqrt(t / float64(len(v)))
}

// mad is the median absolute deviation from the median.
func mad(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	m := median(v)
	d := make([]float64, len(v))
	for i, x := range v {
		d[i] = math.Abs(x - m)
	}
	return median(d)
}

// bowleySkew is the quartile skewness (Q1+Q3-2·Q2)/(Q3-Q1), in [-1, 1];
// 0 when the quartiles coincide.
func bowleySkew(v []float64) float64 {
	if len(v) < 3 {
		return 0
	}
	s := sortedCopy(v)
	q1, q2, q3 := quantileSorted(s, 0.25), quantileSorted(s, 0.5), quantileSorted(s, 0.75)
	if q3-q1 < 1e-9 || q2 == q1 || q2 == q3 {
		return 0
	}
	return (q1 + q3 - 2*q2) / (q3 - q1)
}

func clamp01(x float64) float64 {
	if math.IsNaN(x) {
		return 0
	}
	return math.Max(0, math.Min(1, x))
}

func diffs(ts []float64) []float64 {
	if len(ts) < 2 {
		return nil
	}
	d := make([]float64, 0, len(ts)-1)
	for i := 1; i < len(ts); i++ {
		d = append(d, ts[i]-ts[i-1])
	}
	return d
}

func mode(v []float64, bucket float64) float64 {
	if len(v) == 0 {
		return 0
	}
	counts := map[int64]int{}
	best, bestN := int64(0), 0
	for _, x := range v {
		k := int64(math.Floor(x / bucket))
		counts[k]++
		if counts[k] > bestN || (counts[k] == bestN && k < best) {
			best, bestN = k, counts[k]
		}
	}
	return float64(best) * bucket
}

func sigmoid(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

func round3(v float64) float64 { return math.Round(v*1000) / 1000 }

func formatTS(t float64) string { return strconv.FormatFloat(t, 'f', 6, 64) }

