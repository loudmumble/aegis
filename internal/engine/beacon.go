package engine

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// PairConn is one connection of a source→destination pair, as kept for
// beacon scoring (in memory or in the store).
type PairConn struct {
	Src   string  `json:"src"`
	Dst   string  `json:"dst"` // FQDN when known, else the IP
	DstIP string  `json:"dst_ip"`
	Port  int     `json:"port"`
	Proto string  `json:"proto"`
	TS    float64 `json:"ts"`
	Bytes int64   `json:"bytes"` // originator payload bytes
}

// BeaconScore holds the components of a beacon score. All scores are 0–1,
// higher meaning more beacon-like.
type BeaconScore struct {
	Score          float64
	TSScore        float64
	DSScore        float64
	TSSkew         float64
	TSMADM         float64
	Coverage       float64
	DSSkew         float64
	DSMADM         float64
	Smallness      float64
	Count          int
	MedianInterval float64
	MedianBytes    float64
}

// ScoreBeacon scores a series of event times (seconds) and sizes (bytes)
// the way RITA scores a pair, with two changes: interval spread is measured
// relative to the interval (so slow beacons with proportional jitter still
// score), and "connection count" is replaced by coverage: the share of
// time buckets across the pair's span that saw any activity.
func ScoreBeacon(ts, sizes []float64) BeaconScore {
	bs := BeaconScore{Count: len(ts)}
	if len(ts) < 4 {
		return bs
	}
	t := sortedCopy(ts)
	iv := diffs(t)
	med := median(iv)
	bs.MedianInterval = med
	bs.TSSkew = 1 - math.Abs(bowleySkew(iv))
	if med > 0 {
		bs.TSMADM = clamp01(1 - mad(iv)/(0.5*med))
	}
	span := t[len(t)-1] - t[0]
	if span > 0 && med > 0 {
		bucket := math.Max(2*med, span/200)
		n := int(math.Ceil(span/bucket)) + 1
		seen := make([]bool, n)
		for _, x := range t {
			idx := int((x - t[0]) / bucket)
			if idx >= n {
				idx = n - 1
			}
			seen[idx] = true
		}
		hit := 0
		for _, s := range seen {
			if s {
				hit++
			}
		}
		bs.Coverage = float64(hit) / float64(n)
	}
	bs.TSScore = (bs.TSSkew + bs.TSMADM + bs.Coverage) / 3

	if len(sizes) > 0 {
		bs.MedianBytes = median(sizes)
		bs.DSSkew = 1 - math.Abs(bowleySkew(sizes))
		bs.DSMADM = clamp01(1 - mad(sizes)/math.Max(32, 0.25*bs.MedianBytes))
		bs.Smallness = clamp01(1 - mode(sizes, 1)/65535)
		bs.DSScore = (bs.DSSkew + bs.DSMADM + bs.Smallness) / 3
		bs.Score = (bs.TSScore + bs.DSScore) / 2
	} else {
		bs.Score = bs.TSScore
	}
	return bs
}

func (bs BeaconScore) metrics() map[string]float64 {
	return map[string]float64{
		"beacon_score": round3(bs.Score), "ts_score": round3(bs.TSScore), "ds_score": round3(bs.DSScore),
		"ts_skew_score": round3(bs.TSSkew), "ts_madm_score": round3(bs.TSMADM), "coverage": round3(bs.Coverage),
		"ds_skew_score": round3(bs.DSSkew), "ds_madm_score": round3(bs.DSMADM), "connections": float64(bs.Count),
		"median_interval_s": round3(bs.MedianInterval), "median_bytes": round3(bs.MedianBytes),
	}
}

// pairKey groups connections by source and destination label.
func pairKey(src, dst string) string { return src + "\x00" + dst }

// groupPairs groups PairConns by source and destination.
func groupPairs(conns []PairConn) map[string][]PairConn {
	out := map[string][]PairConn{}
	for _, c := range conns {
		k := pairKey(c.Src, c.Dst)
		out[k] = append(out[k], c)
	}
	return out
}

// dedupPairConns removes duplicates (same start time), which happen when
// stored history overlaps the current input or a live connection is seen
// again in a later interval. The later record wins (it is more complete).
func dedupPairConns(in []PairConn) []PairConn {
	sort.SliceStable(in, func(i, j int) bool { return in[i].TS < in[j].TS })
	out := in[:0]
	for _, c := range in {
		if n := len(out); n > 0 && math.Abs(out[n-1].TS-c.TS) < 1e-6 {
			out[n-1] = c
			continue
		}
		out = append(out, c)
	}
	return out
}

func describeInterval(s float64) string {
	switch {
	case s >= 3600:
		return fmt.Sprintf("%.1fh", s/3600)
	case s >= 60:
		return fmt.Sprintf("%.1fm", s/60)
	default:
		return fmt.Sprintf("%.1fs", s)
	}
}

func joinNonEmpty(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ", ")
}
