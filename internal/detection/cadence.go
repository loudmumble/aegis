// Package detection provides cadence analysis, rule evaluation, and threat analysis.
package detection

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"gopkg.in/yaml.v3"
)

// CadenceClassification represents the result of cadence analysis.
type CadenceClassification string

const (
	ClassificationAgent   CadenceClassification = "agent"
	ClassificationHuman   CadenceClassification = "human"
	ClassificationMixed   CadenceClassification = "mixed"
	ClassificationUnknown CadenceClassification = "unknown"
)

// ModelProfile is a timing profile: mean and standard deviation of the
// inter-arrival time (ms) of server→client data packets.
type ModelProfile struct {
	MeanMs float64 `json:"mean_ms" yaml:"mean_ms"`
	StdMs  float64 `json:"std_ms" yaml:"std_ms"`
}

// KnownModelProfiles are the built-in LLM streaming profiles.
//
// These values are illustrative placeholders, NOT measurements: they have not
// been calibrated against captured traffic, and real inter-packet timing also
// depends on network path, TLS record batching and server-side buffering.
// Treat matches as "consistent with" a profile, not as model identification.
// Calibrated profiles can be supplied via cadence.itt_profiles_dir.
var KnownModelProfiles = map[string]ModelProfile{
	"gpt-4o":            {32.0, 8.0},
	"gpt-4o-mini":       {25.0, 6.0},
	"claude-3.5-sonnet": {38.0, 7.0},
	"claude-opus-4-6":   {42.0, 9.0},
	"llama-3-70b":       {55.0, 12.0},
	"llama-4-scout":     {48.0, 10.0},
	"qwen-72b":          {50.0, 11.0},
	"deepseek-v3":       {40.0, 8.0},
	"ollama-local":      {45.0, 15.0},
}

// KnownC2Profiles are the built-in C2 beacon profiles (same caveats as above).
var KnownC2Profiles = map[string]ModelProfile{
	"voidlink-aggressive":   {4096.0, 819.0},
	"voidlink-paranoid":     {1024.0, 307.0},
	"cobalt-strike-default": {60000.0, 12000.0},
	"cobalt-strike-fast":    {5000.0, 1000.0},
	"generic-beacon-1s":     {1000.0, 200.0},
	"generic-beacon-5s":     {5000.0, 1000.0},
	"generic-beacon-30s":    {30000.0, 6000.0},
}

// FingerprintMatchThreshold is the minimum confidence for a profile to count
// as a match (BestModelMatch / BestC2Match).
const FingerprintMatchThreshold = 0.5

// ModelFingerprint represents a fingerprint match against a known profile.
type ModelFingerprint struct {
	ModelName       string  `json:"model_name"`
	Kind            string  `json:"kind"` // "llm" or "c2"
	Confidence      float64 `json:"confidence"`
	MeanIATMs       float64 `json:"mean_iat_ms"`
	ProfileDistance float64 `json:"profile_distance"`
}

// CadenceResult holds the result of cadence analysis on a single flow.
type CadenceResult struct {
	FlowKeyStr          string                `json:"flow"`
	Series              string                `json:"series"` // which packets were timed
	Classification      CadenceClassification `json:"classification"`
	Confidence          float64               `json:"confidence"`
	MeanIATMs           float64               `json:"mean_iat_ms"`
	StdIATMs            float64               `json:"std_iat_ms"`
	CV                  float64               `json:"cv"`
	RegularityScore     float64               `json:"regularity_score"`
	AutocorrelationPeak float64               `json:"autocorrelation_peak"`
	ModelFingerprints   []ModelFingerprint    `json:"model_fingerprints,omitempty"`
	BestModelMatch      string                `json:"best_model_match"`
	BestC2Match         string                `json:"best_c2_match"`
	TransitionDetected  bool                  `json:"transition_detected"`
	TransitionIndex     int                   `json:"transition_index"`
	PacketCount         int                   `json:"packet_count"`
	TimedPackets        int                   `json:"timed_packets"`
	DurationSeconds     float64               `json:"duration_seconds"`
	Evidence            []string              `json:"evidence"`
}

// ToDict serializes for JSON export.
func (r *CadenceResult) ToDict() map[string]interface{} {
	return map[string]interface{}{
		"flow":                 r.FlowKeyStr,
		"series":               r.Series,
		"classification":       string(r.Classification),
		"confidence":           round(r.Confidence, 3),
		"mean_iat_ms":          round(r.MeanIATMs, 2),
		"std_iat_ms":           round(r.StdIATMs, 2),
		"cv":                   round(r.CV, 3),
		"regularity_score":     round(r.RegularityScore, 3),
		"autocorrelation_peak": round(r.AutocorrelationPeak, 3),
		"best_model_match":     r.BestModelMatch,
		"best_c2_match":        r.BestC2Match,
		"transition_detected":  r.TransitionDetected,
		"transition_index":     r.TransitionIndex,
		"packet_count":         r.PacketCount,
		"timed_packets":        r.TimedPackets,
		"duration_seconds":     round(r.DurationSeconds, 2),
		"evidence":             r.Evidence,
	}
}

func round(v float64, places int) float64 {
	if math.IsInf(v, 0) || math.IsNaN(v) {
		return v
	}
	p := math.Pow(10, float64(places))
	return math.Round(v*p) / p
}

// CadenceAnalyzer analyzes network flow timing to detect LLM-driven traffic.
type CadenceAnalyzer struct {
	Config     config.CadenceConfig
	LLMProfile map[string]ModelProfile
	C2Profile  map[string]ModelProfile
}

// NewCadenceAnalyzer creates a CadenceAnalyzer using the built-in profiles.
func NewCadenceAnalyzer(cfg config.CadenceConfig) *CadenceAnalyzer {
	a := &CadenceAnalyzer{Config: cfg, LLMProfile: map[string]ModelProfile{}, C2Profile: map[string]ModelProfile{}}
	for k, v := range KnownModelProfiles {
		a.LLMProfile[k] = v
	}
	for k, v := range KnownC2Profiles {
		a.C2Profile[k] = v
	}
	return a
}

// profileFile is the on-disk format for custom ITT profiles.
type profileFile struct {
	LLM map[string]ModelProfile `json:"llm" yaml:"llm"`
	C2  map[string]ModelProfile `json:"c2" yaml:"c2"`
}

// LoadProfiles merges custom profiles from *.yaml/*.yml/*.json files in dir.
// A missing directory is not an error. Returns the number of profiles loaded.
// Custom profiles override built-ins with the same name.
func (a *CadenceAnalyzer) LoadProfiles(dir string) (int, error) {
	if dir == "" {
		return 0, nil
	}
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return 0, nil
	}
	files, err := globConfigFiles(dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return n, err
		}
		var pf profileFile
		if err := yaml.Unmarshal(data, &pf); err != nil {
			return n, fmt.Errorf("%s: %w", path, err)
		}
		for name, p := range pf.LLM {
			if p.MeanMs <= 0 || p.StdMs <= 0 {
				return n, fmt.Errorf("%s: profile %q needs positive mean_ms and std_ms", path, name)
			}
			a.LLMProfile[name] = p
			n++
		}
		for name, p := range pf.C2 {
			if p.MeanMs <= 0 || p.StdMs <= 0 {
				return n, fmt.Errorf("%s: profile %q needs positive mean_ms and std_ms", path, name)
			}
			a.C2Profile[name] = p
			n++
		}
	}
	return n, nil
}

func globConfigFiles(dir string) ([]string, error) {
	var out []string
	for _, pat := range []string{"*.yaml", "*.yml", "*.json"} {
		m, err := filepath.Glob(filepath.Join(dir, pat))
		if err != nil {
			return nil, err
		}
		out = append(out, m...)
	}
	sort.Strings(out)
	return out, nil
}

// timedSeries picks the packets whose timing is analyzed: server→client
// packets that carry payload (response/token delivery). If there are too few,
// fall back to payload packets in both directions.
func (a *CadenceAnalyzer) timedSeries(flow *capture.NetworkFlow) ([]capture.Packet, string) {
	min := a.Config.MinPacketsForAnalysis
	if rev := flow.ReverseDataPackets(); len(rev) >= min {
		return rev, "server→client data packets"
	}
	if all := flow.DataPackets(); len(all) >= min {
		return all, "data packets (both directions)"
	}
	return nil, ""
}

// AnalyzeFlow analyzes a single flow. It returns nil when the flow has fewer
// than MinPacketsForAnalysis payload-carrying packets.
func (a *CadenceAnalyzer) AnalyzeFlow(flow *capture.NetworkFlow) *CadenceResult {
	pkts, series := a.timedSeries(flow)
	if pkts == nil {
		return nil
	}
	iats := capture.IATs(pkts)

	meanIAT := mean(iats)
	stdIAT := stddev(iats)
	cv := math.Inf(1)
	if meanIAT > 0 {
		cv = stdIAT / meanIAT
	}

	regularity := computeRegularity(iats, a.Config.IATBucketMs)
	periodicity := computePeriodicity(pkts)
	fingerprints := a.fingerprint(meanIAT, stdIAT)
	transitionIdx := a.detectTransition(iats)

	res := &CadenceResult{
		FlowKeyStr:          flow.Label(),
		Series:              series,
		MeanIATMs:           meanIAT,
		StdIATMs:            stdIAT,
		CV:                  cv,
		RegularityScore:     regularity,
		AutocorrelationPeak: periodicity,
		ModelFingerprints:   fingerprints,
		TransitionDetected:  transitionIdx >= 0,
		TransitionIndex:     transitionIdx,
		PacketCount:         flow.PacketCount(),
		TimedPackets:        len(pkts),
		DurationSeconds:     flow.Duration(),
	}
	for _, fp := range fingerprints {
		if fp.Confidence < FingerprintMatchThreshold {
			continue
		}
		if fp.Kind == "llm" && res.BestModelMatch == "" {
			res.BestModelMatch = fp.ModelName
		}
		if fp.Kind == "c2" && res.BestC2Match == "" {
			res.BestC2Match = fp.ModelName
		}
	}

	res.Classification, res.Confidence, res.Evidence = a.classify(res, iats)
	res.Evidence = append([]string{fmt.Sprintf("Timed %d %s", len(pkts), series)}, res.Evidence...)
	return res
}

// AnalyzeFlows analyzes multiple flows, skipping those with too few packets.
func (a *CadenceAnalyzer) AnalyzeFlows(flows []*capture.NetworkFlow) []*CadenceResult {
	var results []*CadenceResult
	for _, flow := range flows {
		if result := a.AnalyzeFlow(flow); result != nil {
			results = append(results, result)
		}
	}
	return results
}

func mean(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range data {
		sum += v
	}
	return sum / float64(len(data))
}

func stddev(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	m := mean(data)
	sum := 0.0
	for _, v := range data {
		d := v - m
		sum += d * d
	}
	return math.Sqrt(sum / float64(len(data)))
}

func median(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	s := append([]float64(nil), data...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// computeRegularity returns 1 - normalized Shannon entropy of the IAT
// histogram. Bucket width is max(bucketMs, 10% of the median IAT), so the
// score reflects relative timing spread at any time scale; entropy is
// normalized by log2(N), the entropy if every IAT fell in its own bucket.
// 1.0 = all IATs in one bucket (perfectly regular); values near 0 = spread out.
func computeRegularity(iats []float64, bucketMs float64) float64 {
	if len(iats) < 5 {
		return 0.0
	}
	width := math.Max(bucketMs, 0.10*median(iats))
	if width <= 0 {
		width = 1.0
	}
	counts := map[int64]int{}
	for _, v := range iats {
		counts[int64(math.Floor(v/width))]++
	}
	n := float64(len(iats))
	entropy := 0.0
	for _, c := range counts {
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	reg := 1.0 - entropy/math.Log2(n)
	return math.Max(0, math.Min(1, reg))
}

// computePeriodicity measures how periodic packet arrivals are. Arrivals are
// binned into an activity signal with bin width = median IAT / 4, and the
// peak autocorrelation of that signal is taken over lags covering 0.5–1.5
// median periods. Periodic sources (token streams, beacons) score high;
// Poisson-like (human/bursty) arrivals score near 0.
func computePeriodicity(pkts []capture.Packet) float64 {
	if len(pkts) < 11 {
		return 0.0
	}
	iats := capture.IATs(pkts)
	med := median(iats) / 1000 // seconds
	if med <= 0 {
		return 0.0
	}
	bin := med / 4
	span := pkts[len(pkts)-1].Timestamp - pkts[0].Timestamp
	nBins := int(span/bin) + 1
	const maxBins = 200000
	if nBins > maxBins { // very long, sparse flows: cap work
		bin = span / maxBins
		nBins = maxBins + 1
	}
	signal := make([]float64, nBins)
	for _, p := range pkts {
		idx := int((p.Timestamp - pkts[0].Timestamp) / bin)
		if idx >= nBins {
			idx = nBins - 1
		}
		signal[idx]++
	}
	m := mean(signal)
	norm := 0.0
	for i := range signal {
		signal[i] -= m
		norm += signal[i] * signal[i]
	}
	if norm < 1e-12 {
		return 0.0
	}
	period := med / bin
	lo := int(math.Max(1, math.Floor(period*0.5)))
	hi := int(math.Ceil(period * 1.5))
	if hi >= nBins {
		hi = nBins - 1
	}
	best := 0.0
	for lag := lo; lag <= hi; lag++ {
		c := 0.0
		for i := 0; i+lag < nBins; i++ {
			c += signal[i] * signal[i+lag]
		}
		c /= norm
		if c > best {
			best = c
		}
	}
	return math.Min(1, best)
}

func profileConfidence(meanIAT, stdIAT float64, p ModelProfile) (float64, float64) {
	scale := math.Max(p.StdMs, 1.0)
	meanDist := math.Abs(meanIAT-p.MeanMs) / scale
	stdDist := math.Abs(stdIAT-p.StdMs) / scale
	distance := math.Sqrt(meanDist*meanDist + stdDist*stdDist)
	return math.Exp(-distance * distance / 4.0), distance
}

func (a *CadenceAnalyzer) fingerprint(meanIAT, stdIAT float64) []ModelFingerprint {
	var fps []ModelFingerprint
	add := func(profiles map[string]ModelProfile, kind, prefix string) {
		for name, p := range profiles {
			conf, dist := profileConfidence(meanIAT, stdIAT, p)
			if conf > 0.1 {
				fps = append(fps, ModelFingerprint{ModelName: prefix + name, Kind: kind, Confidence: conf, MeanIATMs: meanIAT, ProfileDistance: dist})
			}
		}
	}
	add(a.LLMProfile, "llm", "")
	add(a.C2Profile, "c2", "c2:")
	sort.Slice(fps, func(i, j int) bool {
		if fps[i].Confidence != fps[j].Confidence {
			return fps[i].Confidence > fps[j].Confidence
		}
		return fps[i].ModelName < fps[j].ModelName
	})
	if len(fps) > 5 {
		fps = fps[:5]
	}
	return fps
}

// detectTransition finds a switch from irregular timing (a window with CV > 0.5)
// to regular timing (a window with CV < 0.2 within one window length after it,
// and the following 5 windows averaging CV < 0.25) using a sliding window of
// ITTWindowSize IATs. Returns the index (in the timed packet series) where the
// regular segment begins, or -1.
func (a *CadenceAnalyzer) detectTransition(iats []float64) int {
	window := a.Config.ITTWindowSize
	if len(iats) < window*2 {
		return -1
	}
	cvs := make([]float64, 0, len(iats)-window+1)
	for i := 0; i <= len(iats)-window; i++ {
		w := iats[i : i+window]
		m := mean(w)
		cv := math.Inf(1)
		if m > 0 {
			cv = stddev(w) / m
		}
		cvs = append(cvs, cv)
	}
	for i := 1; i < len(cvs); i++ {
		if cvs[i] >= 0.2 {
			continue
		}
		// Require an irregular window (CV > 0.5) shortly before this one.
		irregularBefore := false
		for j := i - 1; j >= 0 && j >= i-window; j-- {
			if cvs[j] > 0.5 {
				irregularBefore = true
				break
			}
		}
		if irregularBefore {
			remaining := cvs[i:]
			if len(remaining) >= 5 && mean(remaining[:5]) < 0.25 {
				// cvs[i] covers iats[i : i+window]; the regular segment starts at
				// IAT i, i.e. timed packet i (IAT i spans packets i..i+1).
				return i
			}
		}
	}
	return -1
}

func (a *CadenceAnalyzer) classify(r *CadenceResult, iats []float64) (CadenceClassification, float64, []string) {
	var evidence []string

	// A detected human→agent transition decides the classification: whole-flow
	// statistics of a two-phase session are dominated by the human phase.
	if r.TransitionDetected {
		after := iats[r.TransitionIndex:]
		before := iats[:r.TransitionIndex]
		cvAfter := stddev(after) / math.Max(mean(after), 1e-9)
		cvBefore := stddev(before) / math.Max(mean(before), 1e-9)
		evidence = append(evidence,
			fmt.Sprintf("Human→agent transition at timed packet %d of %d", r.TransitionIndex, len(iats)+1),
			fmt.Sprintf("Before: mean %.1fms, CV %.3f; after: mean %.1fms, CV %.3f", mean(before), cvBefore, mean(after), cvAfter))
		conf := 0.6
		if cvAfter < a.Config.HumanJitterThreshold {
			conf += 0.2
		}
		if cvBefore > 0.8 {
			conf += 0.1
		}
		return ClassificationMixed, math.Min(conf, 0.95), evidence
	}

	agent, human := 0.0, 0.0
	cv := r.CV

	// Feature 1: coefficient of variation (human_jitter_threshold)
	switch {
	case cv < a.Config.HumanJitterThreshold:
		agent += 0.3
		evidence = append(evidence, fmt.Sprintf("Very low CV (%.3f < %.2f) — suspiciously regular timing", cv, a.Config.HumanJitterThreshold))
	case cv < 2*a.Config.HumanJitterThreshold:
		agent += 0.15
		evidence = append(evidence, fmt.Sprintf("Low CV (%.3f) — moderately regular", cv))
	case cv > 0.8:
		human += 0.25
		evidence = append(evidence, fmt.Sprintf("High CV (%.3f) — natural timing variance", cv))
	default:
		evidence = append(evidence, fmt.Sprintf("Moderate CV (%.3f)", cv))
	}

	// Feature 2: histogram regularity (agent_regularity_threshold)
	switch {
	case r.RegularityScore >= a.Config.AgentRegularityThreshold:
		agent += 0.25
		evidence = append(evidence, fmt.Sprintf("High regularity (%.3f ≥ %.2f)", r.RegularityScore, a.Config.AgentRegularityThreshold))
	case r.RegularityScore < 0.3:
		human += 0.2
		evidence = append(evidence, fmt.Sprintf("Low regularity (%.3f) — widely spread timing", r.RegularityScore))
	}

	// Feature 3: arrival periodicity
	switch {
	case r.AutocorrelationPeak > 0.5:
		agent += 0.2
		evidence = append(evidence, fmt.Sprintf("Periodic arrivals (autocorrelation %.3f)", r.AutocorrelationPeak))
	case r.AutocorrelationPeak < 0.15:
		human += 0.15
		evidence = append(evidence, fmt.Sprintf("Aperiodic arrivals (autocorrelation %.3f)", r.AutocorrelationPeak))
	}

	// Feature 4: profile match (LLM or C2)
	if len(r.ModelFingerprints) > 0 && r.ModelFingerprints[0].Confidence > FingerprintMatchThreshold {
		agent += 0.2
		evidence = append(evidence, fmt.Sprintf("Timing consistent with profile %s (%.0f%% similarity; profiles are uncalibrated)", r.ModelFingerprints[0].ModelName, r.ModelFingerprints[0].Confidence*100))
	}

	// Feature 5: LLM streaming range (15–80ms per token)
	if r.MeanIATMs > 15.0 && r.MeanIATMs < 80.0 && r.StdIATMs < 20.0 {
		agent += 0.15
		evidence = append(evidence, fmt.Sprintf("IAT in LLM streaming range (%.1fms ± %.1fms)", r.MeanIATMs, r.StdIATMs))
	}

	// Feature 6: C2 beaconing range
	if r.MeanIATMs > 500.0 && r.MeanIATMs < 10000.0 && cv < 0.35 {
		agent += 0.20
		evidence = append(evidence, fmt.Sprintf("IAT in C2 beaconing range (%.0fms ± %.0fms, CV=%.3f)", r.MeanIATMs, r.StdIATMs, cv))
	}

	// Feature 7: long pauses
	longPauses := 0
	for _, iat := range iats {
		if iat > 5000 {
			longPauses++
		}
	}
	if longPauses > 3 && cv > 0.35 {
		human += 0.2
		evidence = append(evidence, fmt.Sprintf("%d irregular long pauses (>5s) — human think time", longPauses))
	} else if longPauses == 0 && len(iats) > 50 {
		agent += 0.1
		evidence = append(evidence, "No long pauses in sustained session — agent-like")
	}

	total := agent + human
	if total < 0.1 {
		return ClassificationUnknown, 0.0, evidence
	}
	if agent > human {
		return ClassificationAgent, math.Min(agent/total, 0.95), evidence
	}
	return ClassificationHuman, math.Min(human/total, 0.95), evidence
}
