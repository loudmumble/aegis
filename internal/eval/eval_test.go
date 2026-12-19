package eval

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
)

var (
	dsOnce sync.Once
	dsRoot string
	dsErr  error
)

// testDataset generates a small dataset once per test binary.
func testDataset(t *testing.T) *dataset.Dataset {
	t.Helper()
	dsOnce.Do(func() {
		dsRoot, dsErr = os.MkdirTemp("", "aegis-eval-test")
		if dsErr == nil {
			_, dsErr = dataset.Generate(dsRoot, dataset.GenOptions{Seed: 21, PerClass: 2})
		}
	})
	if dsErr != nil {
		t.Fatal(dsErr)
	}
	ds, err := dataset.Open(dsRoot)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func TestMain(m *testing.M) {
	code := m.Run()
	if dsRoot != "" {
		os.RemoveAll(dsRoot)
	}
	os.Exit(code)
}

func TestAegisPassesGatesOnHeldOutSplit(t *testing.T) {
	ds := testDataset(t)
	m, err := Run(ds, Options{Split: "test", Detect: config.DefaultDetectConfig()})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range m.Results {
		if r.Error != "" {
			t.Errorf("%s: %s", r.ID, r.Error)
		}
	}
	legacy, err := Run(ds, Options{Split: "test", Engine: EngineLegacy, Detect: config.DefaultDetectConfig(), Cadence: config.DefaultConfig().Cadence})
	if err != nil {
		t.Fatal(err)
	}
	gs := Gates(m, legacy, DefaultThresholds())
	if !AllPass(gs) {
		t.Errorf("gates failed on the synthetic test split:\n%s\n%s", FormatGates(gs), m.Table())
	}
	if m.HumanAsAgentRate != 0 {
		t.Errorf("humans labeled as agents: %v", m.HumanAsAgentRate)
	}
	// The legacy engine is what Phase 1 set out to fix: it must look worse.
	if !(legacy.BenignFalseAlertsPerHostWeek > m.BenignFalseAlertsPerHostWeek) {
		t.Errorf("legacy benign FA %.3f vs new %.3f", legacy.BenignFalseAlertsPerHostWeek, m.BenignFalseAlertsPerHostWeek)
	}
	if !strings.Contains(m.Table(), "Headline metrics") {
		t.Error("table missing headline")
	}
}

func TestZeekMode(t *testing.T) {
	ds := testDataset(t)
	m, err := Run(ds, Options{Split: "test", Mode: "zeek", Detect: config.DefaultDetectConfig()})
	if err != nil {
		t.Fatal(err)
	}
	if m.AgentRecall < 0.9 || m.BenignFalseAlertsPerHostWeek > 1 || m.ScannerAsAgentRate > 0.1 {
		t.Errorf("zeek mode metrics:\n%s", m.Table())
	}
}

// TestUntunedIsWorse checks that the site inventory and allowlist matter:
// without them the same traffic raises more false alerts. This guards
// against an eval that cannot tell configurations apart.
func TestUntunedIsWorse(t *testing.T) {
	ds := testDataset(t)
	tuned, _ := Run(ds, Options{Split: "test", Detect: config.DefaultDetectConfig()})
	untuned, err := Run(ds, Options{Split: "test", Detect: config.DefaultDetectConfig(), Untuned: true})
	if err != nil {
		t.Fatal(err)
	}
	if untuned.BenignFalseAlertsPerHostWeek <= tuned.BenignFalseAlertsPerHostWeek {
		t.Errorf("untuned FA %.3f should exceed tuned %.3f", untuned.BenignFalseAlertsPerHostWeek, tuned.BenignFalseAlertsPerHostWeek)
	}
}

// TestDisabledDetectorsFailGates is the negative control: with detectors
// off, recall gates must fail.
func TestDisabledDetectorsFailGates(t *testing.T) {
	ds := testDataset(t)
	det := config.DefaultDetectConfig()
	det.Operator.Enabled = false
	det.Egress.Enabled = false
	m, err := Run(ds, Options{Split: "test", Detect: det})
	if err != nil {
		t.Fatal(err)
	}
	if m.AgentRecall != 0 || AllPass(Gates(m, nil, DefaultThresholds())) {
		t.Errorf("gates should fail with detectors disabled:\n%s", FormatGates(Gates(m, nil, DefaultThresholds())))
	}
}

func TestOptionsValidation(t *testing.T) {
	ds := testDataset(t)
	for _, o := range []Options{{Mode: "netflow"}, {Engine: "rita"}, {Engine: EngineLegacy, Mode: "zeek"}, {Split: "nope"}} {
		if _, err := Run(ds, o); err == nil {
			t.Errorf("options %+v should fail", o)
		}
	}
}

func TestBaselinesAndRegressions(t *testing.T) {
	m := &Metrics{AgentRecall: 0.95, BeaconRecall: 1, EgressRecall: 1, CorrelationRecall: 1, EgressPrecisionKnown: 1,
		BenignFalseAlertsPerHostWeek: 0.2, ScannerAsAgentRate: 0, HumanAsAgentRate: math.NaN()}
	p := filepath.Join(t.TempDir(), "b.json")
	if err := WriteBaseline(p, m.Snapshot()); err != nil {
		t.Fatal(err)
	}
	b, err := ReadBaseline(p)
	if err != nil || b.Metrics["agent_intrusion_recall"] != 0.95 || b.Metrics["human_as_agent_rate"] != -1 {
		t.Fatalf("baseline round trip: %+v %v", b, err)
	}
	if r := Regressions(m, b, 0.01); len(r) != 0 {
		t.Errorf("no change should mean no regressions: %v", r)
	}
	worse := *m
	worse.AgentRecall = 0.80
	worse.BenignFalseAlertsPerHostWeek = 0.9
	r := Regressions(&worse, b, 0.01)
	if len(r) != 2 {
		t.Errorf("expected 2 regressions, got %v", r)
	}
	if r := Regressions(&worse, b, 1.0); len(r) != 0 {
		t.Errorf("tolerance ignored: %v", r)
	}
	better := *m
	better.AgentRecall = 1
	if r := Regressions(&better, b, 0); len(r) != 0 {
		t.Errorf("improvement flagged: %v", r)
	}
	if _, err := ReadBaseline(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Error("missing baseline should fail")
	}
	lm := LegacyMetricsFromBaseline(Baseline{Metrics: map[string]float64{"beacon_recall": -1}})
	if !math.IsNaN(lm.BeaconRecall) {
		t.Error("-1 should read back as not measurable")
	}
}

func TestGatesBoundaries(t *testing.T) {
	th := DefaultThresholds()
	m := &Metrics{AgentRecall: 0.90, BenignFalseAlertsPerHostWeek: 1.0, EgressPrecisionKnown: 0.99, ScannerAsAgentRate: 0.10, BeaconRecall: 0.5}
	if !AllPass(Gates(m, &Metrics{BeaconRecall: 0.5}, th)) {
		t.Errorf("values exactly at the bars should pass:\n%s", FormatGates(Gates(m, &Metrics{BeaconRecall: 0.5}, th)))
	}
	m.AgentRecall = 0.89
	if AllPass(Gates(m, &Metrics{BeaconRecall: 0.5}, th)) {
		t.Error("recall below the bar should fail")
	}
	m.AgentRecall = math.NaN()
	if AllPass(Gates(m, &Metrics{BeaconRecall: 0.5}, th)) {
		t.Error("unmeasurable recall should fail")
	}
	m.AgentRecall = 1
	if AllPass(Gates(m, nil, th)) {
		t.Error("without a legacy baseline the beacon gate cannot pass")
	}
	if AllPass(Gates(m, &Metrics{BeaconRecall: 0.6}, th)) {
		t.Error("beacon recall below legacy should fail")
	}
}

func TestCalibrate(t *testing.T) {
	ds := testDataset(t)
	cal, report, err := Calibrate(ds, "train", "pcap", config.DefaultDetectConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(cal.Params) == 0 || !strings.Contains(report, "operator_behavior") {
		t.Errorf("calibration = %+v\n%s", cal, report)
	}
	for k, p := range cal.Params {
		if p.A < 0 {
			t.Errorf("%s: negative slope", k)
		}
	}
}

// TestMetricsJSON: not-applicable rates (NaN) must encode as null, not
// make the whole JSON summary fail.
func TestMetricsJSON(t *testing.T) {
	ds := testDataset(t)
	m, err := Run(ds, Options{Split: "test", Detect: config.DefaultDetectConfig()})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]interface{}
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	cls := back["classes"].(map[string]interface{})["benign_voip"].(map[string]interface{})
	if v, ok := cls["recall"]; !ok || v != nil {
		t.Errorf("benign class recall = %v, want null", v)
	}
	if back["agent_intrusion_recall"].(float64) < 0.9 {
		t.Errorf("agent recall lost in JSON: %v", back["agent_intrusion_recall"])
	}
	if _, ok := back["detectors"].(map[string]interface{})["beacon"].(map[string]interface{})["precision"]; !ok {
		t.Error("detector precision missing")
	}
}
