package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/dataset"
)

const ritaHeader = "Severity,Source IP,Destination IP,FQDN,Beacon Score\n"

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

const noticeHeader = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.resp_h\tnote\tmsg\tsrc\tdst\n#types\ttime\tstring\taddr\taddr\tenum\tstring\taddr\taddr\n"

// TestBenchWithFakeToolOutput writes RITA and Zeek output with known content
// beside the scenarios and checks that the comparison scores it as intended.
func TestBenchWithFakeToolOutput(t *testing.T) {
	ds := testDataset(t)
	scens, err := ds.Scenarios("test")
	if err != nil {
		t.Fatal(err)
	}
	skipped := ""
	for _, s := range scens {
		ritaCSV := ritaHeader
		notice := noticeHeader
		host := s.Labels.Hosts[0]
		if len(s.Labels.Expect) > 0 {
			host = s.Labels.Expect[0].Host
		}
		switch s.Labels.Class {
		case "beacon_http":
			ritaCSV += "High," + host + ",::,c2.example,0.99\n"
		case "beacon_session":
			ritaCSV += "Medium," + host + ",198.51.100.9,,0.80\n"
		case "benign_telemetry":
			ritaCSV += "High," + host + ",::,telemetry.example,0.99\nLow," + host + ",::,other.example,0.4\n"
		case "scanner_web":
			notice += "1\tC1\t" + host + "\t10.20.0.10\tHTTP::SQL_Injection_Attacker\tsqli\t" + host + "\t-\n"
		case "benign_browsing":
			notice += "1\t-\t-\t-\tCaptureLoss::Too_Little_Traffic\tlow\t-\t-\n"
		}
		writeFile(t, filepath.Join(s.Dir, "bench-rita", "rita.csv"), ritaCSV)
		if skipped == "" && s.Labels.Category == dataset.CatBenign {
			skipped = s.Labels.ID // no stock Zeek run for this one
			continue
		}
		writeFile(t, filepath.Join(s.Dir, "bench-stock", "notice.log"), notice)
	}
	res, err := Bench(ds, BenchOptions{
		Options:  Options{Split: "test", Mode: "zeek", Detect: config.DefaultDetectConfig()},
		StockDir: "bench-stock", RitaDir: "bench-rita", Legacy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*BenchSystem{}
	for _, s := range res.Systems {
		by[s.Name] = s
		if len(s.Errors) > 0 {
			t.Errorf("%s errors: %v", s.Name, s.Errors)
		}
	}
	a := by["aegis"]
	if a == nil || !a.Available || a.AttackDetect < 0.9 || a.C2Detect < 0.9 || a.BenignAlertsPerHostWeek > 1 {
		t.Errorf("aegis row: %+v\n%s", a, res.Table())
	}
	if u := by["aegis (untuned)"]; u.BenignAlertsPerHostWeek <= a.BenignAlertsPerHostWeek {
		t.Errorf("untuned should alert more on benign traffic: %v vs %v", u.BenignAlertsPerHostWeek, a.BenignAlertsPerHostWeek)
	}
	hi, med := by["rita (high+)"], by["rita (medium+)"]
	if hi.C2Detect != 0.5 || med.C2Detect != 1 {
		t.Errorf("rita c2 detection: high+ %v medium+ %v, want 0.5 and 1", hi.C2Detect, med.C2Detect)
	}
	if hi.AttackDetect != 0 || hi.LLMDetect != 0 || hi.HumanFlagged != 0 {
		t.Errorf("rita flagged classes it had no rows for: %+v", hi)
	}
	if c := hi.Classes["benign_telemetry"]; c == nil || c.Flagged != c.Scenarios || c.Alerts != c.Scenarios {
		t.Errorf("rita benign_telemetry: %+v (Low rows must be ignored)", c)
	}
	if hi.BenignAlertsPerHostWeek <= 0 {
		t.Error("rita benign alerts not counted")
	}
	z := by["zeek notices"]
	if z.ScannerFlagged <= 0 || z.BenignFlagged != 0 || z.AttackDetect != 0 {
		t.Errorf("zeek notices row: %+v (CaptureLoss must be ignored)", z)
	}
	if z.Missing != 1 {
		t.Errorf("zeek notices missing = %d, want 1 (%s)", z.Missing, skipped)
	}
	if l := by["aegis legacy cadence"]; l == nil || !l.Available {
		t.Error("legacy engine not run")
	}
	tab := res.Table()
	for _, want := range []string{"| rita (high+) |", "| zeek notices |", "beacon_http (c2)", "1 scenarios had no input"} {
		if !strings.Contains(tab, want) {
			t.Errorf("table lacks %q:\n%s", want, tab)
		}
	}

	// Without any tool output the external systems are reported as missing.
	res, err = Bench(ds, BenchOptions{Options: Options{Split: "test", Detect: config.DefaultDetectConfig()}, StockDir: "nope", RitaDir: "nope"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range res.Systems {
		if strings.HasPrefix(s.Name, "aegis") != s.Available {
			t.Errorf("%s available = %v", s.Name, s.Available)
		}
	}
	if !strings.Contains(res.Table(), "| zeek notices | no input |") {
		t.Errorf("missing systems not shown:\n%s", res.Table())
	}
}

func TestBenchValidation(t *testing.T) {
	ds := testDataset(t)
	if _, err := Bench(ds, BenchOptions{Options: Options{Mode: "suricata"}}); err == nil {
		t.Error("bad mode accepted")
	}
	if _, err := Bench(ds, BenchOptions{Options: Options{Split: "nosuch"}}); err == nil {
		t.Error("bad split accepted")
	}
	bad := config.DefaultDetectConfig()
	bad.CalibrationFile = "/nonexistent/calibration.json"
	if _, err := Bench(ds, BenchOptions{Options: Options{Split: "test", Detect: bad}}); err == nil {
		t.Error("bad detector config accepted")
	}
}

func TestReadRita(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := readRita(filepath.Join(dir, "none.csv"), 3); ok || err != nil {
		t.Errorf("missing file: ok=%v err=%v", ok, err)
	}
	p := filepath.Join(dir, "r.csv")
	writeFile(t, p, "")
	if a, ok, err := readRita(p, 3); !ok || err != nil || len(a) != 0 {
		t.Errorf("empty file: %v %v %v", a, ok, err)
	}
	writeFile(t, p, "Score,Host\n1,2\n")
	if _, _, err := readRita(p, 3); err == nil {
		t.Error("csv without severity column accepted")
	}
	writeFile(t, p, ritaHeader+"Critical,10.0.0.1,::,a.example,1\nhigh,10.0.0.1,::,a.example,1\nHigh,10.0.0.2,203.0.113.5,,1\nMedium,10.0.0.3,::,b.example,1\nNone,10.0.0.4,::,c.example,0\n,10.0.0.5,::,d,0\n")
	a, ok, err := readRita(p, 3)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if len(a) != 3 {
		t.Fatalf("got %d alerts, want 3 (critical, high deduped by case? no: distinct severity text): %+v", len(a), a)
	}
	if a[2].Host != "10.0.0.2" || a[2].Peer != "203.0.113.5" {
		t.Errorf("destination IP fallback: %+v", a[2])
	}
	if a, _, _ := readRita(p, 2); len(a) != 4 {
		t.Errorf("medium+: got %d alerts, want 4", len(a))
	}
	writeFile(t, p, ritaHeader+"High,\"unterminated\n")
	if _, _, err := readRita(p, 3); err == nil {
		t.Error("broken csv accepted")
	}
}

func TestReadNotices(t *testing.T) {
	dir := t.TempDir()
	if _, ok, _ := readNotices(filepath.Join(dir, "none")); ok {
		t.Error("missing dir counted as a Zeek run")
	}
	if a, ok, err := readNotices(dir); !ok || err != nil || len(a) != 0 {
		t.Errorf("dir without notice.log: %v %v %v", a, ok, err)
	}
	p := filepath.Join(dir, "notice.log")
	writeFile(t, p, `{"note":"SSH::Password_Guessing","src":"10.0.0.9","msg":"x"}`+"\n"+
		`{"note":"Software::Vulnerable_Version","src":"10.0.0.8"}`+"\n"+
		`{"note":"Scan::Port_Scan","id.orig_h":"10.0.0.7","id.resp_h":"10.0.0.1"}`+"\n"+
		`{"note":"SSH::Password_Guessing","src":"10.0.0.9","msg":"y"}`+"\n")
	a, ok, err := readNotices(dir)
	if err != nil || !ok || len(a) != 2 {
		t.Fatalf("json notices: %+v %v %v", a, ok, err)
	}
	if a[1].Host != "10.0.0.7" || a[1].Peer != "10.0.0.1" {
		t.Errorf("id.orig_h fallback: %+v", a[1])
	}
	writeFile(t, p, "1\t2\tHTTP::SQL_Injection_Attacker\n")
	if _, _, err := readNotices(dir); err == nil {
		t.Error("TSV without #fields accepted")
	}
	writeFile(t, p, "{broken\n")
	if _, _, err := readNotices(dir); err == nil {
		t.Error("broken JSON accepted")
	}
	writeFile(t, p, noticeHeader+"1\t-\t10.0.0.1\t10.0.0.2\t-\tno note\t-\t-\n")
	if a, _, err := readNotices(dir); err != nil || len(a) != 0 {
		t.Errorf("notice without a note: %v %v", a, err)
	}
}
