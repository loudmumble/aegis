package cmd

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

var (
	cliDSOnce sync.Once
	cliDS     string
	cliDSErr  error
)

// repoRoot is the repository root, resolved before tests change directory.
var repoRoot = func() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}()

// cliDataset generates a small dataset once through the CLI.
func cliDataset(t *testing.T) string {
	t.Helper()
	cliDSOnce.Do(func() {
		cliDS, cliDSErr = os.MkdirTemp("", "aegis-cli-ds")
		if cliDSErr != nil {
			return
		}
		cliDS = filepath.Join(cliDS, "ds")
		_, _, cliDSErr = executeCmd("dataset", "generate", "-o", cliDS, "--seed", "21", "--per-class", "2")
	})
	if cliDSErr != nil {
		t.Fatal(cliDSErr)
	}
	return cliDS
}

func TestNewSubcommandsRegistered(t *testing.T) {
	have := map[string]bool{}
	for _, c := range rootCmd.Commands() {
		have[c.Name()] = true
	}
	for _, w := range []string{"watch", "eval", "bench", "calibrate", "dataset", "export"} {
		if !have[w] {
			t.Errorf("missing subcommand %s", w)
		}
	}
}

func TestDatasetGenerateClassesAndCheck(t *testing.T) {
	inTempDir(t)
	out, _, err := executeCmd("dataset", "generate", "-o", "small", "--per-class", "1", "--class", "beacon_http", "--class", "benign_voip")
	if err != nil || !strings.Contains(out, "Wrote 4 scenarios") {
		t.Fatalf("generate: %v %s", err, out)
	}
	if _, _, err := executeCmd("dataset", "generate", "-o", "bad", "--class", "nope"); err == nil {
		t.Error("unknown class accepted")
	}
	out, _, _ = executeCmd("dataset", "classes")
	if !strings.Contains(out, "agent_ssh") || !strings.Contains(out, "benign_voip") {
		t.Errorf("classes: %s", out)
	}
	out, _, err = executeCmd("dataset", "check", "small")
	if err != nil || !strings.Contains(out, "dataset OK") {
		t.Fatalf("check: %v %s", err, out)
	}
	if _, _, err := executeCmd("dataset", "pack", "small", "small.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("small/SHA256SUMS"); err != nil {
		t.Fatal("pack did not write SHA256SUMS")
	}
	// check now verifies the checksums too
	writeFile(t, "small/site/ja4.yaml", "tampered: true\n")
	out, _, err = executeCmd("dataset", "check", "small")
	if err == nil || !strings.Contains(out, "changed: site/ja4.yaml") {
		t.Errorf("tampered dataset passed check: %v %s", err, out)
	}
	if _, _, err := executeCmd("dataset", "check", "missing"); err == nil {
		t.Error("missing dataset passed check")
	}
}

func TestDatasetLabel(t *testing.T) {
	dir := inTempDir(t)
	if _, _, err := executeCmd("dataset", "generate", "-o", "ds", "--per-class", "1", "--class", "beacon_http"); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "ds", "test", "beacon_http-001", "capture.pcap")
	args := []string{"dataset", "label", "-d", "ds", "--split", "test", "--id", "lab-1", "--class", "beacon_http", "--category", "c2",
		"--host", "10.30.0.5", "--expect", "beacon:10.30.0.5:203.0.113.9", src}
	out, _, err := executeCmd(args...)
	if err != nil || !strings.Contains(out, "Added") {
		t.Fatalf("label: %v %s", err, out)
	}
	l, err := os.ReadFile("ds/test/lab-1/labels.json")
	if err != nil || !strings.Contains(string(l), `"peer": "203.0.113.9"`) || !strings.Contains(string(l), `"synthetic": false`) {
		t.Errorf("labels: %v %s", err, l)
	}
	for _, bad := range [][]string{
		{"--expect", "beacon"},                    // too short
		{"--expect", "nosuch:10.0.0.1"},           // unknown detector
		{"--expect", "beacon:10.0.0.1:a:b:extra"}, // too long
	} {
		a := []string{"dataset", "label", "-d", "ds", "--split", "test", "--id", "lab-2", "--class", "beacon_http", "--category", "c2", "--host", "10.30.0.5"}
		a = append(a, bad...)
		a = append(a, src)
		if _, _, err := executeCmd(a...); err == nil {
			t.Errorf("label accepted %v", bad)
		}
	}
	if _, _, err := executeCmd(args...); err == nil {
		t.Error("duplicate id accepted")
	}
}

func TestEvalGatesAndBaselines(t *testing.T) {
	ds := cliDataset(t)
	dir := inTempDir(t)
	base := filepath.Join(dir, "base.json")
	legacy := filepath.Join(repoRoot, "eval", "baseline-legacy.json")
	out, _, err := executeCmd("eval", "-d", ds, "--gates", "--legacy-baseline", legacy, "--write-baseline", base)
	if err != nil {
		t.Fatalf("eval --gates failed on the generated dataset: %v\n%s", err, out)
	}
	if !strings.Contains(out, "[PASS] phase 2: Agent-operated intrusion recall") {
		t.Errorf("gates not printed:\n%s", out)
	}
	if _, _, err := executeCmd("eval", "-d", ds, "--baseline", base); err != nil {
		t.Errorf("eval against its own baseline: %v", err)
	}
	// A baseline that claims better numbers makes eval fail.
	var b map[string]interface{}
	data, _ := os.ReadFile(base)
	json.Unmarshal(data, &b)
	m := b["metrics"].(map[string]interface{})
	m["agent_intrusion_recall"] = 2.0
	data, _ = json.Marshal(b)
	writeFile(t, base, string(data))
	out, _, err = executeCmd("eval", "-d", ds, "--baseline", base)
	if err == nil || !strings.Contains(out, "REGRESSION") {
		t.Errorf("regression not reported: %v\n%s", err, out)
	}
	// The legacy engine misses the gates.
	if _, _, err := executeCmd("eval", "-d", ds, "--engine", "legacy", "--gates"); err == nil {
		t.Error("legacy engine passed the gates")
	}
	out, _, err = executeCmd("eval", "-d", ds, "--input", "zeek", "--json")
	if err != nil || !strings.Contains(out, `"agent_intrusion_recall"`) {
		t.Errorf("eval --json: %v %s", err, out)
	}
	if _, _, err := executeCmd("eval", "-d", ds, "--input", "suricata"); err == nil {
		t.Error("bad input mode accepted")
	}
}

func TestCalibrateWritesFile(t *testing.T) {
	ds := cliDataset(t)
	inTempDir(t)
	_, stderr, err := executeCmd("calibrate", "-d", ds, "-o", "cal.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("cal.json")
	if err != nil || !strings.Contains(string(data), `"beacon"`) {
		t.Errorf("calibration file: %v %s", err, data)
	}
	if !strings.Contains(stderr, "brier") {
		t.Errorf("no report on stderr: %s", stderr)
	}
	// The file is usable as detect.calibration_file.
	writeFile(t, "c.yaml", "detect:\n  calibration_file: cal.json\n")
	if _, _, err := executeCmd("analyze", filepath.Join(ds, "test", "beacon_http-001", "capture.pcap"), "-c", "c.yaml", "--skip-llm"); err != nil {
		t.Errorf("analyze with fitted calibration: %v", err)
	}
}

func TestAnalyzeZeekDirECSAndStore(t *testing.T) {
	ds := cliDataset(t)
	inTempDir(t)
	zeek := filepath.Join(ds, "test", "compromised_host-001", "zeek")
	out, _, err := executeCmd("analyze", zeek, "--skip-llm", "--output-format", "ecs", "--store", "h.db")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "AEGIS-C01") {
		t.Errorf("no correlated lead:\n%s", out)
	}
	f, err := os.Open("aegis-data/alerts.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n := 0
	for sc.Scan() {
		var doc map[string]interface{}
		if err := json.Unmarshal(sc.Bytes(), &doc); err != nil {
			t.Fatalf("alert log line is not JSON: %v", err)
		}
		if _, ok := doc["@timestamp"]; !ok {
			t.Errorf("not an ECS document: %s", sc.Text())
		}
		if r, ok := doc["rule"].(map[string]interface{}); !ok || !strings.HasPrefix(r["id"].(string), "AEGIS-") {
			t.Errorf("ECS document without rule.id: %s", sc.Text())
		}
		n++
	}
	if n == 0 {
		t.Error("no ECS alerts written")
	}
	if _, err := os.Stat("h.db"); err != nil {
		t.Error("store not created")
	}
	if _, _, err := executeCmd("analyze", zeek, "--skip-llm", "--output-format", "xml"); err == nil {
		t.Error("unknown output format accepted")
	}
}

func TestWatchOnce(t *testing.T) {
	ds := cliDataset(t)
	inTempDir(t)
	zeek := filepath.Join(ds, "test", "compromised_host-001", "zeek")
	out, _, err := executeCmd("watch", "--once", "--store", "w.db", zeek)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Watching") || !strings.Contains(out, "Correlated lead") {
		t.Errorf("watch output:\n%s", out)
	}
	// A second pass over the same logs raises nothing new.
	out, _, err = executeCmd("watch", "--once", "--quiet", "--store", "w.db", zeek)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "ALERT") {
		t.Errorf("second pass re-alerted:\n%s", out)
	}
	if _, _, err := executeCmd("watch", "--once", "does-not-exist"); err == nil {
		t.Error("missing path accepted")
	}
	if _, _, err := executeCmd("watch"); err == nil {
		t.Error("watch without a path accepted")
	}
}

func TestExportSigmaMatchesDeploy(t *testing.T) {
	deploy := filepath.Join(repoRoot, "deploy", "sigma")
	inTempDir(t)
	if _, _, err := executeCmd("export", "sigma", "-o", "sigma"); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.Glob(filepath.Join(deploy, "*.yml"))
	if err != nil || len(want) == 0 {
		t.Fatalf("no rules in %s", deploy)
	}
	got, _ := filepath.Glob("sigma/*.yml")
	if len(got) != len(want) {
		t.Fatalf("exported %d rules, deploy/sigma has %d", len(got), len(want))
	}
	for _, w := range want {
		a, _ := os.ReadFile(w)
		b, err := os.ReadFile(filepath.Join("sigma", filepath.Base(w)))
		if err != nil || string(a) != string(b) {
			t.Errorf("%s differs from the exported rule; run aegis export sigma -o deploy/sigma", filepath.Base(w))
		}
	}
	out, _, err := executeCmd("export", "sigma")
	if err != nil || !strings.Contains(out, "title:") {
		t.Errorf("export to stdout: %v %s", err, out)
	}
}

func TestBenchWithoutToolOutput(t *testing.T) {
	ds := cliDataset(t)
	inTempDir(t)
	out, _, err := executeCmd("bench", "-d", ds, "--input", "pcap")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| aegis |", "| rita (high+) | no input |", "| zeek notices | no input |"} {
		if !strings.Contains(out, want) {
			t.Errorf("bench output lacks %q:\n%s", want, out)
		}
	}
	out, _, err = executeCmd("bench", "-d", ds, "--input", "pcap", "--json", "--legacy=false")
	if err != nil || !strings.Contains(out, `"attack_detection"`) || strings.Contains(out, "legacy cadence") {
		t.Errorf("bench --json: %v %s", err, out)
	}
	if _, _, err := executeCmd("bench", "-d", "missing"); err == nil {
		t.Error("missing dataset accepted")
	}
}

func TestRulesSaysResearchMode(t *testing.T) {
	out, _, _ := executeCmd("rules", "--help")
	if !strings.Contains(out, "research mode") {
		t.Errorf("rules help does not say research mode:\n%s", out)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if cliDS != "" {
		os.RemoveAll(filepath.Dir(cliDS))
	}
	os.Exit(code)
}
