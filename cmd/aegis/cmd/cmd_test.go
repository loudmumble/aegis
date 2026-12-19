package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/version"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func resetCmdFlags() {
	var visit func(c *cobra.Command)
	visit = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if sv, ok := f.Value.(pflag.SliceValue); ok {
				def := strings.Trim(f.DefValue, "[]")
				if def == "" {
					sv.Replace(nil)
				} else {
					sv.Replace(strings.Split(def, ","))
				}
			} else {
				f.Value.Set(f.DefValue)
			}
			f.Changed = false
		})
		for _, sub := range c.Commands() {
			visit(sub)
		}
	}
	visit(rootCmd)
}

// inTempDir runs the test with the working directory set to a temp dir so
// default ./aegis-data outputs never land in the source tree.
func inTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(old) })
	t.Setenv("OLLAMA_URL", "http://127.0.0.1:1") // never reach a real Ollama
	return dir
}

func executeCmd(args ...string) (string, string, error) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	resetCmdFlags()
	rootCmd.SetOut(stdout)
	rootCmd.SetErr(stderr)
	rootCmd.SetArgs(args)
	err := rootCmd.Execute()
	rootCmd.SetOut(os.Stdout)
	rootCmd.SetErr(os.Stderr)
	return stdout.String(), stderr.String(), err
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVersion(t *testing.T) {
	stdout, _, err := executeCmd("version")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "aegis v"+version.Version) {
		t.Errorf("unexpected version output: %s", stdout)
	}
}

func TestSubcommandsRegistered(t *testing.T) {
	want := []string{"analyze", "generate", "rules", "monitor", "serve", "mcp", "config", "version"}
	have := map[string]bool{}
	for _, c := range rootCmd.Commands() {
		have[c.Name()] = true
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("missing subcommand %s", w)
		}
	}
}

func TestGenerateWritesPcapAndAnalyzeReadsIt(t *testing.T) {
	inTempDir(t)
	for _, p := range []string{"agent", "human", "mixed", "beacon"} {
		out := p + ".pcap"
		stdout, _, err := executeCmd("generate", "--pattern", p, "--output", out)
		if err != nil {
			t.Fatalf("generate %s: %v", p, err)
		}
		if !strings.Contains(stdout, "Wrote "+out) {
			t.Errorf("generate output missing path: %s", stdout)
		}
		if fi, err := os.Stat(out); err != nil || fi.Size() < 1000 {
			t.Fatalf("expected pcap %s to exist: %v", out, err)
		}
	}

	// Default detectors: the token stream is an LLM-like stream to an
	// unknown endpoint, and the beacon is in-session callbacks.
	cases := map[string]string{
		"agent.pcap":  "AEGIS-E03",
		"mixed.pcap":  "AEGIS-E03",
		"beacon.pcap": "AEGIS-B02",
	}
	for file, rule := range cases {
		stdout, _, err := executeCmd("analyze", file, "--skip-llm")
		if err != nil {
			t.Fatalf("analyze %s: %v", file, err)
		}
		if !strings.Contains(stdout, rule) {
			t.Errorf("analyze %s: expected %s in output:\n%s", file, rule, stdout)
		}
		if strings.Contains(stdout, "AEGIS-00") {
			t.Errorf("analyze %s: legacy rules must not run outside research mode:\n%s", file, stdout)
		}
		if !strings.Contains(stdout, "Source: "+file) {
			t.Errorf("analyze %s: output does not name the file", file)
		}
	}
	// Research mode keeps the legacy token-cadence rules available.
	research := map[string]string{
		"agent.pcap":  "AEGIS-002",
		"mixed.pcap":  "AEGIS-003",
		"beacon.pcap": "AEGIS-008",
	}
	for file, rule := range research {
		stdout, _, err := executeCmd("analyze", file, "--skip-llm", "--research")
		if err != nil {
			t.Fatalf("analyze --research %s: %v", file, err)
		}
		if !strings.Contains(stdout, rule) || !strings.Contains(stdout, "Research mode") {
			t.Errorf("analyze --research %s: expected %s in output:\n%s", file, rule, stdout)
		}
	}
	stdout, _, err := executeCmd("analyze", "human.pcap", "--skip-llm")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "No findings") {
		t.Errorf("human traffic should not raise findings:\n%s", stdout)
	}
}

func TestGenerateDefaultOutput(t *testing.T) {
	dir := inTempDir(t)
	if _, _, err := executeCmd("generate"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aegis-data", "test.pcap")); err != nil {
		t.Errorf("expected default output ./aegis-data/test.pcap: %v", err)
	}
}

func TestGenerateInvalidPattern(t *testing.T) {
	inTempDir(t)
	if _, _, err := executeCmd("generate", "--pattern", "bogus", "-o", "x.pcap"); err == nil {
		t.Error("expected error for invalid pattern")
	}
	if _, err := os.Stat("x.pcap"); err == nil {
		t.Error("no file should be written for an invalid pattern")
	}
}

func TestAnalyzeMissingFileFails(t *testing.T) {
	inTempDir(t)
	if _, _, err := executeCmd("analyze", "/nonexistent/capture.pcap"); err == nil {
		t.Fatal("expected an error for a missing capture file (must not fall back to synthetic data)")
	}
}

func TestAnalyzeRejectsPathAndPattern(t *testing.T) {
	inTempDir(t)
	executeCmd("generate", "-o", "a.pcap")
	if _, _, err := executeCmd("analyze", "a.pcap", "--pattern", "human"); err == nil {
		t.Error("expected error when both PCAP_PATH and --pattern are given")
	}
}

func TestAnalyzeSyntheticPattern(t *testing.T) {
	inTempDir(t)
	stdout, _, err := executeCmd("analyze", "--pattern", "mixed", "--skip-llm")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "synthetic:mixed") || !strings.Contains(stdout, "AEGIS-E03") {
		t.Errorf("unexpected output:\n%s", stdout)
	}
	stdout, _, err = executeCmd("analyze", "--pattern", "mixed", "--skip-llm", "--research")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "mixed      1") {
		t.Errorf("research mode should classify the session as mixed:\n%s", stdout)
	}
}

func TestAnalyzeWritesAlertAndAnalysisLogs(t *testing.T) {
	dir := inTempDir(t)
	executeCmd("generate", "-o", "a.pcap")
	if _, _, err := executeCmd("analyze", "a.pcap", "--skip-llm"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "aegis-data", "alerts.jsonl"))
	if err != nil {
		t.Fatalf("alerts log not written: %v", err)
	}
	var alert map[string]interface{}
	if err := json.Unmarshal(bytes.Split(data, []byte("\n"))[0], &alert); err != nil {
		t.Fatal(err)
	}
	if alert["source"] != "a.pcap" || alert["detector"] != "llm_egress" || alert["type"] != "llm_stream_unknown_endpoint" {
		t.Errorf("unexpected alert: %v", alert)
	}
	if tr, ok := alert["triage"].(map[string]interface{}); !ok || tr["why"] == "" || tr["suppress"] == "" {
		t.Errorf("alert lacks triage text: %v", alert)
	}
	if _, err := os.Stat(filepath.Join(dir, "aegis-data", "analyses.jsonl")); err != nil {
		t.Errorf("analyses log not written: %v", err)
	}
}

func TestAnalyzeJSONLogDisabledWritesNothing(t *testing.T) {
	dir := inTempDir(t)
	executeCmd("generate", "-o", "a.pcap")
	os.RemoveAll(filepath.Join(dir, "aegis-data"))
	writeFile(t, "cfg.yaml", "alerts:\n  json_log_enabled: false\n")
	if _, _, err := executeCmd("analyze", "a.pcap", "--skip-llm", "-c", "cfg.yaml"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aegis-data")); err == nil {
		t.Error("aegis-data should not be created when the JSON log is disabled")
	}
}

func TestAnalyzeJSONOutput(t *testing.T) {
	inTempDir(t)
	executeCmd("generate", "-o", "a.pcap")
	stdout, _, err := executeCmd("analyze", "a.pcap", "--skip-llm", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout is not pure JSON: %v\n%s", err, stdout)
	}
	if out["findings_count"].(float64) != 1 || out["flows_extracted"].(float64) != 1 {
		t.Errorf("unexpected summary: %v", out)
	}
}

func TestAnalyzeUsesLLMWhenAvailable(t *testing.T) {
	inTempDir(t)
	var chatCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			w.Write([]byte(`{"models":[]}`))
		case "/api/chat":
			chatCalls++
			w.Write([]byte(`{"message":{"content":"{\"severity\":\"high\",\"classification\":\"suspicious_automation\",\"summary\":\"fake verdict\",\"confidence\":0.8}"}}`))
		}
	}))
	defer srv.Close()
	t.Setenv("OLLAMA_URL", srv.URL)
	executeCmd("generate", "-o", "a.pcap")
	stdout, _, err := executeCmd("analyze", "a.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if chatCalls != 1 || !strings.Contains(stdout, "fake verdict") {
		t.Errorf("expected one LLM call and the verdict in output (calls=%d):\n%s", chatCalls, stdout)
	}

	// --skip-llm must not call the LLM.
	chatCalls = 0
	if _, _, err := executeCmd("analyze", "a.pcap", "--skip-llm"); err != nil {
		t.Fatal(err)
	}
	if chatCalls != 0 {
		t.Error("--skip-llm still called the LLM")
	}
}

func TestAnalyzeLLMUnavailableStillSucceeds(t *testing.T) {
	inTempDir(t)
	executeCmd("generate", "-o", "a.pcap")
	stdout, _, err := executeCmd("analyze", "a.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "LLM threat analysis unavailable") {
		t.Errorf("expected unavailable notice:\n%s", stdout)
	}
}

func TestRulesListsBuiltinAndCustom(t *testing.T) {
	inTempDir(t)
	writeFile(t, "rules/custom.yaml", `
- id: CUSTOM-1
  name: Slow agent
  severity: low
  conditions:
    classification: agent
- id: BAD-1
  name: Typo
  severity: low
  conditions:
    clasification: agent
`)
	writeFile(t, "cfg.yaml", "rules:\n  rules_dir: ./rules\n")
	stdout, stderr, err := executeCmd("rules", "-c", "cfg.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "AEGIS-009") || !strings.Contains(stdout, "CUSTOM-1") || !strings.Contains(stdout, "10 rules loaded") {
		t.Errorf("expected built-in and custom rules:\n%s", stdout)
	}
	_ = stderr // load errors go to the process stderr
}

func TestRulesBuiltinOnly(t *testing.T) {
	inTempDir(t)
	stdout, _, err := executeCmd("rules")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "9 rules loaded") {
		t.Errorf("expected 9 built-in rules:\n%s", stdout)
	}
}

func TestConfigShowsYAMLAndJSON(t *testing.T) {
	inTempDir(t)
	stdout, _, err := executeCmd("config")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ollama:", "capture:", "cadence:", "rules:", "alerts:"} {
		if !strings.Contains(stdout, k) {
			t.Errorf("expected %s in YAML output", k)
		}
	}
	stdout, _, err = executeCmd("config", "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &m); err != nil {
		t.Errorf("expected JSON: %v", err)
	}
}

func TestConfigFileAndEnvPrecedence(t *testing.T) {
	inTempDir(t)
	writeFile(t, "cfg.yaml", "ollama:\n  base_url: http://from-file:1\n  model: file-model\n")
	t.Setenv("AEGIS_MODEL", "env-model")
	t.Setenv("OLLAMA_URL", "")
	stdout, _, err := executeCmd("config", "-c", "cfg.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "http://from-file:1") || !strings.Contains(stdout, "env-model") {
		t.Errorf("expected file base_url and env model:\n%s", stdout)
	}
}

func TestConfigRejectsUnknownKeys(t *testing.T) {
	inTempDir(t)
	writeFile(t, "cfg.yaml", "alerts:\n  min_severty: high\n")
	if _, _, err := executeCmd("config", "-c", "cfg.yaml"); err == nil {
		t.Error("expected error for misspelled key")
	}
}

func TestMonitorHelpDescribesTcpdump(t *testing.T) {
	stdout, _, err := executeCmd("monitor", "--help")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "tcpdump") || !strings.Contains(stdout, "--preserve") {
		t.Errorf("unexpected help:\n%s", stdout)
	}
}

func TestMonitorWithoutTcpdumpFails(t *testing.T) {
	inTempDir(t)
	t.Setenv("PATH", t.TempDir())
	if _, _, err := executeCmd("monitor", "-i", "lo"); err == nil || !strings.Contains(err.Error(), "tcpdump") {
		t.Errorf("expected a tcpdump-not-found error, got %v", err)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	root, _ := filepath.Abs("../../..")
	old, _ := os.Getwd()
	os.Chdir(root)
	defer os.Chdir(old)
	t.Setenv("OLLAMA_URL", "")
	t.Setenv("AEGIS_MODEL", "")
	stdout, stderr, err := executeCmd("rules", "-c", "examples/aegis.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "CUSTOM-001") || !strings.Contains(stdout, "CUSTOM-002") || !strings.Contains(stdout, "11 rules loaded") {
		t.Errorf("example rules not loaded:\n%s%s", stdout, stderr)
	}
}
