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
)

func TestAnalyzeRealPCAPFivePhasePipeline(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "agent.pcap")
	rulesDir := filepath.Join(dir, "rules")
	alertLog := filepath.Join(dir, "alerts", "alerts.jsonl")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Write a custom YAML rule
	customRule := `
id: CUSTOM-E2E-001
name: Custom E2E YAML Rule
description: Custom rule fired on agent PCAP
severity: high
tags:
  - custom
  - e2e
conditions:
  classification: agent
  min_confidence: 0.5
`
	if err := os.WriteFile(filepath.Join(rulesDir, "custom.yaml"), []byte(customRule), 0o600); err != nil {
		t.Fatal(err)
	}

	// Mock Ollama HTTP server
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"models": []interface{}{}})
			return
		}
		if r.URL.Path == "/api/chat" {
			verdictJSON := `{"severity":"high","classification":"autonomous_agent","summary":"Mock LLM confirmed agent cadence","confidence":0.91,"recommended_actions":["Isolate host"]}`
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"message":    map[string]interface{}{"content": verdictJSON},
				"eval_count": 42,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer ollamaSrv.Close()

	// Write YAML config
	cfgPath := filepath.Join(dir, "aegis.yaml")
	cfgYAML := "ollama:\n  base_url: \"" + ollamaSrv.URL + "\"\n  model: \"aegis-v2\"\nrules:\n  rules_dir: \"" + rulesDir + "\"\n  builtin_enabled: true\nalerts:\n  json_log_enabled: true\n  json_log_path: \"" + alertLog + "\"\n  min_severity: \"low\"\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Generate real PCAP
	var genOut bytes.Buffer
	root := GetRootCmd()
	root.SetOut(&genOut)
	root.SetArgs([]string{"generate", "--pattern", "agent", "--output", pcapPath})
	if err := root.Execute(); err != nil {
		t.Fatalf("generate failed: %v", err)
	}
	if _, err := os.Stat(pcapPath); err != nil {
		t.Fatalf("expected generated PCAP at %s: %v", pcapPath, err)
	}

	// 2. List rules with -c config (must include custom YAML rule)
	var rulesOut bytes.Buffer
	root.SetOut(&rulesOut)
	root.SetArgs([]string{"rules", "-c", cfgPath})
	if err := root.Execute(); err != nil {
		t.Fatalf("rules -c failed: %v", err)
	}
	if !strings.Contains(rulesOut.String(), "CUSTOM-E2E-001") {
		t.Errorf("expected custom YAML rule in rules output, got:\n%s", rulesOut.String())
	}

	// 3. Analyze real PCAP through all 5 phases (including mock Ollama & alert log)
	analyzeSkipLLM = false
	var analyzeOut bytes.Buffer
	root.SetOut(&analyzeOut)
	root.SetArgs([]string{"analyze", pcapPath, "-c", cfgPath, "--skip-llm=false", "-v"})
	if err := root.Execute(); err != nil {
		t.Fatalf("analyze failed: %v", err)
	}
	outStr := analyzeOut.String()
	if !strings.Contains(outStr, "Custom E2E YAML Rule") {
		t.Errorf("expected custom rule match in analyze output, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Mock LLM confirmed agent cadence") {
		t.Errorf("expected mock LLM verdict in analyze output, got:\n%s", outStr)
	}
	if _, err := os.Stat(alertLog); err != nil {
		t.Fatalf("expected alerts.jsonl created at %s: %v", alertLog, err)
	}

	// Reset global flags so subsequent tests aren't affected
	generateOutput = ""
	analyzeConfigPath = ""
	analyzeVerbose = false
	rulesConfigPath = ""
}
