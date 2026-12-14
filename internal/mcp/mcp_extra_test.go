package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/aegis/internal/capture"
)

func toolText(t *testing.T, resp map[string]interface{}) (string, bool) {
	t.Helper()
	res := resp["result"].(map[string]interface{})
	content := res["content"].([]interface{})
	isErr, _ := res["isError"].(bool)
	return content[0].(map[string]interface{})["text"].(string), isErr
}

func TestNotificationsGetNoResponse(t *testing.T) {
	in := `{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}
{"jsonrpc":"2.0","method":"some/unknown/notification"}
`
	var out bytes.Buffer
	RunServer(strings.NewReader(in), &out)
	if out.Len() != 0 {
		t.Errorf("notifications must not be answered, got: %s", out.String())
	}
}

func TestAnalyzePcapPath(t *testing.T) {
	dir := t.TempDir()
	pkts, _ := capture.GeneratePackets("mixed", 3)
	path := filepath.Join(dir, "m.pcap")
	if err := capture.WritePcapFile(path, pkts); err != nil {
		t.Fatal(err)
	}
	old, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(old)

	resp := sendRequest(t, "tools/call", 1, map[string]interface{}{
		"name": "analyze", "arguments": map[string]interface{}{"pcap_path": path},
	})
	text, isErr := toolText(t, resp)
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	var out map[string]interface{}
	json.Unmarshal([]byte(text), &out)
	if out["source"] != path || out["cadence_classification"].(map[string]interface{})["mixed"].(float64) != 1 {
		t.Errorf("unexpected result: %s", text)
	}
	if !strings.Contains(text, "AEGIS-003") {
		t.Error("expected transition rule in result")
	}
	if _, err := os.Stat(filepath.Join(dir, "aegis-data")); err == nil {
		t.Error("MCP analyze must not write alert logs")
	}
}

func TestAnalyzeMissingPcapIsError(t *testing.T) {
	resp := sendRequest(t, "tools/call", 1, map[string]interface{}{
		"name": "analyze", "arguments": map[string]interface{}{"pcap_path": "/nonexistent.pcap"},
	})
	if _, isErr := toolText(t, resp); !isErr {
		t.Error("expected isError for a missing capture")
	}
}

func TestGenerateWritesOnlyWithOutput(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "b.pcap")
	resp := sendRequest(t, "tools/call", 1, map[string]interface{}{
		"name": "generate", "arguments": map[string]interface{}{"pattern": "beacon", "output": out, "seed": 5},
	})
	if text, isErr := toolText(t, resp); isErr {
		t.Fatal(text)
	}
	flows, _, err := capture.FlowsFromFile(out, 30)
	if err != nil || len(flows) != 1 {
		t.Fatalf("generated pcap unreadable: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	sendRequest(t, "tools/call", 2, map[string]interface{}{"name": "generate", "arguments": map[string]interface{}{"pattern": "agent"}})
	after, _ := os.ReadDir(dir)
	if len(after) != len(entries) {
		t.Error("generate without output must not write files")
	}
}

func TestPing(t *testing.T) {
	resp := sendRequest(t, "ping", 9, nil)
	if _, ok := resp["result"]; !ok {
		t.Errorf("expected ping result, got %v", resp)
	}
}
