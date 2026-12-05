package mcp

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPGenerateAndAnalyzeRealPCAPAndConfinement(t *testing.T) {
	ws := t.TempDir()
	t.Setenv("AEGIS_WORKSPACE_DIR", ws)
	pcapOut := filepath.Join(ws, "agent.pcap")

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"generate","arguments":{"pattern":"agent","output":"` + pcapOut + `"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"analyze","arguments":{"pcap_path":"` + pcapOut + `","skip_llm":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"analyze","arguments":{"pcap_path":"/etc/passwd"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/unknown"}`,
	}

	var out bytes.Buffer
	if err := RunServer(strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out); err != nil {
		t.Fatalf("RunServer failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses (notification ignored), got %d:\n%s", len(lines), out.String())
	}

	// 1. generate wrote real PCAP
	var r1 map[string]interface{}
	_ = json.Unmarshal([]byte(lines[0]), &r1)
	res1 := r1["result"].(map[string]interface{})
	if res1["isError"] == true {
		t.Fatalf("generate returned error: %v", res1)
	}

	// 2. analyze read real PCAP and found agent flow
	var r2 map[string]interface{}
	_ = json.Unmarshal([]byte(lines[1]), &r2)
	res2 := r2["result"].(map[string]interface{})
	if res2["isError"] == true {
		t.Fatalf("analyze returned error: %v", res2)
	}
	content2 := res2["content"].([]interface{})[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(content2, `"agent": 1`) {
		t.Errorf("expected agent classification in MCP analyze output, got:\n%s", content2)
	}

	// 3. path traversal blocked with isError: true
	var r3 map[string]interface{}
	_ = json.Unmarshal([]byte(lines[2]), &r3)
	res3 := r3["result"].(map[string]interface{})
	if res3["isError"] != true {
		t.Errorf("expected isError=true for /etc/passwd traversal, got: %v", res3)
	}
}
