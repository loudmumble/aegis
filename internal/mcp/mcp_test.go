package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func sendRequest(t *testing.T, method string, id interface{}, params map[string]interface{}) map[string]interface{} {
	t.Helper()
	req := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  method,
		"id":      id,
	}
	if params != nil {
		req["params"] = params
	}
	data, _ := json.Marshal(req)
	input := string(data) + "\n"

	reader := strings.NewReader(input)
	var output bytes.Buffer
	RunServer(reader, &output)

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) == 0 {
		t.Fatal("no response received")
	}
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &resp); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	return resp
}

func TestInitialize(t *testing.T) {
	resp := sendRequest(t, "initialize", 1, nil)
	result := resp["result"].(map[string]interface{})
	serverInfo := result["serverInfo"].(map[string]interface{})
	if serverInfo["name"] != "aegis" {
		t.Errorf("expected server name 'aegis', got %v", serverInfo["name"])
	}
}

func TestToolsList(t *testing.T) {
	resp := sendRequest(t, "tools/list", 2, nil)
	result := resp["result"].(map[string]interface{})
	tools := result["tools"].([]interface{})
	if len(tools) != 3 {
		t.Errorf("expected 3 tools, got %d", len(tools))
	}

	toolNames := make(map[string]bool)
	for _, tool := range tools {
		tm := tool.(map[string]interface{})
		toolNames[tm["name"].(string)] = true
	}
	for _, expected := range []string{"analyze", "generate", "rules"} {
		if !toolNames[expected] {
			t.Errorf("expected tool %s not found", expected)
		}
	}
}

func TestCallToolAnalyze(t *testing.T) {
	resp := sendRequest(t, "tools/call", 3, map[string]interface{}{
		"name":      "analyze",
		"arguments": map[string]interface{}{"pattern": "agent"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content in response")
	}
	textContent := content[0].(map[string]interface{})
	text := textContent["text"].(string)
	if !strings.Contains(text, "completed") {
		t.Error("expected 'completed' in analyze response")
	}
}

func TestCallToolAnalyzeHuman(t *testing.T) {
	resp := sendRequest(t, "tools/call", 4, map[string]interface{}{
		"name":      "analyze",
		"arguments": map[string]interface{}{"pattern": "human"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content")
	}
}

func TestCallToolAnalyzeMixed(t *testing.T) {
	resp := sendRequest(t, "tools/call", 5, map[string]interface{}{
		"name":      "analyze",
		"arguments": map[string]interface{}{"pattern": "mixed"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content")
	}
}

func TestCallToolAnalyzeDefault(t *testing.T) {
	resp := sendRequest(t, "tools/call", 6, map[string]interface{}{
		"name":      "analyze",
		"arguments": map[string]interface{}{},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content")
	}
}

func TestCallToolGenerate(t *testing.T) {
	resp := sendRequest(t, "tools/call", 7, map[string]interface{}{
		"name":      "generate",
		"arguments": map[string]interface{}{"pattern": "agent"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content")
	}
	text := content[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "completed") {
		t.Error("expected 'completed' in generate response")
	}
}

func TestCallToolGenerateHuman(t *testing.T) {
	resp := sendRequest(t, "tools/call", 8, map[string]interface{}{
		"name":      "generate",
		"arguments": map[string]interface{}{"pattern": "human"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	text := content[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "human") {
		t.Error("expected pattern 'human' in response")
	}
}

func TestCallToolRules(t *testing.T) {
	resp := sendRequest(t, "tools/call", 9, map[string]interface{}{
		"name":      "rules",
		"arguments": map[string]interface{}{},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content")
	}
	text := content[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "AEGIS-001") {
		t.Error("expected AEGIS-001 in rules response")
	}
}

func TestCallToolUnknown(t *testing.T) {
	resp := sendRequest(t, "tools/call", 10, map[string]interface{}{
		"name":      "nonexistent",
		"arguments": map[string]interface{}{},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	text := content[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "Error") {
		t.Error("expected error for unknown tool")
	}
}

func TestUnknownMethod(t *testing.T) {
	resp := sendRequest(t, "unknown/method", 11, nil)
	errData := resp["error"].(map[string]interface{})
	if errData["code"].(float64) != -32601 {
		t.Errorf("expected error code -32601, got %v", errData["code"])
	}
}

func TestInvalidJSON(t *testing.T) {
	input := "not json\n"
	reader := strings.NewReader(input)
	var output bytes.Buffer
	RunServer(reader, &output)

	var resp map[string]interface{}
	json.Unmarshal([]byte(strings.TrimSpace(output.String())), &resp)
	errData := resp["error"].(map[string]interface{})
	if errData["code"].(float64) != -32700 {
		t.Errorf("expected error code -32700, got %v", errData["code"])
	}
}

func TestEmptyLine(t *testing.T) {
	input := "\n"
	reader := strings.NewReader(input)
	var output bytes.Buffer
	RunServer(reader, &output)
	// Should not produce any output for empty lines
	if output.Len() > 0 {
		t.Error("expected no output for empty line")
	}
}

func TestNotificationInitialized(t *testing.T) {
	input := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	reader := strings.NewReader(input)
	var output bytes.Buffer
	RunServer(reader, &output)
	// Notifications should not produce responses
	if output.Len() > 0 {
		t.Error("expected no output for notification")
	}
}

func TestToolsListContainsSchemas(t *testing.T) {
	resp := sendRequest(t, "tools/list", 12, nil)
	result := resp["result"].(map[string]interface{})
	toolsList := result["tools"].([]interface{})
	for _, tool := range toolsList {
		tm := tool.(map[string]interface{})
		if _, ok := tm["inputSchema"]; !ok {
			t.Errorf("tool %s missing inputSchema", tm["name"])
		}
	}
}

func TestAnalyzePatternValidation(t *testing.T) {
	resp := sendRequest(t, "tools/call", 13, map[string]interface{}{
		"name":      "analyze",
		"arguments": map[string]interface{}{"pattern": "invalid"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	text := content[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "Error") {
		t.Error("expected error for invalid pattern")
	}
}

func TestGeneratePatternValidation(t *testing.T) {
	resp := sendRequest(t, "tools/call", 14, map[string]interface{}{
		"name":      "generate",
		"arguments": map[string]interface{}{"pattern": "invalid"},
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	text := content[0].(map[string]interface{})["text"].(string)
	if !strings.Contains(text, "Error") {
		t.Error("expected error for invalid pattern")
	}
}

func TestMultipleRequests(t *testing.T) {
	req1 := `{"jsonrpc":"2.0","method":"tools/list","id":1}`
	req2 := `{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"rules","arguments":{}}}`
	input := req1 + "\n" + req2 + "\n"

	reader := strings.NewReader(input)
	var output bytes.Buffer
	RunServer(reader, &output)

	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Errorf("expected 2 responses, got %d", len(lines))
	}
}

func TestCallToolNilArguments(t *testing.T) {
	resp := sendRequest(t, "tools/call", 15, map[string]interface{}{
		"name": "rules",
	})
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	if len(content) == 0 {
		t.Fatal("expected content even with nil arguments")
	}
}

func TestServerVersion(t *testing.T) {
	if ServerVersion == "" {
		t.Error("expected non-empty server version")
	}
}
