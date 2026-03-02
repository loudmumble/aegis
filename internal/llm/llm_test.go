package llm

import (
	"testing"

	"github.com/loudmumble/aegis/internal/config"
)

func TestNewClient(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "http://127.0.0.1:99999" // unreachable
	client := NewClient(cfg)
	if client == nil {
		t.Fatal("expected non-nil client")
	}
	if client.IsAvailable() {
		t.Error("expected client to be unavailable for unreachable host")
	}
}

func TestGenerateUnavailable(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "http://127.0.0.1:99999"
	client := NewClient(cfg)

	_, err := client.Generate("test", "", "", 0, 0)
	if err == nil {
		t.Error("expected error for unavailable client")
	}
}

func TestGenerateJSONUnavailable(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "http://127.0.0.1:99999"
	client := NewClient(cfg)

	_, err := client.GenerateJSON("test", "", "")
	if err == nil {
		t.Error("expected error for unavailable client")
	}
}

func TestReasonUnavailable(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "http://127.0.0.1:99999"
	client := NewClient(cfg)

	_, err := client.Reason("test", "")
	if err == nil {
		t.Error("expected error for unavailable client")
	}
}

func TestListModelsUnavailable(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "http://127.0.0.1:99999"
	client := NewClient(cfg)

	_, err := client.ListModels()
	if err == nil {
		t.Error("expected error for unavailable client")
	}
}

func TestBenchmarkUnavailable(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "http://127.0.0.1:99999"
	client := NewClient(cfg)

	result := client.Benchmark("test-model", "", 0, 0)
	if result["ok"] != false {
		t.Error("expected benchmark to fail for unavailable client")
	}
}

func TestExtractThinking(t *testing.T) {
	tests := []struct {
		input   string
		content string
		think   string
	}{
		{"hello world", "hello world", ""},
		{"<think>reasoning</think>answer", "answer", "reasoning"},
		{"<think>reasoning</think>", "", "reasoning"},
		{"<think>ongoing thinking", "", "ongoing thinking"},
		{"before <think>inside</think> after", "after", "inside"},
	}

	for _, tt := range tests {
		content, thinking := extractThinking(tt.input)
		if content != tt.content {
			t.Errorf("extractThinking(%q): content=%q, want %q", tt.input, content, tt.content)
		}
		if thinking != tt.think {
			t.Errorf("extractThinking(%q): thinking=%q, want %q", tt.input, thinking, tt.think)
		}
	}
}

func TestParseJSON(t *testing.T) {
	// Direct JSON
	result, err := parseJSON(`{"key": "value"}`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result["key"] != "value" {
		t.Errorf("expected 'value', got %v", result["key"])
	}
}

func TestParseJSONCodeFence(t *testing.T) {
	input := "Some text\n```json\n{\"key\": \"value\"}\n```\nMore text"
	result, err := parseJSON(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result["key"] != "value" {
		t.Errorf("expected 'value', got %v", result["key"])
	}
}

func TestParseJSONExtract(t *testing.T) {
	input := "Here is the result: {\"key\": \"value\"} and more"
	result, err := parseJSON(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result["key"] != "value" {
		t.Errorf("expected 'value', got %v", result["key"])
	}
}

func TestParseJSONEmpty(t *testing.T) {
	_, err := parseJSON("")
	if err == nil {
		t.Error("expected error for empty content")
	}
}

func TestParseJSONInvalid(t *testing.T) {
	_, err := parseJSON("not json at all")
	if err == nil {
		t.Error("expected error for invalid content")
	}
}

func TestTruncate(t *testing.T) {
	if truncate("short", 10) != "short" {
		t.Error("expected no truncation for short string")
	}
	if len(truncate("this is a longer string", 5)) != 5 {
		t.Error("expected truncation to 5 chars")
	}
}

func TestClientConfig(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	client := &Client{Config: cfg, available: false}
	if client.Config.Model != "aegis-v2" {
		t.Errorf("expected default model, got %s", client.Config.Model)
	}
}
