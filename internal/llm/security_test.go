package llm

import (
	"testing"

	"github.com/loudmumble/aegis/internal/config"
)

func TestExtractThinkingReversedTagsNoPanic(t *testing.T) {
	content, thinking := extractThinking("</think><think>inner</think>final")
	if thinking != "inner" || content != "final" {
		t.Errorf("unexpected result: content=%q thinking=%q", content, thinking)
	}
	content2, thinking2 := extractThinking("</think><think>unclosed")
	if content2 != "" || thinking2 != "unclosed" {
		t.Errorf("unexpected unclosed result: content=%q thinking=%q", content2, thinking2)
	}
}

func TestInvalidOllamaSchemeRejected(t *testing.T) {
	cfg := config.DefaultOllamaConfig()
	cfg.BaseURL = "file:///etc/passwd"
	c := NewClient(cfg)
	if c.IsAvailable() {
		t.Error("expected file:// Ollama URL to be rejected")
	}
}
