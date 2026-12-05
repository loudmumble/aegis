// Package llm provides the Ollama LLM client for threat analysis.
package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/loudmumble/aegis/internal/config"
)

const maxLLMResponseBytes = 10 << 20 // 10 MiB

func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid Ollama base URL: %q", raw)
	}
	return nil
}

// Response represents an LLM response.
type Response struct {
	Content    string `json:"content"`
	Model      string `json:"model"`
	TokensUsed int    `json:"tokens_used"`
	Thinking   string `json:"thinking"`
	Backend    string `json:"backend"`
}

// Client is the Ollama LLM client.
type Client struct {
	Config     config.OllamaConfig
	httpClient *http.Client
	available  bool
}

// NewClient creates a new LLM client.
func NewClient(cfg config.OllamaConfig) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 120
	}
	c := &Client{
		Config: cfg,
		httpClient: &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	c.checkAvailability()
	return c
}

func (c *Client) checkAvailability() {
	if err := validateBaseURL(c.Config.BaseURL); err != nil {
		c.available = false
		return
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(strings.TrimRight(c.Config.BaseURL, "/") + "/api/tags")
	if err != nil {
		c.available = false
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	c.available = resp.StatusCode == 200
}

// IsAvailable returns whether the Ollama backend is reachable.
func (c *Client) IsAvailable() bool {
	return c.available
}

// Generate sends a prompt to the LLM and returns the response.
func (c *Client) Generate(prompt, system, model string, timeout, maxTokens int) (*Response, error) {
	if !c.available {
		return nil, fmt.Errorf("Ollama not available at %s", c.Config.BaseURL)
	}

	if model == "" {
		model = c.Config.Model
	}
	if timeout == 0 {
		timeout = c.Config.Timeout
	}
	if maxTokens == 0 {
		maxTokens = c.Config.MaxTokens
	}

	messages := make([]map[string]string, 0, 2)
	if system != "" {
		messages = append(messages, map[string]string{"role": "system", "content": system})
	}
	messages = append(messages, map[string]string{"role": "user", "content": prompt})

	body := map[string]interface{}{
		"model":    model,
		"messages": messages,
		"stream":   false,
		"options": map[string]interface{}{
			"temperature": c.Config.Temperature,
			"num_predict": maxTokens,
		},
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", strings.TrimRight(c.Config.BaseURL, "/")+"/api/chat", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := c.httpClient
	if timeout != c.Config.Timeout {
		client = &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("Ollama returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var result map[string]interface{}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return nil, err
	}

	rawContent := ""
	if msg, ok := result["message"].(map[string]interface{}); ok {
		if s, ok := msg["content"].(string); ok {
			rawContent = s
		}
	}

	content, thinking := extractThinking(rawContent)
	tokensUsed := 0
	if ec, ok := result["eval_count"]; ok {
		if f, ok := ec.(float64); ok {
			tokensUsed = int(f)
		}
	}

	return &Response{
		Content:    content,
		Model:      model,
		TokensUsed: tokensUsed,
		Thinking:   thinking,
		Backend:    "ollama",
	}, nil
}

// GenerateJSON sends a prompt and parses the JSON response.
func (c *Client) GenerateJSON(prompt, system, model string) (map[string]interface{}, error) {
	resp, err := c.Generate(prompt, system, model, 0, 0)
	if err != nil {
		return nil, err
	}
	return parseJSON(resp.Content)
}

// Reason uses the reasoning model.
func (c *Client) Reason(prompt, system string) (*Response, error) {
	return c.Generate(prompt, system, c.Config.ReasoningModel, 0, 0)
}

// ListModels returns available models.
func (c *Client) ListModels() ([]map[string]interface{}, error) {
	if !c.available {
		return nil, fmt.Errorf("Ollama not available")
	}

	resp, err := c.httpClient.Get(c.Config.BaseURL + "/api/tags")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, err
	}

	models, ok := result["models"].([]interface{})
	if !ok {
		return nil, nil
	}

	var out []map[string]interface{}
	for _, m := range models {
		if mm, ok := m.(map[string]interface{}); ok {
			mm["backend"] = "ollama"
			out = append(out, mm)
		}
	}
	return out, nil
}

// Benchmark runs a quick benchmark against a model.
func (c *Client) Benchmark(model, prompt string, maxTokens, timeout int) map[string]interface{} {
	if prompt == "" {
		prompt = "Reply OK"
	}
	if maxTokens == 0 {
		maxTokens = 16
	}
	if timeout == 0 {
		timeout = 60
	}

	t0 := time.Now()
	resp, err := c.Generate(prompt, "", model, timeout, maxTokens)
	elapsed := time.Since(t0).Seconds()

	if err != nil {
		return map[string]interface{}{
			"model": model,
			"ok":    false,
			"time":  fmt.Sprintf("%.1f", elapsed),
			"error": err.Error(),
		}
	}

	tps := 0.0
	if elapsed > 0 {
		tps = float64(resp.TokensUsed) / elapsed
	}

	return map[string]interface{}{
		"model":       model,
		"backend":     resp.Backend,
		"ok":          true,
		"time":        fmt.Sprintf("%.1f", elapsed),
		"tokens":      resp.TokensUsed,
		"tok_per_sec": fmt.Sprintf("%.1f", tps),
		"response":    truncate(resp.Content, 100),
	}
}

func extractThinking(content string) (string, string) {
	startIdx := strings.Index(content, "<think>")
	if startIdx < 0 {
		return content, ""
	}
	thinkStart := startIdx + len("<think>")
	rest := content[thinkStart:]
	if relEnd := strings.Index(rest, "</think>"); relEnd >= 0 {
		thinking := strings.TrimSpace(rest[:relEnd])
		after := strings.TrimSpace(rest[relEnd+len("</think>"):])
		return after, thinking
	}
	thinking := strings.TrimSpace(rest)
	return "", thinking
}

func parseJSON(content string) (map[string]interface{}, error) {
	if content == "" {
		return nil, fmt.Errorf("empty content")
	}

	var result map[string]interface{}
	if err := json.Unmarshal([]byte(content), &result); err == nil {
		return result, nil
	}

	// Try extracting from code fence
	for _, fence := range []string{"```json", "```"} {
		if idx := strings.Index(content, fence); idx >= 0 {
			start := idx + len(fence)
			rest := content[start:]
			if endIdx := strings.Index(rest, "```"); endIdx >= 0 {
				if err := json.Unmarshal([]byte(strings.TrimSpace(rest[:endIdx])), &result); err == nil {
					return result, nil
				}
			}
		}
	}

	// Try extracting first JSON object
	firstBrace := strings.Index(content, "{")
	lastBrace := strings.LastIndex(content, "}")
	if firstBrace >= 0 && lastBrace > firstBrace {
		if err := json.Unmarshal([]byte(content[firstBrace:lastBrace+1]), &result); err == nil {
			return result, nil
		}
	}

	return nil, fmt.Errorf("no valid JSON found in response")
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
