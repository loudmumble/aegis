package cmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func resetCmdFlags() {
	rootCmd.Flags().Set("help", "false")
	for _, cmd := range rootCmd.Commands() {
		cmd.Flags().Set("help", "false")
		cmd.Flags().VisitAll(func(f *pflag.Flag) {
			f.Value.Set(f.DefValue)
		})
	}
	// Reset analyze command flags explicitly to prevent state leaks
	if c, _, err := rootCmd.Find([]string{"analyze"}); err == nil {
		c.Flags().Set("pattern", "agent")
		c.Flags().Set("skip-llm", "true")
		c.Flags().Set("config", "")
		c.Flags().Set("verbose", "false")
	}
	// Reset generate flags
	if c, _, err := rootCmd.Find([]string{"generate"}); err == nil {
		c.Flags().Set("pattern", "agent")
	}
	// Reset monitor flags
	if c, _, err := rootCmd.Find([]string{"monitor"}); err == nil {
		c.Flags().Set("interface", "any")
		c.Flags().Set("filter", "tcp")
		c.Flags().Set("interval", "10")
		c.Flags().Set("config", "")
		c.Flags().Set("skip-llm", "false")
		c.Flags().Set("verbose", "false")
	}
	// Reset serve flags
	if c, _, err := rootCmd.Find([]string{"serve"}); err == nil {
		c.Flags().Set("addr", "127.0.0.1:8080")
	}
	// Reset config flags
	if c, _, err := rootCmd.Find([]string{"config"}); err == nil {
		c.Flags().Set("file", "")
	}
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

// === Root command tests ===

func TestVersion(t *testing.T) {
	stdout, _, err := executeCmd("version")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "aegis v") {
		t.Errorf("expected version output, got: %s", stdout)
	}
}

func TestHelp(t *testing.T) {
	stdout, _, err := executeCmd("--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "aegis") {
		t.Errorf("expected help output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "Available Commands") {
		t.Errorf("expected 'Available Commands' in help, got: %s", stdout)
	}
}

func TestRootCmdUse(t *testing.T) {
	if rootCmd.Use != "aegis" {
		t.Errorf("expected root cmd use 'aegis', got %q", rootCmd.Use)
	}
}

func TestRootCmdShort(t *testing.T) {
	if rootCmd.Short == "" {
		t.Error("root cmd short description is empty")
	}
}

func TestRootCmdLong(t *testing.T) {
	if rootCmd.Long == "" {
		t.Error("root cmd long description is empty")
	}
}

func TestGetRootCmd(t *testing.T) {
	cmd := GetRootCmd()
	if cmd == nil {
		t.Fatal("GetRootCmd returned nil")
	}
	if cmd != rootCmd {
		t.Error("GetRootCmd should return rootCmd")
	}
}

func TestVersionString(t *testing.T) {
	if version == "" {
		t.Error("version string is empty")
	}
}

// === Subcommand existence tests ===

func TestSubcommandExists(t *testing.T) {
	expected := map[string]bool{
		"analyze":  false,
		"generate": false,
		"rules":    false,
		"monitor":  false,
		"serve":    false,
		"mcp":      false,
		"config":   false,
		"version":  false,
	}
	for _, cmd := range rootCmd.Commands() {
		if _, ok := expected[cmd.Name()]; ok {
			expected[cmd.Name()] = true
		}
	}
	for name, found := range expected {
		if !found {
			t.Errorf("subcommand %q not registered", name)
		}
	}
}

// === Analyze command tests ===

func TestAnalyzeHelp(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "analyze") {
		t.Errorf("expected analyze in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--pattern") {
		t.Errorf("expected --pattern flag, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--skip-llm") {
		t.Errorf("expected --skip-llm flag, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--config") {
		t.Errorf("expected --config flag, got: %s", stdout)
	}
}

func TestAnalyzeAgent(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--pattern", "agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "agent") {
		t.Errorf("expected agent pattern in output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "Flows:") {
		t.Errorf("expected Flows count in output, got: %s", stdout)
	}
}

func TestAnalyzeHuman(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--pattern", "human")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "human") {
		t.Errorf("expected human pattern in output, got: %s", stdout)
	}
}

func TestAnalyzeMixed(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--pattern", "mixed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "mixed") {
		t.Errorf("expected mixed pattern in output, got: %s", stdout)
	}
}

func TestAnalyzeVerbose(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--pattern", "agent", "--verbose")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Verbose mode should include JSON output
	if !strings.Contains(stdout, "flows_extracted") {
		t.Errorf("expected JSON output in verbose mode, got: %s", stdout)
	}
}

func TestAnalyzeDefaultPattern(t *testing.T) {
	stdout, _, err := executeCmd("analyze")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "agent") {
		t.Errorf("expected default agent pattern, got: %s", stdout)
	}
}

func TestAnalyzeCadenceOutput(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--pattern", "agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Cadence Classification") {
		t.Errorf("expected cadence classification output, got: %s", stdout)
	}
}

func TestAnalyzeShowsRuleStatus(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--pattern", "agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should show either rule matches or "No rules triggered"
	hasRules := strings.Contains(stdout, "Rule Matches") || strings.Contains(stdout, "No rules triggered")
	if !hasRules {
		t.Errorf("expected rule status in output, got: %s", stdout)
	}
}

// === Generate command tests ===

func TestGenerateHelp(t *testing.T) {
	stdout, _, err := executeCmd("generate", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "generate") {
		t.Errorf("expected generate in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--pattern") {
		t.Errorf("expected --pattern flag, got: %s", stdout)
	}
}

func TestGenerateAgent(t *testing.T) {
	stdout, _, err := executeCmd("generate", "--pattern", "agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "agent") {
		t.Errorf("expected agent in output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "Flows:") {
		t.Errorf("expected Flows count, got: %s", stdout)
	}
}

func TestGenerateHuman(t *testing.T) {
	stdout, _, err := executeCmd("generate", "--pattern", "human")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "human") {
		t.Errorf("expected human in output, got: %s", stdout)
	}
}

func TestGenerateMixed(t *testing.T) {
	stdout, _, err := executeCmd("generate", "--pattern", "mixed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "mixed") {
		t.Errorf("expected mixed in output, got: %s", stdout)
	}
}

func TestGenerateShowsFlowDetails(t *testing.T) {
	stdout, _, err := executeCmd("generate", "--pattern", "agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Flow 1:") {
		t.Errorf("expected flow details, got: %s", stdout)
	}
	if !strings.Contains(stdout, "packets") {
		t.Errorf("expected packet count in flow details, got: %s", stdout)
	}
}

func TestGenerateShowsRunCommand(t *testing.T) {
	stdout, _, err := executeCmd("generate", "--pattern", "agent")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Run: aegis analyze") {
		t.Errorf("expected run suggestion, got: %s", stdout)
	}
}

// === Rules command tests ===

func TestRulesHelp(t *testing.T) {
	stdout, _, err := executeCmd("rules", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "rules") {
		t.Errorf("expected rules in help, got: %s", stdout)
	}
}

func TestRulesOutput(t *testing.T) {
	stdout, _, err := executeCmd("rules")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Detection Rules") {
		t.Errorf("expected Detection Rules header, got: %s", stdout)
	}
	if !strings.Contains(stdout, "rules loaded") {
		t.Errorf("expected rules count, got: %s", stdout)
	}
}

func TestRulesShowsSeverity(t *testing.T) {
	stdout, _, err := executeCmd("rules")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Severity") {
		t.Errorf("expected Severity column, got: %s", stdout)
	}
}

func TestRulesShowsID(t *testing.T) {
	stdout, _, err := executeCmd("rules")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "ID") {
		t.Errorf("expected ID column, got: %s", stdout)
	}
}

// === Monitor command tests ===

func TestMonitorHelp(t *testing.T) {
	stdout, _, err := executeCmd("monitor", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "monitor") {
		t.Errorf("expected monitor in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--interface") {
		t.Errorf("expected --interface flag, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--filter") {
		t.Errorf("expected --filter flag, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--interval") {
		t.Errorf("expected --interval flag, got: %s", stdout)
	}
}

func TestMonitorRun(t *testing.T) {
	stdout, _, err := executeCmd("monitor")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Live Monitor") {
		t.Errorf("expected Live Monitor header, got: %s", stdout)
	}
	if !strings.Contains(stdout, "Interface:") {
		t.Errorf("expected interface info, got: %s", stdout)
	}
}

func TestMonitorCustomInterface(t *testing.T) {
	stdout, _, err := executeCmd("monitor", "--interface", "eth0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "eth0") {
		t.Errorf("expected eth0 in output, got: %s", stdout)
	}
}

func TestMonitorCustomFilter(t *testing.T) {
	stdout, _, err := executeCmd("monitor", "--filter", "udp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "udp") {
		t.Errorf("expected udp filter in output, got: %s", stdout)
	}
}

// === Serve command tests ===

func TestServeHelp(t *testing.T) {
	stdout, _, err := executeCmd("serve", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "serve") {
		t.Errorf("expected serve in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--addr") {
		t.Errorf("expected --addr flag, got: %s", stdout)
	}
}

// === MCP command tests ===

func TestMcpHelp(t *testing.T) {
	stdout, _, err := executeCmd("mcp", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "mcp") {
		t.Errorf("expected mcp in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "MCP") {
		t.Errorf("expected MCP in help, got: %s", stdout)
	}
}

// === Config command tests ===

func TestConfigHelp(t *testing.T) {
	stdout, _, err := executeCmd("config", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "config") {
		t.Errorf("expected config in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--file") {
		t.Errorf("expected --file flag, got: %s", stdout)
	}
}

func TestConfigDefault(t *testing.T) {
	stdout, _, err := executeCmd("config")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should contain JSON config output
	if !strings.Contains(stdout, "ollama") {
		t.Errorf("expected ollama in config output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "capture") {
		t.Errorf("expected capture in config output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "cadence") {
		t.Errorf("expected cadence in config output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "rules") {
		t.Errorf("expected rules in config output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "alerts") {
		t.Errorf("expected alerts in config output, got: %s", stdout)
	}
}

func TestConfigIsValidJSON(t *testing.T) {
	stdout, _, err := executeCmd("config")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	trimmed := strings.TrimSpace(stdout)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		t.Errorf("expected JSON object, got: %s", trimmed[:min(100, len(trimmed))])
	}
}

func TestConfigFromFileMissing(t *testing.T) {
	_, _, err := executeCmd("config", "--file", "/nonexistent/config.json")
	if err == nil {
		t.Error("expected error for missing config file")
	}
}

// === Help description tests ===

func TestHelpContainsIDS(t *testing.T) {
	stdout, _, _ := executeCmd("--help")
	lower := strings.ToLower(stdout)
	if !strings.Contains(lower, "agentic") {
		t.Errorf("expected 'agentic' in help, got: %s", stdout)
	}
}

func TestHelpContainsCadence(t *testing.T) {
	stdout, _, _ := executeCmd("--help")
	lower := strings.ToLower(stdout)
	if !strings.Contains(lower, "cadence") {
		t.Errorf("expected 'cadence' in help, got: %s", stdout)
	}
}

func TestHelpContainsMCP(t *testing.T) {
	stdout, _, _ := executeCmd("--help")
	if !strings.Contains(stdout, "MCP") {
		t.Errorf("expected MCP in help, got: %s", stdout)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
