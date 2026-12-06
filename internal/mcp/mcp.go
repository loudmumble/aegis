// Package mcp provides the MCP stdio server for Aegis.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
	"github.com/loudmumble/aegis/internal/llm"
)

// ServerVersion is the MCP server version.
const ServerVersion = "0.3.0"

// Tool definitions for MCP.
var tools = []map[string]interface{}{
	{
		"name":        "analyze",
		"description": "Analyze a PCAP file (or synthetic traffic pattern) for agentic traffic patterns using cadence analysis, rule evaluation, and optional LLM threat reasoning.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"pcap_path": map[string]interface{}{
					"type":        "string",
					"description": "Optional path to a PCAP file within AEGIS_WORKSPACE_DIR to analyze.",
				},
				"pattern": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"agent", "human", "mixed"},
					"description": "Synthetic traffic pattern to analyze when pcap_path is omitted.",
					"default":     "agent",
				},
				"skip_llm": map[string]interface{}{
					"type":        "boolean",
					"description": "Skip LLM threat analysis (cadence + rules only).",
					"default":     true,
				},
			},
			"required": []string{},
		},
	},
	{
		"name":        "generate",
		"description": "Generate synthetic network flow data (or a real PCAP file within AEGIS_WORKSPACE_DIR) for testing cadence detection.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"pattern": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"agent", "human", "mixed"},
					"description": "Traffic pattern to simulate.",
					"default":     "agent",
				},
				"output": map[string]interface{}{
					"type":        "string",
					"description": "Optional output PCAP file path confined to AEGIS_WORKSPACE_DIR.",
				},
			},
			"required": []string{},
		},
	},
	{
		"name":        "rules",
		"description": "List all loaded Aegis detection rules (built-in + custom).",
		"inputSchema": map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
			"required":   []string{},
		},
	},
}

func resolveConfinedPath(userPath string) (string, error) {
	ws := os.Getenv("AEGIS_WORKSPACE_DIR")
	if ws == "" {
		ws = "./aegis-data"
	}
	absRoot, err := filepath.Abs(ws)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absRoot, 0o700); err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}

	candidate := userPath
	if !filepath.IsAbs(candidate) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		candidate = filepath.Join(cwd, candidate)
	}
	cleanCandidate := filepath.Clean(candidate)

	// Evaluate symlinks on existing parent to block symlink escapes
	parent := filepath.Dir(cleanCandidate)
	if realParent, err := filepath.EvalSymlinks(parent); err == nil {
		cleanCandidate = filepath.Join(realParent, filepath.Base(cleanCandidate))
	}

	rel, err := filepath.Rel(realRoot, cleanCandidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path %q escapes allowed workspace directory %q", userPath, realRoot)
	}
	return cleanCandidate, nil
}

// RunServer runs the MCP stdio server.
func RunServer(reader io.Reader, writer io.Writer) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		var request map[string]interface{}
		if err := json.Unmarshal([]byte(line), &request); err != nil {
			writeError(writer, nil, -32700, "Parse error")
			continue
		}

		method, _ := request["method"].(string)
		id, hasID := request["id"]

		switch method {
		case "initialize":
			writeResult(writer, id, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo": map[string]interface{}{
					"name":    "aegis",
					"version": ServerVersion,
				},
			})

		case "notifications/initialized":
			// No response needed

		case "tools/list":
			writeResult(writer, id, map[string]interface{}{
				"tools": tools,
			})

		case "tools/call":
			params, _ := request["params"].(map[string]interface{})
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]interface{})
			if args == nil {
				args = make(map[string]interface{})
			}

			result, err := callTool(name, args)
			if err != nil {
				writeResult(writer, id, map[string]interface{}{
					"isError": true,
					"content": []map[string]interface{}{
						{"type": "text", "text": fmt.Sprintf("Error: %v", err)},
					},
				})
			} else {
				resultJSON, _ := json.MarshalIndent(result, "", "  ")
				writeResult(writer, id, map[string]interface{}{
					"content": []map[string]interface{}{
						{"type": "text", "text": string(resultJSON)},
					},
				})
			}

		default:
			// Ignore JSON-RPC notifications (no id) per specification
			if !hasID || id == nil {
				continue
			}
			writeError(writer, id, -32601, fmt.Sprintf("Method not found: %s", method))
		}
	}

	return scanner.Err()
}

func callTool(name string, args map[string]interface{}) (map[string]interface{}, error) {
	switch name {
	case "analyze":
		return runAnalyze(args)
	case "generate":
		return runGenerate(args)
	case "rules":
		return runRules(args)
	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

func runAnalyze(args map[string]interface{}) (map[string]interface{}, error) {
	cfg := config.DefaultConfig()
	pcapPath, _ := args["pcap_path"].(string)
	pattern, _ := args["pattern"].(string)
	if pattern == "" {
		pattern = "agent"
	}
	skipLLM := true
	if v, ok := args["skip_llm"].(bool); ok {
		skipLLM = v
	}

	var flows []*capture.NetworkFlow
	var err error
	if pcapPath != "" {
		confined, err := resolveConfinedPath(pcapPath)
		if err != nil {
			return nil, err
		}
		tracker := capture.NewFlowTracker(cfg.Capture.FlowTimeout)
		flows, err = capture.ReadPCAP(confined, tracker)
		if err != nil {
			return nil, err
		}
	} else {
		capture.ResetPseudoSeed()
		flows, err = capture.GenerateTestFlows(pattern)
		if err != nil {
			return nil, err
		}
	}

	if len(flows) == 0 {
		return map[string]interface{}{
			"status":  "completed",
			"message": "No flows extracted.",
			"flows":   0,
		}, nil
	}

	totalPkts := 0
	for _, f := range flows {
		totalPkts += f.PacketCount()
	}

	// Cadence analysis
	analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
	cadenceResults := analyzer.AnalyzeFlows(flows)

	cadenceSummary := map[string]int{}
	var suspicious []*detection.CadenceResult
	for _, r := range cadenceResults {
		cadenceSummary[string(r.Classification)]++
		if r.Classification == detection.ClassificationAgent || r.Classification == detection.ClassificationMixed {
			suspicious = append(suspicious, r)
		}
	}

	// Rule evaluation (built-in + custom) + deterministic intent correlation
	engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
	ruleMatches := engine.EvaluateAll(cadenceResults, flows)
	intentChains := detection.CorrelateIntentChains(cadenceResults, flows)

	ruleMatchData := make([]map[string]interface{}, 0, len(ruleMatches))
	for _, m := range ruleMatches {
		ruleMatchData = append(ruleMatchData, m.ToDict())
	}

	// Optional LLM threat analysis
	var threatData map[string]interface{}
	if !skipLLM && len(suspicious) > 0 {
		client := llm.NewClient(cfg.Ollama)
		if client.IsAvailable() {
			ctxText := detection.BuildAnalysisContext(suspicious, cadenceResults, flows)
			if parsed, err := client.GenerateJSON(ctxText, detection.ThreatAnalysisSystemPrompt, cfg.Ollama.Model); err == nil {
				v := detection.ParseThreatVerdict(parsed)
				threatData = v.ToDict()
			}
		}
	}

	resp := map[string]interface{}{
		"status":                 "completed",
		"pattern":                pattern,
		"flows_extracted":        len(flows),
		"total_packets":          totalPkts,
		"cadence_classification": cadenceSummary,
		"suspicious_flows":       len(suspicious),
		"rule_matches":           ruleMatchData,
		"intent_chains":          intentChains,
		"alerts_generated":       len(ruleMatches) + len(intentChains),
	}
	if pcapPath != "" {
		resp["pcap_path"] = pcapPath
	}
	if threatData != nil {
		resp["threat_verdict"] = threatData
	}
	return resp, nil
}

func runGenerate(args map[string]interface{}) (map[string]interface{}, error) {
	pattern, _ := args["pattern"].(string)
	if pattern == "" {
		pattern = "agent"
	}
	output, _ := args["output"].(string)

	capture.ResetPseudoSeed()
	var flows []*capture.NetworkFlow
	var err error
	var confinedOut string

	if output != "" {
		confinedOut, err = resolveConfinedPath(output)
		if err != nil {
			return nil, err
		}
		flows, err = capture.WriteTestPCAP(confinedOut, pattern)
		if err != nil {
			return nil, err
		}
	} else {
		flows, err = capture.GenerateTestFlows(pattern)
		if err != nil {
			return nil, err
		}
	}

	totalPkts := 0
	for _, f := range flows {
		totalPkts += f.PacketCount()
	}

	resp := map[string]interface{}{
		"status":        "completed",
		"pattern":       pattern,
		"flows":         len(flows),
		"total_packets": totalPkts,
	}
	if confinedOut != "" {
		resp["output_path"] = confinedOut
	}
	return resp, nil
}

func runRules(args map[string]interface{}) (map[string]interface{}, error) {
	cfg := config.DefaultConfig()
	engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
	rulesList := make([]map[string]interface{}, 0, len(engine.Rules))
	for _, r := range engine.Rules {
		rulesList = append(rulesList, map[string]interface{}{
			"id":       r.ID,
			"name":     r.Name,
			"severity": r.Severity,
			"tags":     r.Tags,
			"enabled":  r.Enabled,
		})
	}
	return map[string]interface{}{
		"rules": rulesList,
		"total": len(rulesList),
	}, nil
}

func writeResult(writer io.Writer, id interface{}, result interface{}) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintf(writer, "%s\n", data)
}

func writeError(writer io.Writer, id interface{}, code int, message string) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintf(writer, "%s\n", data)
}

// RunStdio starts the MCP server reading from stdin and writing to stdout.
func RunStdio() error {
	return RunServer(os.Stdin, os.Stdout)
}
