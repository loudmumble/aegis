// Package mcp provides the MCP stdio server for Aegis.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/loudmumble/aegis/internal/capture"
	"github.com/loudmumble/aegis/internal/config"
	"github.com/loudmumble/aegis/internal/detection"
)

// Version is the MCP server version.
const ServerVersion = "0.3.0"

// Tool definitions for MCP.
var tools = []map[string]interface{}{
	{
		"name":        "analyze",
		"description": "Analyze synthetic network flows for agentic traffic patterns using cadence analysis and rule evaluation.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"pattern": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"agent", "human", "mixed"},
					"description": "Traffic pattern to analyze.",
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
		"description": "Generate synthetic network flow data for testing cadence detection.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"pattern": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"agent", "human", "mixed"},
					"description": "Traffic pattern to simulate.",
					"default":     "agent",
				},
			},
			"required": []string{},
		},
	},
	{
		"name":        "rules",
		"description": "List all loaded Aegis detection rules.",
		"inputSchema": map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
			"required":   []string{},
		},
	},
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
		id := request["id"]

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
	pattern, _ := args["pattern"].(string)
	if pattern == "" {
		pattern = "agent"
	}

	capture.ResetPseudoSeed()
	flows, err := capture.GenerateTestFlows(pattern)
	if err != nil {
		return nil, err
	}

	if len(flows) == 0 {
		return map[string]interface{}{
			"status":  "completed",
			"message": "No flows generated.",
			"flows":   0,
		}, nil
	}

	cfg := config.DefaultConfig()

	totalPkts := 0
	for _, f := range flows {
		totalPkts += f.PacketCount()
	}

	// Cadence analysis
	analyzer := detection.NewCadenceAnalyzer(cfg.Cadence)
	cadenceResults := analyzer.AnalyzeFlows(flows)

	cadenceSummary := map[string]int{}
	for _, r := range cadenceResults {
		cadenceSummary[string(r.Classification)]++
	}

	suspiciousCount := 0
	for _, r := range cadenceResults {
		if r.Classification == detection.ClassificationAgent || r.Classification == detection.ClassificationMixed {
			suspiciousCount++
		}
	}

	// Rule evaluation
	engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
	ruleMatches := engine.EvaluateAll(cadenceResults, flows)

	ruleMatchData := make([]map[string]interface{}, 0, len(ruleMatches))
	for _, m := range ruleMatches {
		ruleMatchData = append(ruleMatchData, m.ToDict())
	}

	return map[string]interface{}{
		"status":                 "completed",
		"pattern":                pattern,
		"flows_extracted":        len(flows),
		"total_packets":          totalPkts,
		"cadence_classification": cadenceSummary,
		"suspicious_flows":       suspiciousCount,
		"rule_matches":           ruleMatchData,
		"alerts_generated":       len(ruleMatches),
	}, nil
}

func runGenerate(args map[string]interface{}) (map[string]interface{}, error) {
	pattern, _ := args["pattern"].(string)
	if pattern == "" {
		pattern = "agent"
	}

	capture.ResetPseudoSeed()
	flows, err := capture.GenerateTestFlows(pattern)
	if err != nil {
		return nil, err
	}

	totalPkts := 0
	for _, f := range flows {
		totalPkts += f.PacketCount()
	}

	return map[string]interface{}{
		"status":        "completed",
		"pattern":       pattern,
		"flows":         len(flows),
		"total_packets": totalPkts,
	}, nil
}

func runRules(args map[string]interface{}) (map[string]interface{}, error) {
	rules := detection.BuiltinRules()
	rulesList := make([]map[string]interface{}, 0, len(rules))
	for _, r := range rules {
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
