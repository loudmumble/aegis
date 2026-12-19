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
	"github.com/loudmumble/aegis/internal/events"
	"github.com/loudmumble/aegis/internal/ingest"
	"github.com/loudmumble/aegis/internal/pipeline"
	"github.com/loudmumble/aegis/internal/version"
)

// ServerVersion is the MCP server version.
const ServerVersion = version.Version

// Tool definitions for MCP.
var tools = []map[string]interface{}{
	{
		"name":        "analyze",
		"description": "Run the Aegis detectors (LLM egress, agent operator behavior, beaconing, host correlation; optional Ollama threat analysis) on captures or logs: pcap/pcapng, Zeek logs, Suricata EVE JSON, web or auth logs, or a directory of them. Without a path, analyzes a synthetic traffic pattern. Read-only: writes no alert logs and no history store.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"path": map[string]interface{}{
					"type":        "string",
					"description": "File or directory to analyze (pcap, pcapng, Zeek logs, EVE JSON, access or auth logs). If omitted, a synthetic flow for `pattern` is analyzed.",
				},
				"pcap_path": map[string]interface{}{
					"type":        "string",
					"description": "Deprecated alias for path.",
				},
				"pattern": map[string]interface{}{
					"type":        "string",
					"enum":        capture.Patterns,
					"description": "Synthetic traffic pattern (used only when pcap_path is omitted).",
					"default":     "agent",
				},
				"skip_llm": map[string]interface{}{
					"type":        "boolean",
					"description": "Skip LLM threat analysis (cadence + rules only).",
					"default":     true,
				},
				"config_path": map[string]interface{}{
					"type":        "string",
					"description": "Optional Aegis YAML/JSON config file.",
				},
			},
			"required": []string{},
		},
	},
	{
		"name":        "generate",
		"description": "Generate synthetic traffic for a pattern. Writes a pcap file only when `output` is given.",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"pattern": map[string]interface{}{
					"type":        "string",
					"enum":        capture.Patterns,
					"description": "Traffic pattern to simulate.",
					"default":     "agent",
				},
				"output": map[string]interface{}{
					"type":        "string",
					"description": "Optional path for the generated .pcap file.",
				},
				"seed": map[string]interface{}{
					"type":        "integer",
					"description": "RNG seed (default 42).",
				},
			},
			"required": []string{},
		},
	},
	{
		"name":        "rules",
		"description": "List loaded Aegis detection rules (built-in plus custom rules from the configured rules directory).",
		"inputSchema": map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"config_path": map[string]interface{}{
					"type":        "string",
					"description": "Optional Aegis YAML/JSON config file.",
				},
			},
			"required": []string{},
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
		id, hasID := request["id"]
		if !hasID {
			// JSON-RPC notification (e.g. notifications/initialized,
			// notifications/cancelled): never answered.
			continue
		}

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

		case "ping":
			writeResult(writer, id, map[string]interface{}{})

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
					"isError": true,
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

func loadConfig(args map[string]interface{}) (config.AegisConfig, error) {
	path, _ := args["config_path"].(string)
	return config.Load(path)
}

func runAnalyze(args map[string]interface{}) (map[string]interface{}, error) {
	cfg, err := loadConfig(args)
	if err != nil {
		return nil, err
	}
	skipLLM := true
	if v, ok := args["skip_llm"].(bool); ok {
		skipLLM = v
	}

	cfg.Detect.StorePath = "" // read-only: no history store
	var flows []*capture.NetworkFlow
	var set *events.Set
	source := ""
	path, _ := args["path"].(string)
	if path == "" {
		path, _ = args["pcap_path"].(string)
	}
	if path != "" {
		in, err := ingest.Load([]string{path}, ingest.Options{FlowTimeout: cfg.Capture.FlowTimeout})
		if err != nil {
			return nil, err
		}
		if in.Events.Empty() {
			for _, f := range in.Files {
				if f.Error != "" {
					return nil, fmt.Errorf("%s: %s", f.Path, f.Error)
				}
			}
			return nil, fmt.Errorf("%s: no usable records", path)
		}
		set, flows = in.Events, in.Flows
		source = path
	} else {
		pattern, _ := args["pattern"].(string)
		if pattern == "" {
			pattern = "agent"
		}
		flows, err = capture.GenerateTestFlows(pattern)
		if err != nil {
			return nil, err
		}
		source = "synthetic:" + pattern
		set = ingest.FlowsToEvents(flows, source)
	}

	res, err := pipeline.RunEvents(set, flows, cfg, pipeline.Options{SkipLLM: skipLLM, Source: source})
	if err != nil {
		return nil, err
	}
	out := res.Summary()
	out["status"] = "completed"
	return out, nil
}

func runGenerate(args map[string]interface{}) (map[string]interface{}, error) {
	pattern, _ := args["pattern"].(string)
	if pattern == "" {
		pattern = "agent"
	}
	seed := capture.DefaultSeed
	if v, ok := args["seed"].(float64); ok {
		seed = int64(v)
	}
	pkts, err := capture.GeneratePackets(pattern, seed)
	if err != nil {
		return nil, err
	}
	out := map[string]interface{}{
		"status":        "completed",
		"pattern":       pattern,
		"seed":          seed,
		"total_packets": len(pkts),
	}
	if path, _ := args["output"].(string); path != "" {
		if err := capture.WritePcapFile(path, pkts); err != nil {
			return nil, err
		}
		out["output"] = path
	}
	return out, nil
}

func runRules(args map[string]interface{}) (map[string]interface{}, error) {
	cfg, err := loadConfig(args)
	if err != nil {
		return nil, err
	}
	engine := detection.NewRuleEngine(cfg.Rules.RulesDir, cfg.Rules.BuiltinEnabled)
	rulesList := make([]map[string]interface{}, 0, len(engine.Rules))
	for _, r := range engine.Rules {
		rulesList = append(rulesList, map[string]interface{}{
			"id":       r.ID,
			"name":     r.Name,
			"severity": r.Severity,
			"tags":     r.Tags,
			"enabled":  r.Enabled,
			"source":   r.Source,
		})
	}
	out := map[string]interface{}{"rules": rulesList, "total": len(rulesList)}
	if len(engine.LoadErrors) > 0 {
		errs := make([]string, 0, len(engine.LoadErrors))
		for _, e := range engine.LoadErrors {
			errs = append(errs, e.Error())
		}
		out["load_errors"] = errs
	}
	return out, nil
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
