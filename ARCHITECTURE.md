# Aegis Architecture

Aegis is a passive analysis pipeline. It turns packet timing metadata into per-flow cadence features, evaluates rules over them, optionally asks an LLM for a threat narrative, and emits alerts. It never reads payload bytes.

```text
  pcap / pcapng file ──┐
  tcpdump -w - (live) ─┼─► capture ──► detection.CadenceAnalyzer ──► detection.RuleEngine
  synthetic generator ─┘   (decode,        (IAT stats, regularity,       (built-in + custom
                            flows)          periodicity, transition,      YAML/JSON rules)
                                            profile matching)                   │
                                                                                ▼
                         alerting.AlertPipeline ◄── pipeline.Run ──► llm (Ollama, only if
                         (console, JSONL,             │                suspicious flows)
                          webhook)                    ▼
                                              analyses.jsonl ──► api (read-only dashboard)
```

## Packages

| Package | Responsibility |
|---|---|
| `cmd/aegis/cmd` | Cobra CLI: `analyze`, `generate`, `monitor`, `rules`, `config`, `serve`, `mcp`, `version` |
| `internal/capture` | pcap/pcapng readers, link-layer/IP/TCP/UDP decoding, pcap writer, flow tracking (`FlowTracker`), synthetic traffic generator |
| `internal/detection` | `CadenceAnalyzer` (features, classification, profiles), `RuleEngine` (built-in and custom rules, validation), LLM prompt and verdict parsing |
| `internal/pipeline` | Runs the phases in order for a set of flows. Shared by the CLI, the monitor and MCP. Pure: it builds alerts but does not route them. |
| `internal/alerting` | Builds one alert per flow from the rule matches; routes alerts to the console, JSONL and webhook, and reports delivery errors |
| `internal/llm` | Minimal Ollama client (`/api/tags`, `/api/chat`), with JSON extraction from fenced or `<think>`-prefixed replies |
| `internal/monitor` | Live loop: reads a pcap stream, analyzes on an interval, deduplicates (flow, rule) alerts, keeps pcap segments for alerting intervals |
| `internal/api` | Read-only HTTP dashboard and API that re-read the JSONL logs |
| `internal/mcp` | MCP stdio server exposing `analyze`, `generate` and `rules` |
| `internal/config` | Defaults, then YAML/JSON file, then environment overrides; strict key checking and validation |
| `internal/version` | The single version string |

## Flow model

- Flows are keyed by a canonical (sorted) 5-tuple, so both directions share a key.
- **Roles.** The client is the sender of the first SYN, or the receiver of a SYN-ACK. When the handshake wasn't captured, the higher (ephemeral) port is the client. `forward` means client→server and `reverse` means server→client.
- **Timed packets** are server→client packets with a non-zero L4 payload, so ACKs and handshake packets don't distort timing. If there are fewer than `min_packets_for_analysis` of them, Aegis times payload packets in both directions instead.
- Payload length comes from the IP header length, so snaplen-truncated captures (`-s 96`) are measured correctly.
- After FIN/RST, the trailing teardown packets stay with the closed flow, and a new SYN on the same 5-tuple starts a new flow. Idle flows expire after `flow_timeout`.

## Classification

If a human→agent transition is detected, the flow is `mixed`. Otherwise a weighted score is accumulated:

| Evidence | Points to |
|---|---|
| CV < `human_jitter_threshold` (+0.30), or < 2× it (+0.15) | agent |
| CV > 0.8 | human (+0.25) |
| regularity ≥ `agent_regularity_threshold` | agent (+0.25) |
| regularity < 0.3 | human (+0.20) |
| periodicity > 0.5 | agent (+0.20) |
| periodicity < 0.15 | human (+0.15) |
| best LLM or C2 profile similarity > 0.5 | agent (+0.20) |
| mean IAT 15–80 ms with std < 20 ms | agent (+0.15) |
| mean IAT 0.5–10 s with CV < 0.35 | agent (+0.20) |
| more than 3 gaps over 5 s with CV > 0.35 | human (+0.20) |
| no gaps over 5 s in a session with more than 50 IATs | agent (+0.10) |

The larger score wins, and confidence is that score's share of the total, capped at 0.95. A total below 0.1 gives `unknown`.

## Extension points

- **Timing profiles**: files in `cadence.itt_profiles_dir` (`llm:`/`c2:` maps of `{mean_ms, std_ms}`).
- **Rules**: files in `rules.rules_dir`. See the condition table in the README.
- **Alert outputs**: add a destination to `AlertPipeline.Route`.

## Dependencies

- `github.com/spf13/cobra` for the CLI
- `gopkg.in/yaml.v3` for config, rules and profiles
- Everything else, including the pcap/pcapng parsing, comes from the Go standard library. Builds are CGO-free.
- `tcpdump` (external process), only for `aegis monitor`
