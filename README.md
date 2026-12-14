# Aegis — Behavioral IDS for Agentic Attacks

Aegis looks for AI-driven traffic by its timing. It reads packet captures (or captures live), groups packets into flows, and measures the rhythm of each flow's data packets. LLM token streams and automated callbacks tend to arrive at regular intervals, while human-driven sessions are bursty and irregular. Aegis never inspects payloads; it only uses packet timestamps, sizes and headers, so it works on encrypted traffic.

> **Scope and limits.** Aegis's detections are timing heuristics. They work on the synthetic traffic included here and on simple real captures, but they have not been validated against a labeled corpus of real agent traffic. The built-in "model fingerprints" are illustrative, uncalibrated profiles: a match means the timing is *consistent with* a profile, not that a specific model was identified. See [Accuracy and limitations](#accuracy-and-limitations).

## Features

- **pcap and pcapng analysis**: classic pcap (micro/nanosecond, either byte order) and pcapng; Ethernet, VLAN, Linux cooked capture (SLL/SLL2, i.e. `tcpdump -i any`), raw IP and BSD loopback framing; TCP and UDP over IPv4/IPv6.
- **Cadence analysis** of server→client data packets: mean and spread of inter-arrival times (IAT), coefficient of variation (CV), a histogram regularity score, and arrival periodicity.
- **Classification** of each flow as `agent`, `human`, `mixed` (a human→agent handoff inside one session) or `unknown`.
- **Timing-profile matching** against LLM and C2 beacon profiles. The built-ins are placeholders; you can supply your own calibrated profiles.
- **Rule engine**: 9 built-in rules plus custom YAML/JSON rules, which are validated when loaded.
- **Optional LLM threat analysis** via Ollama. It runs only when suspicious flows are found and produces a verdict, intent chains and MITRE technique suggestions.
- **Alerts**: one per flow (deduplicated across rules), sent to the console, a JSONL log and an optional webhook.
- **Live monitoring** through `tcpdump`, with per-interval analysis, alert deduplication and optional retention of pcap segments that triggered alerts.
- **Synthetic pcap generation** (`agent`, `human`, `mixed`, `beacon`) for testing.
- **MCP stdio server** and a **read-only web dashboard**.

## Requirements

- **Go 1.24+** to build from source. The binary is a static, CGO-free build with no libpcap dependency.
- **tcpdump**, only for `aegis monitor`. Live capture needs the privileges tcpdump needs (root or `CAP_NET_RAW`).
- **Ollama** (optional) for LLM threat analysis. Without it, analysis continues with cadence and rules only.

## Installation

```bash
make build            # produces build/aegis (linux, CGO disabled)
./build/aegis --help

# or
go build -o aegis .
```

A prebuilt linux/amd64 binary is committed at `build/aegis`. Rebuild it with `make build` after pulling changes.

## Quick start

```bash
# Generate synthetic captures and analyze them
aegis generate --pattern agent  --output agent.pcap
aegis generate --pattern human  --output human.pcap
aegis generate --pattern mixed  --output mixed.pcap
aegis generate --pattern beacon --output beacon.pcap

aegis analyze agent.pcap --skip-llm     # agent: AEGIS-001/002/006
aegis analyze human.pcap --skip-llm     # human: no rules
aegis analyze mixed.pcap --skip-llm     # mixed: AEGIS-003 (human→agent transition)
aegis analyze beacon.pcap --skip-llm    # agent: AEGIS-008/009 (C2 beaconing)

# Analyze your own capture with LLM threat analysis
aegis analyze capture.pcapng -v
```

## What each command does (and what it writes)

| Command | Purpose | Side effects |
|---|---|---|
| `aegis analyze [PCAP]` | Full pipeline on a capture file. Without a file, analyzes an in-memory synthetic session chosen with `--pattern`. | Prints results; appends alerts to `alerts.json_log_path` and a summary line to `analyses.jsonl` in the same directory (default `./aegis-data/`); POSTs alerts to the webhook if enabled; sends flow statistics (no payloads) to Ollama when suspicious flows exist and `--skip-llm` is not set. |
| `aegis generate` | Writes a synthetic pcap. | Creates `--output` (default `./aegis-data/test.pcap`). |
| `aegis monitor` | Live capture with `tcpdump`, analyzed every `--interval` seconds. | Same alert/log/webhook/LLM effects as `analyze`; with `--preserve`, writes pcap segments to `--pcap-dir` and deletes the ones that raised no alerts. Runs `tcpdump` as a child process. |
| `aegis rules` | Lists built-in and custom rules. | None. Custom rule files that fail validation are reported on stderr. |
| `aegis config` | Prints the effective configuration (defaults, then file, then environment). | None. |
| `aegis serve` | Read-only dashboard and REST API showing the alert and analysis logs. | Listens on `--addr` (default `127.0.0.1:8080`). No authentication. |
| `aegis mcp` | MCP JSON-RPC server on stdio. | `analyze` writes nothing; `generate` writes a file only when `output` is given. |
| `aegis version` | Prints the version. | None. |

## The analysis pipeline

`aegis analyze` (and each `monitor` interval) runs five phases:

1. **Flow extraction.** Packets are grouped into bidirectional flows by 5-tuple. The client is the side that sent the initial SYN. For flows whose start wasn't captured, the client is the side with the higher (ephemeral) port. Teardown packets stay with their flow, and idle flows expire after `capture.flow_timeout` seconds.
2. **Cadence analysis.** Each flow with at least `cadence.min_packets_for_analysis` payload-carrying server→client packets is timed. If there are too few, Aegis falls back to payload packets in both directions. Pure ACKs and handshake packets are never timed. Metrics:
   - **Mean/std IAT and CV** (std ÷ mean).
   - **Regularity**: 1 minus the normalized entropy of the IAT histogram, using bucket width `max(cadence.iat_bucket_ms, 10% of the median IAT)`. A score of 1.0 means all gaps fall in one bucket. It is comparable across time scales.
   - **Periodicity** (reported as `autocorrelation_peak`): peak autocorrelation of the binned packet-arrival signal around the median period. Fixed-interval streams and beacons score high, and Poisson-like human traffic scores near 0.
   - **Transition detection**: a sliding window of `cadence.itt_window_size` IATs finds a switch from irregular timing (window CV > 0.5) to sustained regular timing (CV < 0.2). A detected transition classifies the flow as `mixed`.
   - **Profile matching**: similarity to each LLM and C2 profile is `exp(-d²/4)`, where `d` is the distance of (mean, std) from the profile in units of the profile's std. A profile counts as a match at ≥ 0.5.
3. **Rule evaluation.** All enabled rules are checked against each flow, and every condition in a rule must hold.
4. **LLM threat analysis.** This phase runs only if at least one flow is `agent` or `mixed` and `--skip-llm` is not set. A summary of the suspicious flows' statistics goes to Ollama (`/api/chat`, model `ollama.model`), and the JSON reply is parsed into severity, classification, summary, intent chains, MITRE techniques and recommended actions. If Ollama is unreachable or the call fails, Aegis says so and the run continues.
5. **Alerts.** Rule matches are grouped into one alert per flow at the highest matched severity, filtered by `alerts.min_severity`, and routed to the console, the JSONL log and the webhook. The LLM verdict, if there is one, is attached to each alert.

## Built-in rules

| ID | Severity | Fires when |
|---|---|---|
| AEGIS-001 | medium | classification `agent`, confidence ≥ 0.6, mean IAT 15–80 ms, CV ≤ 0.3 |
| AEGIS-002 | high | classification `agent`, confidence ≥ 0.8, an LLM profile matched |
| AEGIS-003 | high | classification `mixed` with a detected human→agent transition |
| AEGIS-004 | high | classification `agent`, confidence ≥ 0.6, duration ≥ 120 s, ≥ 200 packets |
| AEGIS-005 | medium | regularity ≥ 0.9 and CV ≤ 0.1 |
| AEGIS-006 | medium | an LLM profile matched with similarity ≥ 0.7 |
| AEGIS-007 | critical | classification `agent`, confidence ≥ 0.6, ≥ 1,000,000 bytes total |
| AEGIS-008 | high | mean IAT 0.5–10 s, CV ≤ 0.3, regularity ≥ 0.5 (C2 beaconing) |
| AEGIS-009 | high | periodicity ≥ 0.5, mean IAT 0.5–10 s, CV ≤ 0.5 (periodic callbacks) |

## Custom rules

Put `*.yaml`, `*.yml` or `*.json` files in `rules.rules_dir` (default `./aegis-data/rules`). A file may hold a single rule or a list of rules. `enabled` defaults to `true`. A rule with a missing ID, an invalid severity, no conditions, an unknown condition name or a wrongly typed value is rejected and reported, not silently ignored. See [`examples/rules/example.yaml`](examples/rules/example.yaml).

| Condition | Type | Meaning |
|---|---|---|
| `classification` | string | `agent`, `human`, `mixed` or `unknown` |
| `min_confidence` | number | classification confidence ≥ value |
| `mean_iat_range` | `[low, high]` | mean IAT (ms) within range |
| `cv_max` | number | CV ≤ value |
| `has_model_match` | bool | an LLM profile matched (≥ 0.5) |
| `has_c2_match` | bool | a C2 profile matched (≥ 0.5) |
| `model_confidence_min` | number | best LLM profile similarity ≥ value |
| `transition_detected` | bool | human→agent transition detected |
| `min_duration_seconds` | number | flow duration ≥ value |
| `min_packets` | number | packets in the flow ≥ value |
| `regularity_min` | number | regularity ≥ value |
| `autocorrelation_min` | number | periodicity ≥ value |
| `min_bytes` | number | bytes in both directions ≥ value |

## Custom timing profiles

Put `*.yaml`, `*.yml` or `*.json` files in `cadence.itt_profiles_dir` (default `./aegis-data/profiles`) with `llm:` and/or `c2:` maps of `{mean_ms, std_ms}`. Profiles with the same name override the built-ins. Measure values from your own captures with `aegis analyze capture.pcap -v`. See [`examples/profiles/example.yaml`](examples/profiles/example.yaml).

## Configuration

Settings come from built-in defaults, then the file given with `-c` (YAML, or JSON since JSON is valid YAML), then environment variables. **Environment variables win.** Unknown keys and invalid values are rejected with an error. `aegis config -c file.yaml` prints the result. A complete example is in [`examples/aegis.yaml`](examples/aegis.yaml).

| Variable | Overrides | Default |
|---|---|---|
| `OLLAMA_URL` | `ollama.base_url` | `http://localhost:11434` |
| `AEGIS_MODEL` | `ollama.model` | `aegis-v2` (a custom model name; set it to a model you have pulled) |

Aegis does not load `.env` files. To use `.env.example`, export it with `set -a; . ./.env; set +a`.

| Key | Default | Description |
|---|---|---|
| `ollama.base_url` | `http://localhost:11434` | Ollama server |
| `ollama.model` | `aegis-v2` | Model used for threat analysis |
| `ollama.temperature` | `0.1` | Sampling temperature |
| `ollama.timeout` | `120` | Request timeout (s) |
| `ollama.max_tokens` | `4096` | `num_predict` for the response |
| `capture.interface` | `any` | Default `monitor` interface |
| `capture.bpf_filter` | `tcp` | Default `monitor` BPF filter |
| `capture.snap_length` | `96` | Bytes captured per packet by `monitor` (headers are enough for timing) |
| `capture.flow_timeout` | `30.0` | Idle seconds before a flow is closed |
| `capture.pcap_dir` | `./aegis-data/pcap` | `monitor --preserve` writes to `<pcap_dir>/live` |
| `cadence.min_packets_for_analysis` | `20` | Minimum timed packets per flow |
| `cadence.iat_bucket_ms` | `5.0` | Minimum histogram bucket width for regularity |
| `cadence.human_jitter_threshold` | `0.15` | CV below which timing counts as suspiciously regular |
| `cadence.agent_regularity_threshold` | `0.70` | Regularity at or above which a flow scores as agent-like |
| `cadence.itt_window_size` | `50` | Sliding-window size for transition detection |
| `cadence.itt_profiles_dir` | `./aegis-data/profiles` | Custom timing profiles |
| `rules.rules_dir` | `./aegis-data/rules` | Custom rules |
| `rules.builtin_enabled` | `true` | Load the 9 built-in rules |
| `alerts.console_enabled` | `true` | Print alerts |
| `alerts.json_log_enabled` | `true` | Append alerts to the JSONL log (and analysis records to `analyses.jsonl`) |
| `alerts.json_log_path` | `./aegis-data/alerts.jsonl` | Alert log path |
| `alerts.webhook_enabled` | `false` | POST each alert as JSON |
| `alerts.webhook_url` | `""` | Webhook URL (required when enabled) |
| `alerts.min_severity` | `low` | `critical`, `high`, `medium`, `low` or `info` |

## CLI reference

### `aegis analyze [PCAP_PATH]`

| Flag | Default | Description |
|---|---|---|
| `-c, --config` | none | Config file |
| `-p, --pattern` | `agent` | Synthetic pattern when no `PCAP_PATH` is given (`agent`, `human`, `mixed`, `beacon`) |
| `--skip-llm` | `false` | Skip the LLM phase |
| `-v, --verbose` | `false` | Per-flow metrics and evidence, plus a JSON summary |
| `--json` | `false` | Print only the JSON summary on stdout |

Passing both `PCAP_PATH` and `--pattern` is an error. A missing or unreadable file is an error; Aegis never falls back to synthetic data.

### `aegis generate`

| Flag | Default | Description |
|---|---|---|
| `-p, --pattern` | `agent` | `agent` (server data every ~45 ms ± 3 ms), `human` (think time with exponential mean 2 s, 50 ms–2 s response delay), `mixed` (50 human exchanges, then agent streaming), `beacon` (callback every 5 s ± 10%) |
| `-o, --output` | `./aegis-data/test.pcap` | Output file |
| `--seed` | `42` | RNG seed; output is deterministic per seed |

Each file holds one TCP session (handshake, data, delayed ACKs, FIN teardown) as Ethernet/IPv4/TCP with zero-filled payloads.

### `aegis monitor`

```bash
sudo aegis monitor -i eth0 --interval 30
sudo aegis monitor -i eth0 --interval 30 --preserve --pcap-dir /var/log/aegis/pcap
sudo aegis monitor -i eth0 --skip-llm --interval 5
```

| Flag | Default | Description |
|---|---|---|
| `-i, --interface` | `capture.interface` | Interface passed to tcpdump |
| `-f, --filter` | `capture.bpf_filter` | BPF filter passed to tcpdump |
| `--interval` | `10` | Seconds between analyses |
| `-c, --config` | none | Config file |
| `--skip-llm` | `false` | Skip the LLM phase |
| `-v, --verbose` | `false` | Also print the LLM status for each interval |
| `--preserve` | `false` | Keep the pcap segment of each interval that raised a new alert and delete the rest |
| `--pcap-dir` | `<capture.pcap_dir>/live` | Where segments go |

Aegis runs `tcpdump -i IF -n -U -w - -s SNAPLEN FILTER` and reads the pcap stream. Each interval analyzes the active flows and those that finished since the last interval. Each (flow, rule) pair alerts only once. Active flows keep their most recent 5,000 packets. Preserved segments use `capture.snap_length`, so they hold headers only by default. Ctrl-C (or SIGTERM) runs a final analysis and stops tcpdump.

### `aegis serve`

A read-only dashboard (`/`) and JSON API (`/health`, `/api/alerts?limit=N`, `/api/rules`, `/api/analyses`, `/api/stats`). It re-reads the alert log and `analyses.jsonl` (the last 5,000 records of each) on every request, so it shows what `analyze` and `monitor` write. Only GET and HEAD are allowed, and no CORS headers are sent. There is no authentication, so keep the default loopback address unless the network is trusted.

### `aegis mcp`

An MCP server (protocol `2024-11-05`) on stdio with three tools:

- `analyze`: `pcap_path` (or `pattern`), `skip_llm` (default `true`), `config_path`. Returns the full JSON summary and does not write alert logs.
- `generate`: `pattern`, `seed`, `output` (optional; a file is written only if given).
- `rules`: `config_path`. Returns the built-in and custom rules plus any load errors.

`smithery.yaml` launches `./build/aegis mcp` with `OLLAMA_URL` and `AEGIS_MODEL` taken from the Smithery config.

## Accuracy and limitations

- **Validation.** Across 200 seeds per pattern, the bundled synthetic generator is classified correctly every time (agent, human, mixed, beacon). That only shows the code does what it describes; synthetic traffic is far cleaner than real traffic. Measure false-positive and false-negative rates on your own labeled captures before relying on the alerts.
- **Model fingerprints are not identification.** The built-in LLM and C2 profiles are placeholder numbers, and their ranges overlap heavily. Real inter-packet timing also depends on TLS record batching, server buffering, HTTP/2 multiplexing and network jitter. Use custom profiles measured from your own environment.
- **One packet is not one token.** Servers often coalesce several tokens per TLS record, or split one across several. Regular cadence is still a useful signal, but absolute rates differ between providers and setups.
- **Transition detection** needs at least 2 × `itt_window_size` timed packets (100 by default).
- **Encrypted, multiplexed or pooled connections** (HTTP/2, QUIC, connection reuse) mix many requests into one flow. UDP/QUIC flows have no handshake, so Aegis guesses client and server roles from port numbers. Expect noise.
- **The LLM verdict is advisory.** It is generated from the statistics only and never changes rule severities.

## Testing

```bash
make test        # go test ./cmd/... ./internal/...
go test -race ./...
```

The tests cover pcap/pcapng parsing across link types, pcap round-trips, flow direction, cadence metrics, classification of all four synthetic patterns across many seeds, rule loading and validation, config precedence and validation, the alert pipeline, LLM integration (fake Ollama), the monitor's dedup and segment retention, the dashboard API, MCP and every CLI command. Tests that write files use temporary directories.

## Legacy Python proof of concept

`src/aegis/`, `tests/` and `pyproject.toml` contain the original Python proof of concept. It is no longer maintained, and this README describes only the Go implementation.

## Related projects

- **[de-voidlink](https://github.com/loudmumble/de-voidlink)**: adversary simulation framework
- **[ebpf-sensors](https://github.com/loudmumble/ebpf-sensors)**: shared eBPF kernel sensor framework (not used by the Go implementation)

## License

MIT, see [LICENSE](LICENSE).

---

Built by [loudmumble](https://github.com/loudmumble). Research and tooling at [loudmumble.com](https://loudmumble.com).
