# Aegis — Behavioral IDS for Agentic Attacks

Detect AI-driven attacks by their behavioral cadence — catches what signature-based IDS miss. Aegis identifies the characteristic rhythms of LLM-generated traffic, enabling the detection of malicious autonomous agents before they can complete their plans.

## Key Features

- **Cadence Analysis**: Measures payload-bearing Inter-Arrival Time (IAT) regularity (excluding zero-payload TCP control packets) and payload-size MTU ratios to distinguish LLM-driven traffic from human interaction and bulk downloads.
- **ITT Fingerprinting & Spectral Beacon Detection**: Identifies LLM models (GPT-4o, Claude, Llama, etc.) and detects both regular (`AEGIS-008`) and ±20% jittered C2 beacons (`AEGIS-009` via autocorrelation + Rayleigh spectral periodicity).
- **Autonomous Agentic Loop Detection**: Detects repeating prompt -> TTFT pause -> token streaming cycles (`AEGIS-010`).
- **Transition Detection**: Automatically flags mid-session handoffs from human operators to AI agents (`AEGIS-003`).
- **Passive IPv6, `.pcapng`, TLS SNI & DNS Metadata**: Extracts plaintext TLS ClientHello SNI and DNS hostnames without decryption, enabling **deterministic multi-flow intent-chain correlation** even with `--skip-llm`.
- **Rule-Based Engine & Allowlists**: 10 built-in rules, custom `.yaml`/`.yml`/`.json` rules, Phantom findings ingestion, CIDR/IP/port/SNI/process allowlists, per-flow alert cooldowns, and JSONL/ECS/CEF SIEM outputs.
- **Live Dashboard & Observability**: Hardened local web UI (`aegis serve`) with live `alerts.jsonl` tailing, SSE streaming (`/api/events`), and Prometheus metrics (`/metrics`).

## Prerequisites

- **Python 3.11+** (for source installs)
- **libpcap** — required for live capture (`sudo apt install libpcap-dev` on Debian/Ubuntu, `brew install libpcap` on macOS)
- **tcpdump** — required for the PCAP ring buffer (`--preserve` flag on `monitor`)
- **Elevated privileges** — live capture (`aegis monitor`) requires `sudo` or `CAP_NET_RAW`
- **Ollama** (optional) — needed for LLM threat analysis; install from [ollama.com](https://ollama.com)
- **ebpf-sensors** (optional) — needed for `--kernel-net` PID attribution; install with `pip install ebpf-sensors`

The pre-built binary in `build/` has no Python or libpcap dependency.

## Installation

A pre-built linux/amd64 binary is in `build/`. No Python required.

```bash
# Use pre-built binary (no dependencies needed)
./build/aegis --help

# Or install from source
pip install -e .
pip install -e ".[full]"   # with ML analysis suite (numpy, scikit-learn)

# Or build a standalone binary yourself
make build          # produces build/aegis
```

## Quick Start

Analyze a network capture for agentic patterns:

```bash
aegis analyze /path/to/capture.pcap
```

Generate a synthetic PCAP with an agent-like cadence for testing:

```bash
aegis generate --pattern agent --output test_agent.pcap
```

## Environment Variables

Aegis supports configuration via environment variables for deployment flexibility. Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

| Variable | Default | Description |
|----------|---------|-------------|
| `OLLAMA_URL` | `http://localhost:11434` | Ollama LLM server endpoint |
| `AEGIS_MODEL` | `aegis-v2` | Primary analysis model |
| `AEGIS_REASONING_MODEL` | `llama3.2:latest` | Reasoning model for intent chain analysis |
| `AEGIS_API_TOKEN` | _(unset)_ | Optional bearer token to protect `/api/*` endpoints on `aegis serve` |
| `AEGIS_WORKSPACE_DIR` | `./aegis-data` | Confined workspace root for MCP `analyze` and `generate` file operations |

Environment variables override YAML config values when set (`.env` files are also loaded automatically when present).

## Configuration

Aegis uses a YAML configuration file to manage detection thresholds and capture settings.

By default, Aegis runs with built-in defaults and no config file is required. Pass a config file with `-c /path/to/config.yaml` on any command that supports it.

```yaml
ollama:
  base_url: "http://localhost:11434"
  model: "llama3.2:latest"

cadence:
  agent_regularity_threshold: 0.85
  human_jitter_threshold: 0.15
  min_packets_for_analysis: 20

alerts:
  json_log_path: "./aegis-data/alerts.jsonl"
  webhook_enabled: false
```

### Full Configuration Reference

#### `ollama` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `base_url` | string | `http://localhost:11434` | Ollama server URL |
| `model` | string | `aegis-v2` | Primary model for threat analysis |
| `reasoning_model` | string | `llama3.2:latest` | Model used for intent chain reasoning |
| `temperature` | float | `0.1` | Sampling temperature (lower = more deterministic) |
| `timeout` | int | `120` | Request timeout in seconds |
| `max_tokens` | int | `4096` | Maximum tokens per LLM response |

#### `llm` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `backend` | string | `auto` | LLM backend: `auto`, `embedded`, or `ollama`. `auto` tries embedded first, falls back to Ollama |

#### `llm.embedded` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `model_path` | string | `""` | Path to GGUF model file. Auto-discovered if empty |
| `n_ctx` | int | `2048` | Context window size in tokens |
| `n_threads` | int | `0` | CPU threads to use. `0` = auto-detect |
| `n_gpu_layers` | int | `0` | Layers to offload to GPU. `0` = CPU only, `-1` = all layers |
| `verbose` | bool | `false` | Enable llama.cpp verbose logging |

#### `capture` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interface` | string | `any` | Network interface for live capture |
| `bpf_filter` | string | `tcp` | BPF filter expression applied to captured packets |
| `snap_length` | int | `96` | Bytes captured per packet (header only is sufficient for timing) |
| `ring_buffer_size` | int | `10000` | In-memory packet ring buffer size |
| `flow_timeout` | float | `30.0` | Seconds of inactivity before a flow is considered closed |
| `pcap_dir` | path | `./aegis-data/pcap` | Directory for PCAP ring buffer segments |

#### `cadence` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `min_packets_for_analysis` | int | `20` | Minimum packets in a flow before cadence analysis runs |
| `iat_bucket_ms` | float | `5.0` | Histogram bucket width in milliseconds for IAT distribution |
| `human_jitter_threshold` | float | `0.15` | Coefficient of variation below which traffic is flagged as suspiciously regular |
| `agent_regularity_threshold` | float | `0.85` | Regularity score above which a flow is classified as agent-driven |
| `itt_window_size` | int | `50` | Sliding window size for ITT fingerprint matching |
| `itt_profiles_dir` | path | `./aegis-data/profiles` | Directory containing ITT model fingerprint profiles |
| `baseline_window_seconds` | float | `300.0` | Rolling window for behavioral baseline (5 minutes) |
| `anomaly_sensitivity` | float | `2.0` | Standard deviations from baseline before anomaly is flagged |

#### `rules` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `rules_dir` | path | `./aegis-data/rules` | Directory for custom YAML rule files |
| `builtin_enabled` | bool | `true` | Load built-in detection rules |

#### `alerts` section

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `console_enabled` | bool | `true` | Print alerts to stdout |
| `json_log_enabled` | bool | `true` | Write alerts to JSONL log file |
| `json_log_path` | path | `./aegis-data/alerts.jsonl` | Path for the JSONL alert log |
| `webhook_url` | string | `""` | HTTP endpoint for webhook alert delivery |
| `webhook_enabled` | bool | `false` | Enable webhook delivery |
| `min_severity` | string | `low` | Minimum severity to alert on: `low`, `medium`, `high`, `critical` |
| `cooldown_seconds` | float | `0.0` | Per-`(flow, rule_id)` alert deduplication cooldown window in seconds |
| `output_format` | string | `jsonl` | Alert log serialization format: `jsonl`, `ecs` (Elastic Common Schema), or `cef` |

#### `allowlist` section (opt-in false-positive suppression)

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `cidrs` | list[string] | `[]` | CIDR blocks to exclude (e.g. `["10.10.0.0/16"]`) |
| `ips` | list[string] | `[]` | Exact IP addresses to exclude |
| `ports` | list[int] | `[]` | Ports to exclude (e.g. `[9090]`) |
| `snis` | list[string] | `[]` | TLS SNI / DNS hostnames (supports suffix wildcards like `*.internal.corp`) |
| `processes` | list[string] | `[]` | Process names (`comm` via eBPF) to exclude |

## Architecture

Aegis is designed as a passive network analysis pipeline that correlates packet timing metadata with LLM behavioral models. For more details, see [ARCHITECTURE.md](ARCHITECTURE.md).

## CLI Reference

| Command | Description |
|---------|-------------|
| `aegis analyze` | Analyze a PCAP file (or synthetic flows) for agentic traffic patterns |
| `aegis generate` | Generate synthetic PCAP for testing cadence detection |
| `aegis rules` | List all built-in and custom detection rules |
| `aegis monitor` | Live network monitoring for agentic traffic patterns |
| `aegis serve` | Start the hardened local web dashboard & REST API |
| `aegis mcp` | Start the MCP stdio server (confined to `AEGIS_WORKSPACE_DIR`) |
| `aegis ingest-phantom` | Ingest Phantom findings JSON to generate custom YAML detection rules |

### `aegis analyze`

```
aegis analyze [OPTIONS] PCAP_PATH
```

Runs the full 5-phase analysis pipeline on a PCAP file: flow extraction, cadence analysis, rule evaluation, LLM threat analysis, and alert generation.

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--config` | `-c` | path | none | Path to aegis config YAML file |
| `--skip-llm` | | flag | `false` | Skip LLM threat analysis; runs cadence, rules, and deterministic correlation only |
| `--report-md` | | path | none | Write a structured Markdown SOC incident report to the given path (`0600` perms) |
| `--verbose` | `-v` | flag | `false` | Enable verbose output |

### `aegis generate`

```
aegis generate [OPTIONS]
```

Generates a synthetic PCAP file with a controlled traffic pattern. Useful for validating detection rules and tuning thresholds before deploying against real traffic.

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--pattern` | `-p` | choice | `agent` | Traffic pattern to simulate: `agent`, `human`, or `mixed` |
| `--output` | `-o` | path | `./aegis-data/test.pcap` | Output PCAP file path |

### `aegis rules`

```
aegis rules [OPTIONS]
```

Lists all loaded detection rules with their ID, name, severity, tags, and enabled status.

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--config` | `-c` | path | none | Path to aegis config YAML file |

### `aegis monitor`

```
sudo aegis monitor [OPTIONS]
```

Captures packets in real-time and runs cadence analysis and rule evaluation on a rolling interval. Requires elevated privileges for raw packet capture on most systems.

| Flag | Short | Type | Default | Description |
|------|-------|------|---------|-------------|
| `--interface` | `-i` | string | `any` | Network interface to capture on |
| `--filter` | `-f` | string | `tcp` | BPF filter expression |
| `--interval` | | float | `10.0` | Analysis interval in seconds |
| `--config` | `-c` | path | none | Path to aegis config YAML file |
| `--skip-llm` | | flag | `false` | Skip LLM threat analysis |
| `--verbose` | `-v` | flag | `false` | Enable verbose output |
| `--pcap-dir` | | path | `./aegis-data/pcap/live` | Directory for PCAP ring buffer segments |
| `--preserve` | | flag | `false` | Enable PCAP ring buffer (requires tcpdump) |
| `--kernel-net` | | flag | `false` | Enable eBPF kernel network monitoring for PID attribution (requires ebpf-sensors) |

### `aegis serve`

```
aegis serve [OPTIONS]
```

Starts the hardened local web dashboard and REST API (default `http://127.0.0.1:8080`). Live-tails `alerts.jsonl` (supporting native JSONL, ECS, and CEF formats) and `analyses.jsonl`, streams real-time updates via SSE (`/api/events`), and exports Prometheus metrics at `/metrics`. Set `AEGIS_API_TOKEN` to require `Authorization: Bearer <token>` on `/api/*` and `/metrics` (the dashboard includes an in-UI token bar backed by `sessionStorage`).

## Workflows

### Analyze a capture end-to-end

The most common path: point Aegis at a PCAP and let it run all phases.

```bash
# Full analysis with LLM threat reasoning
aegis analyze suspicious_traffic.pcap

# Fast analysis without LLM (cadence + rules only)
aegis analyze suspicious_traffic.pcap --skip-llm

# With a custom config and verbose output
aegis analyze suspicious_traffic.pcap -c aegis.yaml -v
```

### Generate, analyze, and tune

Use synthetic PCAPs to validate your detection setup before going live.

```bash
# 1. Generate a synthetic agent-pattern PCAP
aegis generate --pattern agent --output test_agent.pcap

# 2. Analyze it to confirm detection fires
aegis analyze test_agent.pcap --skip-llm

# 3. Generate a human-pattern PCAP to check for false positives
aegis generate --pattern human --output test_human.pcap
aegis analyze test_human.pcap --skip-llm

# 4. Generate a mixed-pattern PCAP to test transition detection
aegis generate --pattern mixed --output test_mixed.pcap
aegis analyze test_mixed.pcap
```

### Review loaded rules

Before deploying, confirm which rules are active and what they cover.

```bash
# List all rules with default config
aegis rules

# List rules from a specific config (custom rules dir)
aegis rules -c aegis.yaml
```

### Live monitoring

Run Aegis on a production interface. Use `--preserve` to keep PCAP segments for any intervals that trigger alerts.

```bash
# Monitor all TCP traffic on eth0, analyze every 30 seconds
sudo aegis monitor -i eth0 --interval 30

# Monitor with PCAP ring buffer so you can replay flagged intervals
sudo aegis monitor -i eth0 --interval 30 --preserve --pcap-dir /var/log/aegis/pcap

# Monitor with eBPF PID attribution (requires ebpf-sensors)
sudo aegis monitor -i eth0 --kernel-net

# Skip LLM for low-latency alerting on resource-constrained hosts
sudo aegis monitor -i eth0 --skip-llm --interval 5
```

### Analyze -> Review -> Generate Rules pipeline

A typical workflow when investigating a new attack pattern:

```bash
# 1. Capture traffic from a suspected agent (or use a red team PCAP)
aegis analyze red_team_capture.pcap -v > analysis.txt

# 2. Review the alert log to understand what fired
cat ./aegis-data/alerts.jsonl | python3 -m json.tool | less

# 3. Check which built-in rules matched
aegis rules

# 4. Write a custom rule in ./aegis-data/rules/my_rule.yaml
#    (see ARCHITECTURE.md for rule schema)

# 5. Re-analyze with the new rule to confirm it fires
aegis analyze red_team_capture.pcap --skip-llm

# 6. Validate the rule doesn't fire on clean traffic
aegis generate --pattern human --output clean.pcap
aegis analyze clean.pcap --skip-llm
```

## Testing & Evals

Aegis includes Go unit/race tests, Python pytest suites, and an end-to-end behavioral & security evaluation harness:

```bash
# Go tests (with race detector) and build
make vet
make test-race
make build

# Python test suite
pip install -e ".[dev]"
PYTHONPATH=src pytest -v

# End-to-end functional, detection-accuracy, and security evals
python3 evals/run_evals.py
```

## Integration

Aegis can ingest vulnerability findings from **Phantom** (`aegis ingest-phantom findings.json`) to automatically generate scoped custom YAML detection rules in `rules_dir`, creating a dynamic defense loop against newly discovered attack vectors.

## Related Projects

- **[de-voidlink](https://github.com/loudmumble/de-voidlink)** — Adversary simulation framework used to validate Aegis detection rules
- **[ebpf-sensors](https://github.com/loudmumble/ebpf-sensors)** — Shared eBPF kernel sensor framework

## License

MIT — see [LICENSE](LICENSE).

---

Built by [loudmumble](https://github.com/loudmumble). Research and tooling at [loudmumble.com](https://loudmumble.com).
