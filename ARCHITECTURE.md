# Aegis Architecture

## System Overview

Aegis is a dual-runtime (**Go static binary** + **Python package**) passive network intrusion detection system designed to identify AI-driven and autonomous agentic attacks by their behavioral cadence, spectral periodicity, and cross-flow intent chains.

- **Go Runtime (`cmd/aegis`, `internal/*`)**: Zero-CGO (`CGO_ENABLED=0`) static binary with pure-Go PCAP / `.pcapng` streaming, Linux `AF_PACKET` live capture, software packet filtering, full 5-phase detection pipeline, embedded web dashboard (`net/http`), Prometheus `/metrics`, SSE `/api/events`, and MCP stdio server.
- **Python Runtime (`src/aegis/*`)**: Feature-parity implementation with Scapy PCAP/`.pcapng` & live capture, optional `ebpf-sensors` PID/process attribution (`--kernel-net`), optional `llama-cpp-python` embedded GGUF inference, FastAPI web dashboard, and MCP stdio server.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                                 AEGIS CORE                                   │
│                                                                              │
│  ┌──────────────────┐   ┌────────────────────┐   ┌────────────────────────┐  │
│  │  Capture Layer   │   │  Cadence & Signal  │   │  Rule Engine &         │  │
│  │  • PCAP/.pcapng  ├──►│  • Payload IATs    ├──►│  Intent Correlator     │  │
│  │  • IPv4 & IPv6   │   │  • MTU Bulk Filter │   │  • 10 Built-in Rules   │  │
│  │  • TLS SNI / DNS │   │  • ITT Fingerprint │   │  • Custom YAML/Phantom │  │
│  │  • AF_PACKET/BPF │   │  • Rayleigh C2     │   │  • Deterministic Multi │  │
│  └──────────────────┘   │  • Loop Detector   │   │    Flow Intent Chains  │  │
│                         └─────────┬──────────┘   └───────────┬────────────┘  │
│                                   │                          │               │
│                                   ▼                          ▼               │
│                         ┌────────────────────┐   ┌────────────────────────┐  │
│                         │  Optional LLM Pass │──►│  Alert & Report Layer  │  │
│                         │  (Ollama / GGUF)   │   │  • Allowlists/Cooldown │  │
│                         └────────────────────┘   │  • JSONL / ECS / CEF   │  │
│                                                  │  • Webhooks (SSRF-safe)│  │
│                                                  │  • Markdown SOC Report │  │
│                                                  └───────────┬────────────┘  │
│                                                              │               │
│  ┌───────────────────────────────────────────────────────────▼────────────┐  │
│  │           OBSERVABILITY & CONTROL PLANE (`aegis serve` / `mcp`)        │  │
│  │  • Hardened Web UI (Bearer Auth, CSP, XSS-safe)  • SSE `/api/events`   │  │
│  │  • Live `alerts.jsonl` & `analyses.jsonl` Tail   • Prometheus `/metrics`│  │
│  └────────────────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────────┘
```

## 5-Phase Detection Pipeline

1. **Phase 1 — Flow Extraction (`internal/capture`, `aegis.capture`)**:
   - Parses Ethernet, Linux SLL, and Raw IPv4/IPv6 frames from classic `.pcap`, `.pcapng`, or live sockets (`AF_PACKET` / Scapy).
   - Groups packets into bidirectional 5-tuple flows (`src_ip, src_port, dst_ip, dst_port, protocol`).
   - Extracts **payload-bearing IATs** (excluding zero-payload TCP control packets like pure ACKs, SYNs, FINs) so TCP noise cannot mask or distort agent timing.
   - Passively extracts plaintext **TLS ClientHello SNI** and **DNS query hostnames** without decryption.
   - In Python live mode (`--kernel-net`), enriches flows with kernel PID and process name (`comm`) via `ebpf-sensors`.

2. **Phase 2 — Cadence & Spectral Analysis (`internal/detection/cadence.go`, `aegis.detection.cadence`)**:
   - **Regularity & CV**: Computes histogram entropy regularity and Coefficient of Variation (CV) over payload-bearing server-to-client IATs.
   - **Bulk-Transfer MTU Filtering**: Tracks `mtu_ratio` (fraction of packets with payload ≥ 1300 bytes) to prevent bulk HTTPS/video downloads from triggering false positives.
   - **ITT Model Fingerprinting**: Matches observed timing distributions against `KNOWN_MODEL_PROFILES` (GPT-4o, Claude, Llama, etc.).
   - **Transition Detection**: Slides windows across a flow to detect mid-session human-to-agent handoffs.
   - **C2 Beacon & Spectral Periodicity**: Combines lag autocorrelation with a **Rayleigh circular spectral test** (`spectral_peak_score`) to detect both regular and ±20% jittered C2 beacons.
   - **Agentic Think-Stream-Act Loop Detector**: Identifies repeating prompt -> TTFT pause (0.15s–15s) -> tight token-streaming burst cycles (`agentic_loop_detected`, `agentic_loop_cycles`).

3. **Phase 3 — Rule Evaluation & Deterministic Intent Correlation (`internal/detection/rules.go`, `correlator.go`, `aegis.detection.*`)**:
   - **10 Built-in Rules (`AEGIS-001`..`AEGIS-010`)**:
     - `AEGIS-001`: Sustained LLM Agent Streaming Cadence
     - `AEGIS-002`: High-Confidence AI Model Fingerprint Match
     - `AEGIS-003`: Mid-Session Human-to-Agent Handoff
     - `AEGIS-004`: Sub-Human Rapid Burst Cadence
     - `AEGIS-005`: Sustained Automated Reconnaissance Burst
     - `AEGIS-006`: Anomalous Multi-Modal Agent Activity
     - `AEGIS-007`: High-Volume Agent Data Exfiltration
     - `AEGIS-008`: Periodic C2 Beacon Heartbeat
     - `AEGIS-009`: Jittered / Spectral Periodic C2 Beacon
     - `AEGIS-010`: Autonomous Agentic Think-Stream-Act Loop
   - **Custom & Phantom Rules**: Loads `.yaml`/`.yml`/`.json` rules from `rules_dir`; `aegis ingest-phantom` translates Phantom vulnerability findings into scoped custom YAML rules.
   - **Deterministic Multi-Flow Intent Correlator**: Correlates suspicious LLM/agent flows (including known LLM API SNIs) with concurrent lateral movement (SSH/RDP/SMB), port scans, or high-volume egress from the same source host—producing structured `IntentChain` records even with `--skip-llm`.

4. **Phase 4 — Optional LLM Semantic Threat Analysis (`internal/llm`, `internal/detection/analyzer.go`, `aegis.llm`, `aegis.detection.analyzer`)**:
   - Synthesizes suspicious flows, rule matches, and intent chains into a `ThreatVerdict` with severity, classification, summary, and recommended actions via Ollama or embedded GGUF.

5. **Phase 5 — Alerting, Persistence & SOC Reporting (`internal/alerting`, `internal/detection/report.go`, `aegis.alerting`, `aegis.detection.report`)**:
   - **Opt-In Allowlists**: Suppresses known benign traffic by CIDR, exact IP, port, TLS SNI/DNS hostname (with `*.suffix` wildcards), or eBPF process name (`comm`).
   - **Deduplication & Cooldowns**: Collapses per-flow matches and enforces configurable per-`(flow, rule_id)` cooldown windows (defaulting to `60s` in live `monitor` mode).
   - **SIEM Outputs**: Serializes alerts in native `jsonl`, Elastic Common Schema (`ecs` 8.11), or Common Event Format (`cef`) with owner-only `0600` file permissions.
   - **Analysis History & SOC Reports**: Appends analysis summaries to `analyses.jsonl` (consumed by `aegis serve`) and optionally writes a structured Markdown incident report (`--report-md`) with `0600` permissions.

## Web Dashboard, API & Security Controls

- **Hardened HTTP Server (`internal/api`, `aegis.web`)**:
  - Defaults to `127.0.0.1:8080`, strict security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`), same-origin CORS, and optional `AEGIS_API_TOKEN` Bearer authentication across `/api/*` and `/metrics`.
  - Live-tails `alerts.jsonl` (auto-normalizing JSONL, ECS, and CEF lines) and `analyses.jsonl`, pushing real-time updates to the browser over SSE (`/api/events`) via authenticated `fetch()` streaming so bearer tokens never appear in URLs.
  - Exposes Prometheus scrape metrics at `/metrics`.
- **MCP Stdio Server (`internal/mcp`, `aegis.mcp_server`)**:
  - Confines all `analyze` and `generate` file paths strictly within `AEGIS_WORKSPACE_DIR` (`./aegis-data` by default) to prevent path traversal.
- **Input & Network Safety**:
  - Strict BPF filter validation blocks `tcpdump` argument injection.
  - Webhook URL validation blocks SSRF against private/loopback/link-local metadata endpoints (`169.254.169.254`, `127.0.0.1`, etc.).
  - Configuration precedence is consistently `environment variables > YAML file > built-in defaults` across both Go and Python.
