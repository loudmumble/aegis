# Aegis Architecture

Aegis turns network evidence (captures and logs) into one normalized event
model, runs four detectors over it, keeps history in SQLite, and emits alerts
with triage text in native, ECS or OCSF form.

```text
 pcap / pcapng ─┐                                    ┌─► egress      (LLM services)
 Zeek logs ─────┤   ingest          events.Set       ├─► operator    (agent vs human vs scanner)
 Suricata EVE ──┼─► (per-format ─► conn/http/dns/ ──►├─► beacon      (per pair, across days)
 web / auth ────┤    readers)       ssl/ssh/auth/     │      ▲  tagging: media, bulk,
 host events ───┘                   proc/pkt series   │      │  keepalive, allowlist
                                                     └─► correlation (per host, across days)
                                                                │
                      store (SQLite: pair history, findings) ◄──┤
                                                                ▼
                       calibration ─► findings + triage ─► output (native / ECS / OCSF / Sigma)
                                                                │
                                         alerting (console, JSONL, webhook) · api · mcp
```

## Packages

| Package | Responsibility |
|---|---|
| `cmd/aegis/cmd` | Cobra CLI: `analyze`, `watch`, `eval`, `bench`, `calibrate`, `dataset`, `export`, `monitor`, `serve`, `mcp`, `rules`, `config`, `generate`, `version` |
| `internal/events` | Normalized, Zeek-shaped records (conn, http, dns, ssl, ssh, auth, proc) and per-connection packet series; merge, prune, sort |
| `internal/ingest` | Readers: pcap/pcapng (via `capture`) with TLS ClientHello/SNI/JA4, DNS and HTTP extraction; Zeek TSV/JSON (including the package's `aegis_pkts.log`); Suricata EVE; web access logs; sshd auth logs; host-mode JSON. Format detection per file |
| `internal/capture` | pcap/pcapng readers, link-layer/IP/TCP/UDP decoding, pcap writer (with TCP sequence numbers), flow tracking |
| `internal/engine` | The detectors, tagging, allowlists, provider catalog, calibration, triage text, finding IDs |
| `internal/store` | SQLite (pure Go) history: per-pair connection times for beaconing across runs, findings for correlation and alert de-duplication |
| `internal/watch` | Log tailer (offsets, Zeek header replay, rotation and truncation) and the sliding-window watcher behind `aegis watch` |
| `internal/output` | ECS and OCSF documents, Sigma rules |
| `internal/dataset` | Label format, synthetic scenario generators, `check` / `label` / `pack` |
| `internal/eval` | Scoring, gates, baselines, calibration fitting, the RITA / Zeek comparison |
| `internal/pipeline` | Runs ingest → engine → (research rules) → optional LLM summary for the CLI, monitor and MCP |
| `internal/alerting` | Alert routing to console, JSONL and webhook |
| `internal/monitor` | Live capture loop over `tcpdump` |
| `internal/api`, `internal/mcp` | Read-only dashboard, MCP stdio server |
| `internal/detection`, `internal/llm` | Legacy token-cadence rules (research mode only) and the optional Ollama summary |
| `internal/config` | Defaults, then YAML/JSON file, then environment; strict key checking |

## Detectors

**Tagging** runs first. Each connection is tagged as media (high packet rate,
small packets: VoIP, video, games), bulk (large transfers), keepalive (tiny
fixed-size exchanges), DNS, or allowlisted (host, domain, port, JA4). Tagged
connections are excluded from beacon scoring and from operator pacing, which is
where most false alerts of timing detectors come from.

**LLM egress** (`AEGIS-E01..E04`; `E05`, DNS lookups only, is informational) matches TLS SNI, DNS answers, HTTP hosts and
paths, provider IP ranges and JA4 against a provider catalog, and checks the
source against the approved inventory. Unknown endpoints are classified by
stream shape (a short request followed by a long run of small server records
with token-like pacing), using the packet series from pcaps or from the Zeek
package. Chat-site use is reported separately and off by default.

**Operator behavior** (`AEGIS-O01..O02`; brute force `O03` and scanners `O04` are informational) groups a source's activity against one
target into sessions. HTTP sessions are scored on sustained machine pacing
without human rests, adaptive behavior (retries after errors, request
variants, parameter enumeration) and template reuse. Scripted scanners are
labeled `scanner`, not agent: fast but non-adaptive, or a high share of 404s at
high request rates. SSH sessions use keystroke timing from the packet series:
an agent sends whole commands in single packets with no typing cadence.

**Beaconing** (`AEGIS-B01..B02`; `B03` is informational) scores every source → destination pair
(destination named by SNI or DNS when known) RITA-style: regularity and skew of
the gaps between connections, connection-size dispersion, and coverage of the
observation window, across runs and days when a store is configured. Callbacks
inside one long-lived connection are scored from the packet series.

**Correlation** (`AEGIS-C01`) raises a per-host lead when independent
signals coincide in the correlation window: LLM egress with operator behavior
or beaconing (high), all three (critical), operator behavior with beaconing
(medium). Single signals stay at `single_signal_severity`.

Raw scores go through per-detector logistic calibration
(`internal/engine/calibration_default.json`, fit with `aegis calibrate`), so
confidence is a probability estimate rather than a hand-set number. Every
finding carries triage text: why it fired, what to check, how to suppress it.

## Flow model (pcap input)

- Flows are keyed by a canonical 5-tuple; the client is the sender of the first
  SYN (or the receiver of a SYN-ACK; otherwise the higher port).
- Payload length comes from the IP header, so snaplen-truncated captures are
  measured correctly; TLS, DNS and HTTP metadata come from the captured prefix.
- Packet series (time, direction, size) are kept for ports 22, 80, 443, 8000,
  8080 and 8443, capped at 2000 packets per connection. The Zeek package writes
  the same series to `aegis_pkts.log`.

## Extension points

- Provider catalog, provider IP ranges and JA4 lists: `detect.egress.*_file`.
- Allowlist: `detect.allowlist` (hosts, domains, ports, JA4) or a file.
- Calibration: `detect.calibration_file`.
- Outputs: `alerts.output_format`, or a new formatter in `internal/output`.

## Dependencies

- `github.com/spf13/cobra` (CLI), `gopkg.in/yaml.v3` (config),
  `modernc.org/sqlite` (pure-Go SQLite). Builds are CGO-free and static.
- `tcpdump` (external process), only for `aegis monitor`.
