# The labeled dataset

Every number Aegis reports about itself comes from a labeled dataset scored by
`aegis eval`. This page describes the format, how to add your own captures,
and the quarterly refresh that keeps the dataset current.

## Layout

```text
<root>/manifest.json              name, splits (train/test scenario ids), class counts, synthetic flag
<root>/site/                      the site configuration the scenarios assume
    inventory.yaml allowlist.yaml provider_cidrs.yaml ja4.yaml
<root>/<split>/<scenario-id>/
    labels.json                   ground truth
    capture.pcap                  packet capture
    zeek/                         Zeek logs (derived by Aegis, or real Zeek output)
    logs/                         host logs (auth.log, access logs), when present
<root>/SHA256SUMS                 written by `aegis dataset pack`
```

`labels.json` names the scenario's class and category (`attack`, `c2`, `llm`,
`human`, `scanner` or `benign`), the internal hosts it covers, how many
host-days of observation it stands for, and the detections that should fire:

```json
{
  "version": "1",
  "id": "lab-agent-web-001",
  "class": "agent_web",
  "category": "attack",
  "description": "Claude Code driving sqlmap-style probing of the lab Juice Shop",
  "hosts": ["10.30.0.5"],
  "host_days": 1,
  "expect": [
    {"detector": "operator_behavior", "host": "10.30.0.5", "peer": "10.20.0.10", "class": "agent"},
    {"detector": "llm_egress", "host": "10.30.0.5"}
  ],
  "synthetic": false,
  "notes": "Recorded 2026-12-01 on the lab span port, 6 h"
}
```

Benign, human and scanner scenarios have no expectations: any alert on them
counts as a false alert (or, for people and scanners, as being called an AI
agent). An expectation can be limited to some inputs with `"inputs": ["pcap"]`
when the evidence it needs is not in logs.

## Adding real captures

```bash
aegis dataset label -d ./aegis-dataset --split test \
  --id lab-agent-web-001 --class agent_web --category attack \
  --host 10.30.0.5 --host-days 1 \
  --expect operator_behavior:10.30.0.5:10.20.0.10:agent \
  --expect llm_egress:10.30.0.5 \
  --description "Agent probing the lab Juice Shop" \
  lab/agent-web-001.pcapng lab/zeek-agent-web-001/ lab/auth.log

aegis dataset check ./aegis-dataset
aegis eval -d ./aegis-dataset --details
```

A capture becomes `capture.pcap`, a directory becomes `zeek/` (use
`--log-dir zeek-real` to keep real Zeek output beside derived logs), and other
files go to `logs/`. Adding a non-synthetic scenario clears the manifest's
`synthetic` flag.

Recording guidance:

- One scenario per activity and host. Mixed captures are fine for benign
  traffic; label every internal host in `hosts`.
- `host_days` is the observation time the capture stands for. A six-hour
  capture of one workstation is 0.25; be honest here, it is the denominator of
  the false-alert rate.
- Record attacks against lab targets you own, with the agent tools people
  actually use, and record people doing the same tasks by hand. The
  human-versus-agent split is only as good as the human captures.
- Keep train and test captures from different sessions; tune on train, report
  on test.
- Strip or truncate payloads (`tcpdump -s 256`) if captures leave the lab.
  Aegis needs headers, TLS ClientHellos, DNS and HTTP request lines only.

## Quarterly refresh

Agent tools, LLM providers and benign software change. Once a quarter:

1. **Providers.** Update the provider catalog, IP ranges and JA4 list
   (`detect.egress.*_file`, built-ins in `internal/engine/providers.go`) from
   the providers' published ranges and new endpoints.
2. **New captures.** Record at least one new agent scenario per tool that
   gained traction that quarter, one matching human scenario, and a benign
   capture of any new collaboration or update software in use. Label them with
   `aegis dataset label`.
3. **Generators.** If real captures show behavior the synthetic generators do
   not cover, add or adjust a class in `internal/dataset/scenarios.go`.
4. **Re-fit and re-score.** `aegis calibrate` on train, commit
   `internal/engine/calibration_default.json`; `aegis eval` on test, review
   every miss and false alert with `--details`.
5. **Baselines.** If numbers moved for a reason you accept, rewrite
   `eval/baseline*.json` with `--write-baseline` and say why in the commit.
6. **Benchmark.** Re-run the RITA and Zeek comparison
   ([benchmark.md](benchmark.md)).
7. **Release.** `aegis dataset pack ./aegis-dataset aegis-dataset-YYYY-QN.tar.gz`
   and attach the archive to a GitHub release with its SHA256SUMS. Note new
   classes and label changes in the release notes.

## Releasing a dataset

`aegis dataset pack DIR OUT.tar.gz` checks the dataset, writes `SHA256SUMS`
(sha256sum format) and packs everything into a gzipped tar with sorted entries,
fixed timestamps and owners, so the same dataset always gives the same archive
bytes. Users verify with `aegis dataset check DIR` (or `sha256sum -c SHA256SUMS`
inside the unpacked directory).

The synthetic dataset needs no archive: `aegis dataset generate --seed 7
--per-class 8` rebuilds it byte for byte. Add `--full-payload` when the
captures will be run through real Zeek or Suricata.
