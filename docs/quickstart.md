# Quickstart: install to first alert

This takes a few minutes on a machine that already runs Zeek (or Suricata).
The timings below were measured in a test container; your network decides
how long until there is something to alert on.

## 1. Install

Pick one:

```sh
# Go toolchain
go install github.com/loudmumble/aegis@latest

# Docker (from a checkout)
docker build -t aegis .

# Release binary
curl -LO https://github.com/loudmumble/aegis/releases/latest/download/aegis_linux_amd64.tar.gz
tar xzf aegis_linux_amd64.tar.gz && sudo install -m 0755 aegis /usr/local/bin/
```

## 2. Point it at your logs

```sh
# Zeek (logs/current holds the live logs)
aegis watch /opt/zeek/logs/current

# Suricata
aegis watch /var/log/suricata/eve.json

# Docker
docker run -d --name aegis -v /opt/zeek/logs/current:/logs:ro -v aegis-data:/data aegis
```

`aegis watch` reads what is already in the files, then follows them. Each
finding alerts once (again only if it gets more severe). History lives in
SQLite (`./aegis-data/aegis.db`, or `/data/aegis.db` in the container), so
beaconing is scored across days and signals correlate across restarts.

## 3. See an alert without waiting for an incident

```sh
aegis dataset generate -o /tmp/aegis-demo --per-class 1 --class compromised_host --splits test
aegis analyze /tmp/aegis-demo/test/compromised_host-001/zeek --skip-llm
```

The second command prints a correlated lead (LLM egress + agent-like
operator behavior, sometimes + beaconing) for the synthetic compromised
host, with triage text under `-v`.

Measured: the Docker image built from this repository went from `docker run`
to four ECS alerts in 0.34 s on real Zeek 9.0.2 logs of that scenario.

## 4. Tune before you trust the counts

Out of the box, Aegis does not know which hosts may use LLM services or
which periodic traffic is expected. On the synthetic benchmark an untuned
deployment raised 2.4 false alerts per host-week against 0.04 with the
site's inventory and allowlist. Do this first:

1. List hosts approved to use LLM APIs in an inventory file
   (`detect.egress.inventory_file`, see [tuning.md](tuning.md)).
2. Allowlist known telemetry, update and monitoring destinations
   (`detect.allowlist`).
3. Set `detect.internal_nets` to your address space.

## 5. Send alerts to your SIEM

Set `alerts.output_format: ecs` (or `ocsf`) and ship
`alerts.jsonl` with your log shipper. Ready-made content:

- Elastic: `deploy/elastic/aegis-index-template.json` and
  `deploy/elastic/aegis-kibana.ndjson` (dashboard "Aegis overview")
- Splunk: `deploy/splunk/` (inputs.conf, props.conf, dashboard XML)
- Sigma: `aegis export sigma -o rules/` (one rule per detection, matching on
  `rule.id`)

For SSH keystroke timing, LLM token-stream shape and callbacks inside long
connections from Zeek, load the Aegis Zeek package (`deploy/zeek/aegis`);
see [zeek-package.md](zeek-package.md).
