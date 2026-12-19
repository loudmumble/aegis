# Running Aegis on Security Onion

Security Onion already runs Zeek and Suricata and ships logs into its
Elastic stack, so Aegis only needs to read the logs and hand its alerts to
the same pipeline.

> Status: these steps follow Security Onion 2.4's documented layout but
> have not been run on a live Security Onion install. Check the paths on
> your sensor before you enable the service.

## 1. Find the logs

On a sensor (or standalone/eval install):

```sh
ls /nsm/zeek/logs/current/      # conn.log, ssl.log, http.log, dns.log ... (JSON)
ls /nsm/suricata/               # eve JSON
```

Aegis reads Zeek's JSON logs as well as TSV; formats are detected per file.

## 2. Install Aegis

```sh
sudo install -m 0755 aegis /usr/local/bin/aegis
sudo install -D -m 0644 deploy/config/aegis.yaml /etc/aegis/aegis.yaml
sudo install -m 0644 deploy/systemd/aegis-watch.service /etc/systemd/system/
```

Edit `/etc/systemd/system/aegis-watch.service` so `ExecStart` reads
`/nsm/zeek/logs/current`, and in `/etc/aegis/aegis.yaml` set
`alerts.json_log_path: /var/lib/aegis/alerts.jsonl`, `output_format: ecs`
and `detect.internal_nets` to your ranges. Then:

```sh
sudo systemctl daemon-reload && sudo systemctl enable --now aegis-watch
journalctl -u aegis-watch -f
```

The unit runs as a dynamic user with read-only access to the system, so
the Zeek log directory must be world-readable (it is by default) or you add
`SupplementaryGroups=` for the group that owns it.

## 3. Load the Aegis Zeek package (optional, recommended)

Add `@load /opt/aegis/deploy/zeek/aegis/scripts` to Security Onion's Zeek
local policy (Salt-managed; see the Security Onion docs on custom Zeek
scripts) so SSH-agent timing and token-stream shape work from logs.

## 4. Get alerts into Elastic

Use Elastic Fleet in Security Onion to add a Custom Logs integration that
reads `/var/lib/aegis/alerts.jsonl` with JSON parsing into an
`aegis-alerts` data stream (or index), then:

- load `deploy/elastic/aegis-index-template.json` (Dev Tools:
  `PUT _index_template/aegis-alerts`), and
- import `deploy/elastic/aegis-kibana.ndjson` (Stack Management → Saved
  Objects) for the "Aegis overview" dashboard.

The template and dashboard were tested on Elasticsearch and Kibana 8.17.0:
alerts index without mapping errors and every dashboard panel renders.
