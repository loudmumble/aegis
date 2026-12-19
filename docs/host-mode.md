# Host mode: tying LLM egress to a process

Network evidence says which host talked to an LLM service. A host sensor
can say which process did. Aegis reads process-attributed connection events
as JSON lines and adds the process to LLM egress findings ("opened by
/usr/bin/python3 (pid 4242)").

## Event format

One JSON object per line. Field names follow common eBPF sensor output;
both spellings in each row are accepted.

| field | alternatives | meaning |
|---|---|---|
| `ts` (seconds) | `timestamp` (RFC 3339) | event time |
| `pid` | | process id |
| `comm` | | process name (required) |
| `exe` | | executable path |
| `user` | | user name |
| `saddr` | `src_ip` | the host's own address (required) |
| `daddr` | `dst_ip` | destination address (required) |
| `dport` | `dst_port` | destination port |
| `proto` | | `tcp` (default) or `udp` |
| `sni` | | TLS server name, if the sensor sees it |

```json
{"ts":1714557600.5,"pid":4242,"comm":"python3","exe":"/usr/bin/python3","user":"bob","saddr":"10.0.0.5","daddr":"192.0.2.9","dport":443,"proto":"tcp","sni":"api.openai.com"}
```

Without `sni`, Aegis uses the DNS answers it has seen for that host to name
the destination, then the provider IP ranges file.

## Feeding it

Any sensor that can emit these fields works. Examples:

- An eBPF connect tracer (for example the loudmumble ebpf-sensors project,
  bcc's `tcpconnect`, or Tetragon) with its JSON output mapped to the fields
  above.
- osquery's `process_open_sockets` table, converted with jq:

  ```sh
  osqueryi --json "select p.pid, p.name as comm, p.path as exe, s.local_address as saddr,
    s.remote_address as daddr, s.remote_port as dport from process_open_sockets s
    join processes p using (pid) where s.remote_port != 0" |
    jq -c --argjson ts "$(date +%s)" '.[] | . + {ts: $ts, pid: (.pid|tonumber), dport: (.dport|tonumber)}' >> /var/log/aegis/proc.jsonl
  ```

Then analyze or watch the file together with the network logs:

```sh
aegis watch /opt/zeek/logs/current /var/log/aegis/proc.jsonl
```

> Status: the format and its handling are covered by tests
> (`internal/ingest`, `internal/engine`). The ebpf-sensors project's own
> output format could not be checked from this repository, so map its
> fields with jq or a small adapter if they differ.
