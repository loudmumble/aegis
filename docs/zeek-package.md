# Aegis Zeek package

Stock Zeek logs carry connection summaries, not packet timing. Three Aegis
detections need timing:

- SSH sessions driven by an agent (whole commands, no typing),
- LLM-like token streams from endpoints that are not known providers,
- periodic callbacks inside one long-lived connection.

The package in `deploy/zeek/aegis` adds `aegis_pkts.log`: for TCP
connections to ports 22, 80, 443, 8000, 8080 and 8443 it records the time,
direction and size of up to 2000 payload packets per connection. It never
logs payload bytes.

## Install

```sh
# With zkg, from a checkout
zkg install ./deploy/zeek/aegis

# Or load the scripts directly
zeek -i eth0 local /path/to/aegis/deploy/zeek/aegis/scripts
# zeekctl: add to local.zeek
@load /path/to/aegis/deploy/zeek/aegis/scripts
```

For JA4 in `ssl.log` add the FoxIO package: `zkg install zeek/foxio/ja4`.

## Options

```zeek
redef Aegis::ports += { 9443/tcp };   # more ports
redef Aegis::all_tcp = T;             # every TCP connection (more volume)
redef Aegis::max_pkts = 500;          # fewer packets per connection
redef Aegis::chunk = 200;             # packets per log row (default 200)
```

Long series are split over several rows with the same `uid` so the `pkts`
field stays under Zeek's 4096-byte string field limit
(`Log::default_max_field_string_bytes`); Aegis merges the rows. Without the
split, Zeek truncates the field and logs `log_string_field_truncated` in
`weird.log`.

## Cost

Each recorded connection adds one line per 200 packets, about 8 to 15 bytes
per packet. The package handles `tcp_packet`, which
Zeek raises for every TCP packet; keep the port set small on busy links.
Volume and CPU on a production link have not been measured yet.

## What was tested

Zeek 9.0.2 (`zeek/zeek` Docker image) with the package loaded, alone and
together with the `local` policy, on the synthetic Aegis dataset captures.
On the 192-scenario test split, Aegis scored the same on Zeek's logs as on
the raw captures: every labeled detection found, 3 false alerts (scripted SSH
from CI runners) over 174 benign host-days. Without the package the SSH-agent
and in-connection-callback classes are missed. See [benchmark.md](benchmark.md). Repository tests
include real Zeek output with the package (`internal/ingest/testdata/real`).
