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
```

## Cost

Each recorded connection adds one line whose size grows with its packet
count (about 8 bytes per packet). The package handles `tcp_packet`, which
Zeek raises for every TCP packet; keep the port set small on busy links.
Volume and CPU on a production link have not been measured yet.

## What was tested

Zeek 9.0.2 (`zeek/zeek` Docker image) with the package loaded, alone and
together with the `local` policy, on the synthetic Aegis dataset captures.
With it, Aegis scored the same on Zeek's logs as on the raw captures (all
labeled detections found, no false alerts on 48 scenarios); without it the
SSH-agent and in-connection-callback classes are missed. Repository tests
include real Zeek output with the package (`internal/ingest/testdata/real`).
