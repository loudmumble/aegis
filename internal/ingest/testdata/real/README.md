# Real-tool fixtures

These files are the output of real network tools run on one synthetic Aegis
scenario (`compromised_host`, generated with `aegis dataset generate --seed 7
--per-class 2 --splits test --full-payload`, scenario `compromised_host-001`):

- `zeek9/` — Zeek 9.0.2 (`zeek/zeek` Docker image), `zeek -C -r capture.pcap`.
  `files.log`, `analyzer.log` and `packet_filter.log` were left out.
- `suricata7-eve.json.gz` — Suricata 7.0.3 (Ubuntu 24.04 package),
  `suricata -r capture.pcap -k none`, keeping only flow, http, dns and tls
  events.
- `labels.json` — the scenario's ground truth.
- `zeek9-ssh/` and `zeek9-ssh-human/` — Zeek 9.0.2 with the Aegis Zeek
  package (`deploy/zeek/aegis`) loaded, on scenarios `agent_ssh-001` (an
  agent sending whole commands over SSH) and `benign_ssh_admin-001` (a
  person typing). Each directory holds its own `labels.json`. Their
  `aegis_pkts.log` splits long packet series over several rows with the same
  uid (the package's `chunk` option), which the tests merge back.

The traffic is synthetic; the log formats are real. Tests check that Aegis
reads both tools' output and reaches the labeled detections from it.
