#!/usr/bin/env bash
# Run Suricata over every scenario capture of an Aegis dataset and write the
# EVE log to <scenario>/suricata-real/eve.json, so
# `aegis eval --input zeek --log-dir suricata-real` scores Aegis on
# Suricata's output. Generate the dataset with --full-payload first.
#
# Usage: scripts/run-suricata.sh DATASET_DIR
# Needs a local `suricata` binary (tested with 7.0.3).
set -euo pipefail
ds=${1:?usage: run-suricata.sh DATASET_DIR}
count=0
while IFS= read -r pcap; do
  out="$(dirname "$pcap")/suricata-real"
  mkdir -p "$out"
  tmp=$(mktemp -d)
  suricata -r "$pcap" -l "$tmp" -k none >/dev/null 2>&1
  # Keep the event types Aegis reads.
  grep -E '"event_type":"(flow|http|dns|tls|ssh)"' "$tmp/eve.json" > "$out/eve.json" || true
  rm -r "$tmp"
  count=$((count + 1))
done < <(find "$ds" -name capture.pcap | sort)
echo "ran Suricata on $count captures"
