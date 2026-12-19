#!/usr/bin/env bash
# Run real Zeek over every scenario capture of an Aegis dataset and write the
# logs to <scenario>/zeek-real/, so `aegis eval --input zeek --log-dir
# zeek-real` can score Aegis on Zeek's own output instead of the logs Aegis
# derives itself.
#
# Generate the dataset with --full-payload first: Zeek ignores the payload of
# snaplen-truncated packets, so on truncated captures it misses HTTP
# responses after the first one on a keep-alive connection.
#
# Usage: scripts/run-zeek.sh DATASET_DIR [ZEEK_IMAGE]
# Needs Docker (uses the official zeek/zeek image) or a local `zeek` binary
# (set ZEEK=zeek).
set -euo pipefail
ds=${1:?usage: run-zeek.sh DATASET_DIR [ZEEK_IMAGE]}
image=${2:-zeek/zeek:latest}
ds=$(cd "$ds" && pwd)
count=0
while IFS= read -r pcap; do
  dir=$(dirname "$pcap")
  out="$dir/zeek-real"
  mkdir -p "$out"
  if [[ "${ZEEK:-}" != "" ]]; then
    (cd "$out" && "$ZEEK" -C -r "$pcap" LogAscii::use_json=F >/dev/null)
  else
    docker run --rm --user "$(id -u):$(id -g)" -v "$dir:/w" -w /w/zeek-real "$image" \
      zeek -C -r /w/capture.pcap >/dev/null
  fi
  rm -f "$out/packet_filter.log" "$out/loaded_scripts.log"
  count=$((count + 1))
done < <(find "$ds" -name capture.pcap | sort)
echo "ran Zeek on $count captures"
