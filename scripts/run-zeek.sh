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
# The Aegis Zeek package (deploy/zeek/aegis) is loaded so aegis_pkts.log is
# written; set STOCK=1 to run stock Zeek without it (then SSH keystroke
# timing, token-stream shape and in-connection callbacks are unavailable).
#
# OUT names the output subdirectory (default zeek-real). EXTRA adds Zeek
# scripts, for example EXTRA=local to load the stock site policy and its
# notices (SSH brute forcing, SQL injection, ...) for `aegis bench`:
#   STOCK=1 OUT=zeek-stock EXTRA=local scripts/run-zeek.sh DATASET_DIR
#
# Usage: scripts/run-zeek.sh DATASET_DIR [ZEEK_IMAGE]
# Needs Docker (uses the official zeek/zeek image) or a local `zeek` binary
# (set ZEEK=zeek).
set -euo pipefail
ds=${1:?usage: run-zeek.sh DATASET_DIR [ZEEK_IMAGE]}
image=${2:-zeek/zeek:latest}
ds=$(cd "$ds" && pwd)
pkg="$(cd "$(dirname "$0")/.." && pwd)/deploy/zeek/aegis"
outname=${OUT:-zeek-real}
scripts=()
[[ "${STOCK:-}" == "1" ]] || scripts=(/pkg/scripts)
read -r -a extra <<< "${EXTRA:-}"
scripts+=("${extra[@]}")
count=0
while IFS= read -r pcap; do
  dir=$(dirname "$pcap")
  out="$dir/$outname"
  mkdir -p "$out"
  rm -f "$out"/*.log  # logs from an earlier run must not linger
  if [[ "${ZEEK:-}" != "" ]]; then
    local_scripts=()
    [[ "${STOCK:-}" == "1" ]] || local_scripts=("$pkg/scripts")
    local_scripts+=("${extra[@]}")
    (cd "$out" && "$ZEEK" -C -r "$pcap" "${local_scripts[@]}" >/dev/null)
  else
    docker run --rm --user "$(id -u):$(id -g)" -v "$dir:/w" -v "$pkg:/pkg:ro" -w "/w/$outname" "$image" \
      zeek -C -r /w/capture.pcap "${scripts[@]}" >/dev/null
  fi
  rm -f "$out/packet_filter.log" "$out/loaded_scripts.log"
  count=$((count + 1))
done < <(find "$ds" -name capture.pcap | sort)
echo "ran Zeek on $count captures"
