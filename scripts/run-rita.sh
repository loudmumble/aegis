#!/usr/bin/env bash
# Run RITA (https://github.com/activecm/rita, v5) over the Zeek logs of every
# scenario of an Aegis dataset and write its results to
# <scenario>/rita/rita.csv, for `aegis bench`.
#
# RITA needs a running ClickHouse (RITA pins 24.1.x; newer releases reject
# some of its queries) and its usual .env (DB_ADDRESS, CLICKHOUSE_USERNAME,
# CONFIG_DIR, ...) in the current directory or environment. Each scenario is
# imported into its own database, rebuilt on every run.
#
# Usage: scripts/run-rita.sh DATASET_DIR [LOG_SUBDIR]
#   LOG_SUBDIR defaults to zeek-stock (see scripts/run-zeek.sh).
#   RITA=/path/to/rita and RITA_CONFIG=/path/to/config.hjson override the defaults.
set -euo pipefail
ds=${1:?usage: run-rita.sh DATASET_DIR [LOG_SUBDIR]}
sub=${2:-zeek-stock}
rita=${RITA:-rita}
cfg=${RITA_CONFIG:-config.hjson}
count=0
while IFS= read -r labels; do
  dir=$(dirname "$labels")
  logs="$dir/$sub"
  [[ -f "$logs/conn.log" ]] || continue
  id=$(basename "$dir")
  db="aegis_${id//[^A-Za-z0-9]/_}"
  mkdir -p "$dir/rita"
  "$rita" import --config "$cfg" --database "$db" --logs "$logs" --rebuild >"$dir/rita/import.log" 2>&1
  "$rita" view --config "$cfg" --stdout "$db" >"$dir/rita/rita.csv" 2>"$dir/rita/view.log" || true
  count=$((count + 1))
done < <(find "$ds" -name labels.json | sort)
echo "ran RITA on $count scenarios"
