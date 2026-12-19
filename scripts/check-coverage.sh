#!/usr/bin/env bash
# Fail unless every detection package has at least MIN% statement coverage
# (roadmap: >=80% in detection packages).
# Usage: scripts/check-coverage.sh [MIN]
set -euo pipefail
min=${1:-80}
pkgs=(engine ingest eval output store dataset watch capture)
fail=0
for p in "${pkgs[@]}"; do
  line=$(go test -count=1 -cover "./internal/$p" | tail -1)
  pct=$(sed -n 's/.*coverage: \([0-9.]*\)%.*/\1/p' <<<"$line")
  if [[ -z "$pct" ]]; then
    echo "FAIL internal/$p: $line"; fail=1; continue
  fi
  if awk -v a="$pct" -v m="$min" 'BEGIN{exit !(a < m)}'; then
    echo "FAIL internal/$p: ${pct}% < ${min}%"; fail=1
  else
    echo "ok   internal/$p: ${pct}%"
  fi
done
exit $fail
