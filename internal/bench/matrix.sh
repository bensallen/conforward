#!/bin/bash
# matrix.sh runs every mode and scenario and appends JSON lines to OUT.
#
#   CONSOLES=10000 OUT=results.jsonl matrix.sh
set -uo pipefail
: "${OUT:=/tmp/opencode/bench-run/results.jsonl}"
here=$(dirname "$0")
: "${SCENARIOS:=idle 0,attach 50,tail 4,login 100,burn 8}"
: "${MODES:=single split splittls}"
IFS=, read -ra scenarios <<<"$SCENARIOS"
for s in "${scenarios[@]}"; do
	for mode in $MODES; do
		# shellcheck disable=SC2086
		"$here/run.sh" "$mode" $s 2>>"${OUT%.jsonl}.log" | tail -1 >>"$OUT"
	done
done
