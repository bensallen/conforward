#!/bin/bash
# wake.sh compares two bench binaries in split mode: collector CPU with
# every console subscribed (idle and loaded), and attach latency.
#
#   A=/tmp/opencode/bench-poll B=/tmp/opencode/bench-wake OUT=wake.jsonl wake.sh
set -uo pipefail
: "${A:?}" "${B:?}" "${OUT:=/tmp/opencode/bench-run/wake.jsonl}"
here=$(dirname "$0")
run() { # label bench env...
	local label=$1 bin=$2
	shift 2
	env BENCH="$bin" "$@" "$here/run.sh" split "${SCEN[@]}" 2>>"${OUT%.jsonl}.log" | tail -1 |
		jq -c --arg l "$label" '. + {label: $l}' >>"$OUT"
}
for n in 10000 50000 100000; do
	last=$(printf 'node[00000-%05d]' $((n - 1)))
	SCEN=(idle 0)
	for v in "poll $A" "wake $B"; do
		# shellcheck disable=SC2086
		run "idle-$n-${v%% *}" ${v#* } CONSOLES=$n RATE=0 HOLD="$last" WARMUP=20 DURATION=30
	done
done
SCEN=(idle 0)
for v in "poll $A" "wake $B"; do
	# shellcheck disable=SC2086
	run "load-10000-${v%% *}" ${v#* } CONSOLES=10000 HOLD='node[00000-09999]' WARMUP=15 DURATION=30
done
SCEN=(attach 50)
for v in "poll $A" "wake $B"; do
	# shellcheck disable=SC2086
	run "attach-${v%% *}" ${v#* } CONSOLES=10000 WARMUP=15 DURATION=30
done
