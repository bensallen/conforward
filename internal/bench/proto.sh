#!/bin/bash
# Run one protocol benchmark with the mock BMCs and clients in separate
# processes.
#
#   proto.sh ssh|websocket steady|storm [NODES] [ROUNDS]
#
# Environment: RATE (1), CONCURRENCY (256), DURATION (30s), WARMUP (5s),
# SETTLE (-1ns), OUT (result JSON), CLIENT_GMP (Go default), BENCH and WORK.
set -euo pipefail

protocol=$1
scenario=$2
nodes=${3:-10000}
rounds=${4:-10}
: "${RATE:=1}" "${CONCURRENCY:=256}" "${DURATION:=30s}" "${WARMUP:=5s}"
: "${SETTLE:=-1ns}" "${WORK:=/tmp/opencode/proto-run}" "${BENCH:=/tmp/opencode/bench}" "${PROFILE:=}"
: "${OUT:=$WORK/$protocol-$scenario.json}"
port=2200
if [ "$protocol" = websocket ]; then port=8443; fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
mkdir -p "$WORK"
cd "$root"
go build -o "$BENCH" ./internal/bench
rm -f "$WORK/ready" "$OUT"
"$BENCH" protobmc -protocol "$protocol" -nodes "$nodes" -port "$port" \
	-rate "$RATE" -ready "$WORK/ready" >"$WORK/bmc.log" 2>&1 &
pid=$!
cleanup() {
	kill -TERM "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 1200); do
	if [ -f "$WORK/ready" ]; then break; fi
	if ! kill -0 "$pid" 2>/dev/null; then
		cat "$WORK/bmc.log"
		exit 1
	fi
	sleep 0.1
done
if [ ! -f "$WORK/ready" ]; then
	echo "mock BMCs did not become ready" >&2
	exit 1
fi

if [ -n "${CLIENT_GMP:-}" ]; then
	# This affects only the client. The BMC process is already running.
	export GOMAXPROCS=$CLIENT_GMP
fi

"$BENCH" protoclient -protocol "$protocol" -scenario "$scenario" -nodes "$nodes" \
	-port "$port" -rate "$RATE" -concurrency "$CONCURRENCY" -rounds "$rounds" \
	-duration "$DURATION" -warmup "$WARMUP" -settle "$SETTLE" -profile "$PROFILE" -out "$OUT"
jq -c . "$OUT"
