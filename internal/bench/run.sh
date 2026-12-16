#!/bin/bash
# run.sh runs one bench scenario and prints the result as one JSON line.
#
#   run.sh MODE SCENARIO [N]
#
# MODE is single, split (Unix socket) or splittls (mTLS over loopback).
# SCENARIO is idle, attach, tail, login or burn. Environment:
#
#   CONSOLES   consoles on the collector (10000)
#   RATE       writes per second per console (15)
#   WARMUP     seconds before measuring (15)
#   DURATION   measured seconds (45)
#   FRONT_CPU  CPUQuota of the frontend scope in split modes (400%)
#   FRONT_MEM  MemoryMax of the frontend scope in split modes (4G)
#   SVC_CPUS   CPUs for the collector and frontend (0-11)
#   AUX_CPUS   CPUs for the broker and load generator (12-15)
#   SPAN       consoles per tail (1000)
#   HOLD       split modes: nodeset the frontend keeps subscribed (none)
#   PROFILE    file prefix: write PREFIX-{collector,frontend,load}.{cpu,trace,heap}
#
# The collector runs in a scope with CPUWeight=1000. In split modes the
# frontend shares SVC_CPUS in a scope with CPUWeight=100, FRONT_CPU and
# FRONT_MEM.
set -euo pipefail

mode=$1 scenario=$2 n=${3:-0}
: "${CONSOLES:=10000}" "${RATE:=15}" "${WARMUP:=15}" "${DURATION:=45}"
: "${FRONT_CPU:=400%}" "${FRONT_MEM:=4G}" "${SVC_CPUS:=0-11}" "${AUX_CPUS:=12-15}"
: "${BENCH:=/tmp/opencode/bench}" "${WORK:=/tmp/opencode/bench-run}"

mkdir -p "$WORK"
cd "$WORK"
[ -f keys/user_key ] || "$BENCH" keys -dir keys
rm -rf files c.json l.json f.json
ssh_addr=127.0.0.1:22222
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
}
trap cleanup EXIT

taskset -c "$AUX_CPUS" "$BENCH" broker -port 19092 &
pids+=($!)
sleep 1

coll=(-consoles "$CONSOLES" -rate "$RATE" -files files -keys keys
	-warmup "${WARMUP}s" -duration "${DURATION}s" -out c.json)
if [ -n "${PROFILE:-}" ]; then
	coll+=(-profile "$PROFILE-collector")
fi
burn=0
loadscen=$scenario
if [ "$scenario" = burn ]; then
	burn=$n
	loadscen=idle
fi

case $mode in
single)
	systemd-run --user --scope --quiet -p CPUWeight=1000 \
		taskset -c "$SVC_CPUS" "$BENCH" collector -mode single -ssh "$ssh_addr" -burn "$burn" "${coll[@]}" &
	cpid=$!
	;;
split | splittls)
	feed=unix:$WORK/feed.sock
	[ "$mode" = splittls ] && feed=tls:127.0.0.1:22223
	systemd-run --user --scope --quiet -p CPUWeight=1000 \
		taskset -c "$SVC_CPUS" "$BENCH" collector -mode split -feed "$feed" "${coll[@]}" &
	cpid=$!
	sleep 2
	systemd-run --user --scope --quiet -p CPUWeight=100 -p CPUQuota="$FRONT_CPU" -p MemoryMax="$FRONT_MEM" \
		taskset -c "$SVC_CPUS" "$BENCH" frontend -feed "$feed" -ssh "$ssh_addr" -keys keys -burn "$burn" -hold "${HOLD:-}" ${PROFILE:+-profile "$PROFILE-frontend"} \
		-warmup "$((WARMUP - 2))s" -duration "${DURATION}s" -out f.json &
	pids+=($!)
	;;
*)
	echo "mode $mode" >&2
	exit 2
	;;
esac
pids+=("$cpid")

# Start the load after the frontend listens.
for _ in $(seq 100); do
	(exec 3<>/dev/tcp/127.0.0.1/22222) 2>/dev/null && break
	sleep 0.1
done
taskset -c "$AUX_CPUS" "$BENCH" load -ssh "$ssh_addr" -keys keys -scenario "$loadscen" -n "${n:-1}" \
	-consoles "$CONSOLES" -span "${SPAN:-1000}" -warmup "$((WARMUP - 3))s" -duration "${DURATION}s" -out l.json ${PROFILE:+-profile "$PROFILE-load"}
wait "$cpid"
[ -s f.json ] || echo null >f.json
jq -c --arg mode "$mode" --arg scen "$scenario" --argjson n "$n" \
	--slurpfile l l.json --slurpfile f f.json \
	'. + {mode: $mode, scenario: $scen, n: $n, load: $l[0], frontend: $f[0]}' c.json
