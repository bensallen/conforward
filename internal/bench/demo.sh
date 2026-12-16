#!/bin/bash
# demo.sh starts a single-process instance and a split instance side by
# side, each with mock shells on node00000-node00009 and background load
# on the other consoles, for trying console latency by hand.
#
#   demo.sh            then, in another terminal:
#   ssh -F none -p 2222 -i KEYS/user_key -t 127.0.0.1 console node00000   # single
#   ssh -F none -p 2223 -i KEYS/user_key -t 127.0.0.1 console node00000   # split
#
# Environment:
#   CONSOLES       consoles per instance (10000)
#   RATE           background writes per second per console (15)
#   BMC_DELAY      mock shell reply delay, as a BMC round trip (0)
#   FEED_INTERVAL  split feed poll interval (5ms)
#   SPLIT_ADDR     split feed address (unix:$WORK/demo.sock); tls:127.0.0.1:22233 for mTLS
#
# Ctrl-C stops everything.
set -euo pipefail
: "${CONSOLES:=10000}" "${RATE:=15}" "${BMC_DELAY:=0}" "${FEED_INTERVAL:=5ms}"
: "${BENCH:=/tmp/opencode/bench}" "${WORK:=/tmp/opencode/bench-demo}"
: "${SPLIT_ADDR:=unix:$WORK/demo.sock}"
mkdir -p "$WORK"
cd "$WORK"
[ -f keys/user_key ] || "$BENCH" keys -dir keys
rm -rf files-*
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

"$BENCH" broker -port 19093 &
pids+=($!)
sleep 1
common=(-consoles "$CONSOLES" -rate "$RATE" -shells 10 -bmc-delay "$BMC_DELAY"
	-broker 127.0.0.1:19093 -keys keys -warmup 1s -duration 1000000h -out /dev/null)
"$BENCH" collector -mode single -ssh 127.0.0.1:2222 -files files-single "${common[@]}" &
pids+=($!)
"$BENCH" collector -mode split -feed "$SPLIT_ADDR" -feed-interval "$FEED_INTERVAL" -files files-split "${common[@]}" &
pids+=($!)
sleep 2
"$BENCH" frontend -feed "$SPLIT_ADDR" -ssh 127.0.0.1:2223 -keys keys -duration 1000000h -out /dev/null &
pids+=($!)
cat <<EOF

single: ssh -F none -p 2222 -i $WORK/keys/user_key -t 127.0.0.1 console node00000
split:  ssh -F none -p 2223 -i $WORK/keys/user_key -t 127.0.0.1 console node00000

Mock shells run on node00000-node00009. Try typing, "seq 5000", "flood 2000"
and "lat 50" (prints a timestamp every 100 ms; compare the times across
two terminals). Detach with ~. (OpenSSH escape). Ctrl-C here stops all.
Split feed: $SPLIT_ADDR, poll $FEED_INTERVAL. BMC delay: $BMC_DELAY.
EOF
wait
