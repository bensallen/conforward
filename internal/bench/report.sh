#!/bin/bash
# report.sh prints a Markdown table from matrix.sh results.
#
#   DURATION=45 report.sh results.jsonl
#
# CPU % is of one core over the measured window. In single mode the
# collector figure includes the frontend.
set -euo pipefail
: "${DURATION:=45}"
echo "| scenario | mode | write p99 µs | write p99.9 µs | late p99 µs | kafka lag p99 ms | sched p99 µs | collector CPU % | frontend CPU % | user p50/p99 ms | lost |"
echo "|---|---|---|---|---|---|---|---|---|---|---|"
jq -r --argjson d "$DURATION" '
  def r(x): (x * 10 | round) / 10;
  [ .scenario + (if .n > 0 then " \(.n)" else "" end),
    .mode,
    r(.write.p99_us), r(.write.p999_us), r(.late.p99_us),
    r(.kafka_lag.p99_us / 1000), r(.sched_latency.p99_us),
    r(.cpu_s * 100 / $d),
    (if .frontend == null then "-" else r(.frontend.cpu_s * 100 / $d) end),
    (if .load.latency.n > 0 then "\(r(.load.latency.p50_us / 1000))/\(r(.load.latency.p99_us / 1000))"
     elif .load.login_latency.n > 0 then "login \(r(.load.login_latency.p50_us / 1000))/\(r(.load.login_latency.p99_us / 1000))"
     else "-" end),
    (.kafka_lost + .load.lost)
  ] | map(tostring) | "| " + join(" | ") + " |"' "$1"
