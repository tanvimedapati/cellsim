#!/bin/bash
set -u
NAME=${1:?usage: deploy/run-checks.sh <run_name>}
ROOT=${CELLSIM_HOME:-$(cd "$(dirname "$0")/.." && pwd)}
RUN=${CELLSIM_RUN:-$HOME/cell-sim-run}/lab-1k
PG_PORT=${PG_PORT:-18732}
REDIS_PORT=${REDIS_PORT:-18733}
CFG=${CFG:-config/lab-1k.toml}
OUT=$ROOT/results/$NAME
BIN=$ROOT/target/release
PG="psql -h 127.0.0.1 -p $PG_PORT -U cellsim cell"
REDIS="redis-cli -p $REDIS_PORT"
SAMPLE_EVERY=60
PORTS="18711 18712 18713 18714 18715 18716"
cd "$ROOT" || exit 1
mkdir -p "$OUT" "$RUN/old"

if [ -f "$RUN/pids" ]; then
  for pid in $(awk '{print $2}' "$RUN/pids"); do kill "$pid" 2>/dev/null; done
  sleep 2
fi
: > "$RUN/pids"

STAMP=$(date +%Y%m%d-%H%M%S)
for d in fleet reg; do
  [ -d "$RUN/$d" ] && mv "$RUN/$d" "$RUN/old/$d-$STAMP"
done
$PG -q -c "TRUNCATE audit, kauth, key_sets, endpoints, policy_bundles RESTART IDENTITY CASCADE" || exit 1
$REDIS FLUSHALL > /dev/null || exit 1

cp "$CFG" "$OUT/config.toml"
for p in rcp-stub eki-stub cpol cgw epm; do
  nohup "$BIN/$p" "$CFG" > "$OUT/$p.log" 2>&1 &
  echo "$p $!" >> "$RUN/pids"
  sleep 2
done

(
  while true; do
    echo "$(date +%T) $(ps -o comm=,rss=,pcpu= -C epm,cgw,rcp-stub,eki-stub,ctl | tr '\n' ';')" >> "$OUT/usage.log"
    sleep $SAMPLE_EVERY
  done
) &
SAMPLER=$!

"$BIN/ctl" run "$CFG" all "$OUT" 2>&1 | tee "$OUT/checks.txt"
STATUS=${PIPESTATUS[0]}

kill $SAMPLER 2>/dev/null
for port in $PORTS; do
  curl -s "127.0.0.1:$port/metrics" > "$OUT/metrics-$port.txt"
done
for pid in $(awk '{print $2}' "$RUN/pids"); do kill "$pid" 2>/dev/null; done
sleep 1
echo "exit status $STATUS" | tee -a "$OUT/checks.txt"
exit $STATUS
