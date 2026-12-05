#!/bin/sh
# Property fuzzing of kage-rewrite: runs the four targets in parallel.
#   sh fuzz/run.sh [seconds per target, default 660]
# A violated property is a crash saved under fuzz/artifacts/<target>/.
set -eu
cd "$(dirname "$0")"
secs=${1:-660}

for t in apply validate matchers helpers; do mkdir -p "corpus/$t"; done
cargo +nightly fuzz build --release
pids=
for t in apply validate matchers helpers; do
  cargo +nightly fuzz run --release "$t" "corpus/$t" -- -max_total_time="$secs" -max_len=8192 \
    -print_final_stats=1 > "fuzz-$t.log" 2>&1 &
  pids="$pids $!"
done
for p in $pids; do wait "$p" || true; done
grep -H -E "stat::number_of_executed_units|stat::peak_rss|ERROR|panicked" fuzz-*.log || true
