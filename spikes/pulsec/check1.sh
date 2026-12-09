#!/bin/sh
# Spike S1: do the probe-instrumented builds of pulsec's fuzz target run under libFuzzer?
# Runs each binary from build.sh over the seeds for a fixed number of executions, keeping the
# corpus in memory (-seed_inputs), and prints one TSV line per run:
#   variant, exit status, crash artifacts, executions, exec/s, final cov
#
#   sh spikes/pulsec/check1.sh [runs]
. "$(dirname "$0")/../common.sh"

RUNS=${1:-30000}
OUT="$BUILD_ROOT/pulsec"
D="$OUT/check1"
rm -rf "$D"
mkdir -p "$D"
# libFuzzer reads -seed_inputs=@file as one comma-separated line (a newline-separated list
# silently loads nothing).
find "$OUT/seeds" -type f | LC_ALL=C sort | paste -sd, - >"$D/seeds.list"

# A boundary mutant of the first `<` site, to see TMT-C's replay mode inside a libFuzzer process.
MUT_SITE=$(awk -F'\t' '$1 == "SITE2" && $5 == 1 && $17 == 1 { print $2; exit }' "$OUT/lowering.sites.tsv")
MUT_SPEC="1:0:$MUT_SITE:1:2:0:0" # abi 1, any build, site, rule 1 (boundary), op 2 (<=), unsigned flag, param

run() {
  name=$1 bin=$2
  shift 2
  mkdir -p "$D/$name"
  env ASAN_OPTIONS=detect_leaks=0 "$@" "$OUT/$bin" -seed=1 -runs="$RUNS" -max_len=8193 -timeout=20 \
    -rss_limit_mb=2048 -print_final_stats=1 -seed_inputs=@"$D/seeds.list" -artifact_prefix="$D/$name/" \
    >"$D/$name/log" 2>&1
  rc=$?
  crashes=$(find "$D/$name" -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' | wc -l | tr -d ' ')
  execs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$D/$name/log" | tail -n 1)
  eps=$(sed -n 's/^stat::average_exec_per_sec: *//p' "$D/$name/log" | tail -n 1)
  cov=$(grep -Eo 'cov: [0-9]+' "$D/$name/log" | tail -n 1 | cut -d' ' -f2)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$rc" "$crashes" "${execs:-?}" "${eps:-?}" "${cov:-?}"
}

printf 'variant\trc\tartifacts\texecs\texec_per_s\tcov\n'
run plain fuzz_plain
run tmtrt-control fuzz_tmtrt
run tmtrt-mutant fuzz_tmtrt TMT_C_MUTANT="$MUT_SPEC"
run spike-off fuzz_spike
echo "# mutant spec: $MUT_SPEC ($(awk -F'\t' -v s="$MUT_SITE" '$1 == "SITE2" && $2 == s { print $14 ": " $23 }' \
  "$OUT/lowering.sites.tsv"))" >&2
grep -h 'INFO: Loaded\|invalid_mutant\|ERROR' "$D"/*/log | sort | uniq -c >&2
