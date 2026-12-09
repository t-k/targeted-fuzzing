#!/bin/sh
# Campaign container side: survey every mutant of a target against each harness's seeds
# (harness/tf_survey.c), in parallel shards. Run after eval/build.sh.
#
#   sh eval/survey.sh <target> [harness...]
#
# Writes results/<target>/survey-<harness>.tsv (outside build/, so `sbx vault --harvest` brings it
# back) and a summary on stderr. MUTANTS overrides the mutant list (default: out/mutants.tsv). Mutants killed only by a timeout are run again alone with a
# longer timeout, because the host may be loaded.
set -eu
ROOT=$(pwd)
T=$1
shift
OUT="$ROOT/build/eval/$T/out"
RES="$ROOT/results/$T"
. "$ROOT/targets/$T/target.sh"
HARNESSES=${*:-$TF_HARNESSES}
SHARDS=${SHARDS:-$(nproc)}
SEED_TIMEOUT=${SEED_TIMEOUT:-10}
MUTANTS=${MUTANTS:-$OUT/mutants.tsv}
mkdir -p "$RES"
export ASAN_OPTIONS="exitcode=86:detect_leaks=0:allocator_may_return_null=1:handle_abort=0"
export UBSAN_OPTIONS="exitcode=87:halt_on_error=1:print_stacktrace=0"

for h in $HARNESSES; do
  bin="$OUT/tf_survey_$h"
  work="$OUT/survey-$h"
  rm -rf "$work"
  mkdir -p "$work"
  start=$(date +%s)
  k=1
  while [ "$k" -le "$SHARDS" ]; do
    "$bin" -t "$SEED_TIMEOUT" -s "$k/$SHARDS" "$MUTANTS" "$OUT/seeds/$h.list" >"$work/out.$k" 2>"$work/err.$k" &
    k=$((k + 1))
  done
  wait
  # Timeouts alone: once more with four times the time.
  cat "$work"/out.* | awk -F'\t' '!/^#/ && $8 > 0 && $8 == $11' | cut -f1-5,14 >"$work/timeouts.tsv"
  : >"$work/out.retry"
  if [ -s "$work/timeouts.tsv" ]; then
    "$bin" -t $((SEED_TIMEOUT * 4)) "$work/timeouts.tsv" "$OUT/seeds/$h.list" >"$work/out.retry" 2>"$work/err.retry" || true
  fi
  {
    grep -h '^# seeds' "$work/out.1"
    grep -h '^# id' "$work/out.1"
    # A retried mutant's second line replaces its first.
    cat "$work"/out.[0-9]* | grep -v '^#' | awk -F'\t' 'FILENAME != "-" { if ($0 !~ /^#/) retry[$1] = $0; next }
      { print ($1 in retry) ? retry[$1] : $0 }' "$work/out.retry" -
  } >"$RES/survey-$h.tsv"
  awk -F'\t' -v h="$h" -v secs=$(( $(date +%s) - start )) '
    /^#/ { next }
    { n++ }
    $6 == "error" { err++; next }
    $6 == 0 { unreached++; next }
    $7 == 0 { noinf++; next }
    $8 == 0 { inf++; next }
    { killed++; if ($8 <= 2) few++ }
    END { printf "%s: %d mutants in %d s: unreached %d, reached not infected %d, infected not killed %d, killed %d (by <= 2 seeds %d), errors %d\n",
          h, n, secs, unreached, noinf, inf, killed, few, err }' "$RES/survey-$h.tsv" >&2
done
