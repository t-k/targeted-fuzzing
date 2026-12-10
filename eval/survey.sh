#!/bin/sh
# Campaign container side: survey every mutant of a target against each harness's seeds
# (harness/tf_survey.c), in parallel shards. Run after eval/build.sh.
#
#   sh eval/survey.sh <target> [harness...]
#
# Writes results/<target>/survey-<harness>.tsv (outside build/, so `sbx vault --harvest` brings it
# back) and a summary on stderr. MUTANTS overrides the mutant list (default: out/mutants.tsv), and
# NAME the output name (default survey: results/<target>/<NAME>-<harness>.tsv).
# Mutants killed only by a timeout are run again with a longer timeout, because the host may be
# loaded; each such retry is capped at RETRY_CAP seconds (default 600).
#
# The mutants are split into SHARDS (default 8 per CPU) shards run JOBS (default nproc) at a time,
# so that slow mutants do not leave CPUs idle at the end. BUDGET (seconds, default 0: none) stops
# the survey of a harness after that long; unfinished mutants are left out of the TSV and counted
# in the summary, and the script still exits 0 so that `--harvest` brings the rest back.
set -eu
ROOT=$(pwd)
T=$1
shift
OUT="$ROOT/build/eval/$T/out"
RES="$ROOT/results/$T"
. "$ROOT/targets/$T/target.sh"
HARNESSES=${*:-$TF_HARNESSES}
JOBS=${JOBS:-$(nproc)}
SHARDS=${SHARDS:-$((JOBS * 8))}
BUDGET=${BUDGET:-0}
SEED_TIMEOUT=${SEED_TIMEOUT:-10}
RETRY_CAP=${RETRY_CAP:-600}
MAX_TIMEOUTS=${MAX_TIMEOUTS:-3}
MUTANTS=${MUTANTS:-$OUT/mutants.tsv}
NAME=${NAME:-survey}
mkdir -p "$RES"
# max_malloc_fill_size: fresh heap blocks up to 1 MiB are filled (0xbe), not left with what earlier inputs wrote.
export ASAN_OPTIONS="exitcode=86:detect_leaks=0:allocator_may_return_null=1:max_malloc_fill_size=1048576:handle_abort=0:symbolize=0"
export UBSAN_OPTIONS="exitcode=87:halt_on_error=1:print_stacktrace=0"

for h in $HARNESSES; do
  bin="$OUT/tf_survey_$h"
  work="$OUT/$NAME-$h"
  rm -rf "$work"
  mkdir -p "$work"
  start=$(date +%s)
  deadline=0
  [ "$BUDGET" -gt 0 ] && deadline=$((start + BUDGET))
  # One shard per job (xargs appends the shard number as the last argument: BSD xargs -I limits
  # the command to 255 bytes); each writes its rows as it goes, so a shard stopped at the deadline keeps
  # the mutants it finished. Shards that start after the deadline are skipped.
  seq 1 "$SHARDS" | xargs -P "$JOBS" -n 1 sh -c '
    k=${10}
    left=0
    if [ "$7" -gt 0 ]; then
      left=$(( $7 - $(date +%s) ))
      [ "$left" -gt 0 ] || { echo "shard $k skipped (budget)" >>"$6/failed"; exit 0; }
    fi
    rc=0
    if [ "$left" -gt 0 ]; then
      timeout -s KILL "$left" "$1" -t "$2" -T "$9" -s "$k/$3" "$4" "$5" >"$6/out.$k" 2>"$6/err.$k" || rc=$?
    else
      "$1" -t "$2" -T "$9" -s "$k/$3" "$4" "$5" >"$6/out.$k" 2>"$6/err.$k" || rc=$?
    fi
    [ "$rc" -eq 0 ] || echo "shard $k exited $rc" >>"$6/failed"
  ' sh "$bin" "$SEED_TIMEOUT" "$SHARDS" "$MUTANTS" "$OUT/seeds/$h.list" "$work" "$deadline" - "$MAX_TIMEOUTS"
  # Timeouts alone: once more with four times the time, one mutant per job. A retry that runs past
  # RETRY_CAP seconds (or the budget) is stopped and the mutant keeps its first-pass row: a mutant
  # that hangs on every seed would otherwise take seeds x 4 x SEED_TIMEOUT alone.
  cat "$work"/out.* | awk -F'\t' '!/^#/ && $8 > 0 && $8 == $11' | cut -f1-5,14 >"$work/timeouts.tsv"
  rm -rf "$work/retry"
  mkdir -p "$work/retry"
  if [ -s "$work/timeouts.tsv" ]; then
    awk -v d="$work/retry" '{ f = d "/m." NR ".tsv"; print > f; close(f) }' "$work/timeouts.tsv"
    find "$work/retry" -name 'm.*.tsv' | sort | xargs -P "$JOBS" -n 1 sh -c '
      f=$8
      cap=$5
      if [ "$4" -gt 0 ]; then
        left=$(( $4 - $(date +%s) ))
        [ "$left" -gt 0 ] || { echo "retry $f skipped (budget)" >>"$6/failed"; exit 0; }
        [ "$left" -lt "$cap" ] && cap=$left
      fi
      rc=0
      timeout -s KILL "$cap" "$1" -t "$2" -T "$7" "$f" "$3" >"$f.out" 2>"$f.err" || rc=$?
      if [ "$rc" -ne 0 ]; then echo "retry $f exited $rc" >>"$6/failed"; rm -f "$f.out"; fi
    ' sh "$bin" $((SEED_TIMEOUT * 4)) "$OUT/seeds/$h.list" "$deadline" "$RETRY_CAP" "$work" "$MAX_TIMEOUTS"
  fi
  find "$work/retry" -name '*.out' -exec cat {} + >"$work/out.retry"
  [ -f "$work/failed" ] && { echo "survey $T/$h:" >&2; cat "$work/failed" >&2; }
  {
    grep -h '^# seeds' "$work"/out.[0-9]* | head -n 1
    grep -h '^# id' "$work"/out.[0-9]* | head -n 1
    # A retried mutant's second line replaces its first. "# truncated" lines (tf_survey -T) follow
    # the line they belong to, so they are kept with whichever line is used.
    cat "$work"/out.[0-9]* | awk -F'\t' 'FILENAME != "-" { if ($1 == "# truncated") tr[$2] = 1; else if ($0 !~ /^#/) retry[$1] = $0; next }
      $1 == "# truncated" { if (!($2 in retry)) print; next }
      /^#/ { next }
      { print ($1 in retry) ? retry[$1] : $0; if (($1 in retry) && ($1 in tr)) print "# truncated\t" $1 }' "$work/out.retry" -
  } >"$RES/$NAME-$h.tsv"
  awk -F'\t' -v h="$h" -v secs=$(( $(date +%s) - start )) '
    /^# truncated/ { trunc++; next }
    /^#/ { next }
    { n++ }
    $6 == "error" { err++; next }
    $6 == 0 { unreached++; next }
    $7 == 0 { noinf++; next }
    $8 == 0 { inf++; next }
    { killed++; if ($8 <= 2) few++ }
    END { printf "%s: %d of %d mutants in %d s: unreached %d, reached not infected %d, infected not killed %d, killed %d (by <= 2 seeds %d, truncated after %d timeouts %d), errors %d\n",
          h, n, total, secs, unreached, noinf, inf, killed, few, maxt, trunc, err }' total="$(grep -vc '^#' "$MUTANTS")" maxt="$MAX_TIMEOUTS" "$RES/$NAME-$h.tsv" >&2
done
