#!/bin/sh
# Campaign container side: one sandbox run from staged sources to results. build/ does not
# survive the sandbox, so each run builds what it needs.
#
#   sh eval/campaign.sh survey <target>...
#       lf build and survey of every harness of each target
#   sh eval/campaign.sh trials <target> <harness> <set> <max> <run name> [variants]
#       lf, afl and cmplog builds, eval/select.py over results/<target>/survey-<harness>.tsv, and
#       eval/trial.sh (TRIALS, RUNS, SECS, JOBS apply)
#   sh eval/campaign.sh flips <target> [harness...]
#       lf build, flip pseudo-mutants (eval/flips.py) at the sites of each harness's survivors,
#       their survey (results/<target>/flip-<harness>.tsv) and eval/flips_report.py
set -eu
ROOT=$(pwd)
mode=$1
shift
log() { echo "[campaign $(date +%H:%M:%S)] $*" >&2; }
build() { # <target> <flavors...>
  t=$1
  shift
  mkdir -p "$ROOT/results/$t"
  log "build $t $*"
  if ! sh "$ROOT/eval/build.sh" "$t" "$@" >"$ROOT/results/$t/build.log" 2>&1; then
    tail -40 "$ROOT/results/$t/build.log" >&2
    return 1
  fi
  tail -1 "$ROOT/results/$t/build.log" >&2
}
case $mode in
  survey)
    for t in "$@"; do
      build "$t" lf || continue
      log "survey $t"
      sh "$ROOT/eval/survey.sh" "$t"
    done
    ;;
  trials)
    t=$1 h=$2 set=$3 max=$4 run=$5
    shift 5
    build "$t" lf afl cmplog
    mkdir -p "$ROOT/results/$t/$run"
    python3 "$ROOT/eval/select.py" "$ROOT/results/$t/survey-$h.tsv" "$set" "$max" >"$ROOT/results/$t/$run/selected.tsv"
    log "trials $t $h $run"
    sh "$ROOT/eval/trial.sh" "$t" "$h" "$ROOT/results/$t/$run/selected.tsv" "$run" "$@"
    python3 "$ROOT/eval/report.py" "$ROOT/results/$t/$run/trials.tsv" lf_plain >"$ROOT/results/$t/$run/report.txt"
    ;;
  flips)
    t=$1
    shift
    . "$ROOT/targets/$t/target.sh"
    build "$t" lf
    for h in ${*:-$TF_HARNESSES}; do
      python3 "$ROOT/eval/flips.py" "$ROOT/results/$t/survey-$h.tsv" >"$ROOT/results/$t/flips-$h.tsv"
      log "flips $t $h: $(wc -l <"$ROOT/results/$t/flips-$h.tsv") pseudo-mutants"
      MUTANTS="$ROOT/results/$t/flips-$h.tsv" NAME=flip sh "$ROOT/eval/survey.sh" "$t" "$h"
      python3 "$ROOT/eval/flips_report.py" "$ROOT/results/$t/survey-$h.tsv" "$ROOT/results/$t/flip-$h.tsv" \
        >"$ROOT/results/$t/flips-report-$h.txt"
    done
    ;;
  *) echo "usage: campaign.sh survey|trials|flips ..." >&2; exit 2 ;;
esac
