#!/bin/sh
# Campaign container side: one sandbox run from staged sources to results. build/ does not
# survive the sandbox, so each run builds what it needs.
#
#   sh eval/campaign.sh survey <target>...
#       lf build and survey of every harness of each target
#   sh eval/campaign.sh trials <target> <harness> <set> <max> <run name> [variants]
#       lf, afl and cmplog builds, eval/select_targets.py over results/<target>/survey-<harness>.tsv, and
#       eval/trial.sh (TRIALS, RUNS, SECS, JOBS apply)
#   sh eval/campaign.sh flips <target> [harness...]
#       lf build, flip pseudo-mutants (eval/flips.py) at the sites of each harness's survivors,
#       their survey (results/<target>/flip-<harness>.tsv) and eval/flips_report.py
#   sh eval/campaign.sh plain <target> <harness> <seconds>
#       lf build, libFuzzer on the harness without probes (plain_<harness>) from its seeds with
#       JOBS workers; each failure found is replayed and kept in results/<target>/plain-<harness>/.
#       With PLAIN=adapter, the kill-search binary with only the original run (TF_ORIG_ONLY=1),
#       which also runs the output adapter (results/<target>/adapter-<harness>/)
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
    # Only the flavors the variants use (all of them by default).
    flavors=lf
    case " ${*:-afl afl_cmplog} " in *" afl "*) flavors="$flavors afl" ;; esac
    case " ${*:-afl afl_cmplog} " in *" afl_cmplog "*) flavors="$flavors cmplog" ;; esac
    case " $* " in *" boundary "*) flavors="$flavors boundary" ;; esac
    case " $* " in *" tf_plain "*|*" tf_dist "*|*" tf_dist_i2s "*) flavors="$flavors tf_engine" ;; esac
    # shellcheck disable=SC2086
    build "$t" $flavors
    mkdir -p "$ROOT/results/$t/$run"
    python3 "$ROOT/eval/select_targets.py" "$ROOT/results/$t/survey-$h.tsv" "$set" "$max" >"$ROOT/results/$t/$run/selected.tsv"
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
  plain)
    t=$1 h=$2 secs=$3
    build "$t" lf
    out="$ROOT/build/eval/$t/out"
    bin="$out/plain_$h" res="$ROOT/results/$t/plain-$h"
    if [ "${PLAIN:-}" = adapter ]; then
      # Any valid mutant: only the original runs.
      bin="$out/tf_kill_$h" res="$ROOT/results/$t/adapter-$h"
      export TF_ORIG_ONLY=1 TF_SITE=0 TF_RULE=1 TF_OP=2 TF_PARAM=0
    fi
    rm -rf "$out/plain-corpus-$h"
    mkdir -p "$res" "$out/plain-corpus-$h"
    log "plain $t $h: $secs s, ${JOBS:-$(nproc)} workers"
    # Seeds are read from the list into a scratch corpus, which the workers extend.
    while read -r s; do cp "$s" "$out/plain-corpus-$h/"; done <"$out/seeds/$h.list"
    (cd "$res" && ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1 UBSAN_OPTIONS=halt_on_error=1 \
      "$bin" -fork="${JOBS:-$(nproc)}" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
      -max_total_time="$secs" -max_len=8193 -timeout=30 -rss_limit_mb=4096 -artifact_prefix="$res/" \
      "$out/plain-corpus-$h" >"$res/fuzz.log" 2>&1) || true
    for a in "$res"/crash-* "$res"/timeout-* "$res"/oom-*; do
      [ -f "$a" ] || continue
      ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1 UBSAN_OPTIONS=halt_on_error=1 \
        "$bin" -timeout=30 -rss_limit_mb=4096 "$a" >"$a.replay" 2>&1 || true
    done
    log "plain $t $h: $(find "$res" -name 'crash-*' ! -name '*.replay' | wc -l) crashes, $(find "$res" -name 'timeout-*' ! -name '*.replay' | wc -l) timeouts, $(find "$res" -name 'oom-*' ! -name '*.replay' | wc -l) ooms"
    ;;
  *) echo "usage: campaign.sh survey|trials|flips|plain ..." >&2; exit 2 ;;
esac
