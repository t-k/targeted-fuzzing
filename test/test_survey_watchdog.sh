#!/bin/sh
# tf_survey must finish when a seed hangs in a way its alarm() cannot end: the seed is left out
# by the parent's watchdog, and the other seeds still run.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RT=$ROOT/build/eval/tmt-c/src/src/runtime
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-watchdog.XXXXXX")
trap 'rm -rf "$W"' EXIT
# The target hooks are weak references; Apple's linker needs them named as allowed undefined.
weak=""
[ "$(uname)" = Darwin ] && weak="-Wl,-U,_tf_target_observe -Wl,-U,_tf_target_initialize"
${CC:-/usr/bin/clang} $weak -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/runtime/generated" -I"$RT" \
  "$ROOT/harness/tf_survey.c" "$ROOT/harness/tf_run.c" "$ROOT/test/hang_target.c" "$ROOT/runtime/tf_rt.c" \
  "$ROOT/runtime/generated/TfInfect.c" "$RT/tmt_c_rt_core.c" -o "$W/survey"
printf 'a' >"$W/s0"; printf 'hang' >"$W/s1"; printf 'b' >"$W/s2"
printf '%s\n' "$W/s0" "$W/s1" "$W/s2" >"$W/seeds"
printf '0000000000000001\t0\t1\t2\t0\tnot reached\n' >"$W/mutants.tsv"
start=$(date +%s)
rc=0; timeout 60 "$W/survey" -t 1 "$W/mutants.tsv" "$W/seeds" >"$W/out" 2>"$W/err" || rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: tf_survey exited $rc (124: did not finish in 60 s)"; exit 1; }
secs=$(( $(date +%s) - start ))
grep -q 'watchdog: seed 1' "$W/err" || { echo "FAIL: no watchdog message"; cat "$W/err"; exit 1; }
grep -q '^# seeds=3 excluded=1$' "$W/out" || { echo "FAIL: seed 1 not left out"; cat "$W/out"; exit 1; }
[ "$secs" -le 30 ] || { echo "FAIL: took $secs s"; exit 1; }
echo "test_survey_watchdog: ok ($secs s)"
