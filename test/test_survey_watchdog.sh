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
if [ "${TF_USE_MOCK_RT:-0}" != "1" ] && [ -f "$RT/tmt_c_rt_core.c" ]; then
  ${CC:-/usr/bin/clang} $weak -D_GNU_SOURCE -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/runtime/generated" -I"$RT" \
    "$ROOT/harness/tf_survey.c" "$ROOT/harness/tf_run.c" "$ROOT/test/hang_target.c" "$ROOT/runtime/tf_rt.c" \
    "$ROOT/runtime/generated/TfInfect.c" "$RT/tmt_c_rt_core.c" -o "$W/survey"
else
  ${CC:-/usr/bin/clang} $weak -D_GNU_SOURCE -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Werror -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/test/mock_tmt_rt" \
    "$ROOT/harness/tf_survey.c" "$ROOT/harness/tf_run.c" "$ROOT/test/hang_target.c" "$ROOT/test/mock_tmt_rt/mock_survey_rt.c" -o "$W/survey"
fi
printf 'a' >"$W/s0"; printf 'hang' >"$W/s1"; printf 'b' >"$W/s2"
printf '%s\n' "$W/s0" "$W/s1" "$W/s2" >"$W/seeds"
printf '0000000000000001\t0\t1\t2\t0\tnot reached\n' >"$W/mutants.tsv"
start=$(date +%s)
rc=0
python3 - "$W/survey" "$W/mutants.tsv" "$W/seeds" "$W/out" "$W/err" <<'PY' || rc=$?
import os, signal, subprocess, sys
survey, mutants, seeds, out_p, err_p = sys.argv[1:6]
with open(out_p, "wb") as fout, open(err_p, "wb") as ferr:
    proc = subprocess.Popen([survey, "-t", "1", mutants, seeds], stdout=fout, stderr=ferr, start_new_session=True)
    try:
        raise SystemExit(proc.wait(timeout=60))
    except subprocess.TimeoutExpired:
        raise SystemExit(124)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
PY
[ "$rc" -eq 0 ] || { echo "FAIL: tf_survey exited $rc (124: did not finish in 60 s)"; exit 1; }
secs=$(( $(date +%s) - start ))
grep -q 'watchdog: seed 1' "$W/err" || { echo "FAIL: no watchdog message"; cat "$W/err"; exit 1; }
grep -q '^# seeds=3 excluded=1$' "$W/out" || { echo "FAIL: seed 1 not left out"; cat "$W/out"; exit 1; }
[ "$secs" -le 30 ] || { echo "FAIL: took $secs s"; exit 1; }
echo "test_survey_watchdog: ok ($secs s)"

# A survey killed from outside (survey.sh's `timeout -s KILL`) must not leave its child spinning
# on the hanging seed: on Linux the child dies with the parent (PR_SET_PDEATHSIG).
if [ "$(uname)" = Linux ]; then
  printf '%s\n' "$W/s1" >"$W/hang-seeds"
  "$W/survey" -t 30 "$W/mutants.tsv" "$W/hang-seeds" >/dev/null 2>&1 &
  sp=$!
  sleep 3
  kids=$(pgrep -P "$sp" || true)
  [ -n "$kids" ] || { echo "FAIL: no child running on the hanging seed"; kill -KILL "$sp"; exit 1; }
  kill -KILL "$sp"
  wait "$sp" 2>/dev/null || true
  sleep 1
  for k in $kids; do
    if kill -0 "$k" 2>/dev/null; then echo "FAIL: child $k outlived the killed survey"; kill -KILL "$k"; exit 1; fi
  done
  echo "test_survey_watchdog: orphan ok"
fi
