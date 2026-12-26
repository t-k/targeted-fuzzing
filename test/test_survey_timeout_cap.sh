#!/bin/sh
# tf_survey stops a mutant's pass after -T timeouts: a mutant that hangs on every seed is reported
# as killed by timeout, marked truncated, and costs -T timeouts instead of one per seed.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RT=$ROOT/build/eval/tmt-c/src/src/runtime
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-tcap.XXXXXX")
trap 'rm -rf "$W"' EXIT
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
: >"$W/seeds"
for i in 0 1 2 3 4 5; do printf 'spn%s' "$i" >"$W/s$i"; echo "$W/s$i" >>"$W/seeds"; done
# Site 0, boundary rule (1) to LE (2): 4 < size becomes 4 <= size.
printf '0000000000000002\t0\t1\t2\t0\tspins\n' >"$W/mutants.tsv"
export ASAN_OPTIONS=detect_leaks=0
row() { grep '^0000000000000002' "$1" | cut -f6-12; }
"$W/survey" -t 1 -T 3 "$W/mutants.tsv" "$W/seeds" >"$W/capped" 2>/dev/null
[ "$(row "$W/capped")" = "$(printf '3\t3\t3\t0\t0\t3\t0')" ] || { echo "FAIL: capped row"; cat "$W/capped"; exit 1; }
grep -q "^# truncated	0000000000000002$" "$W/capped" || { echo "FAIL: no truncated mark"; cat "$W/capped"; exit 1; }
"$W/survey" -t 1 -T 0 "$W/mutants.tsv" "$W/seeds" >"$W/full" 2>/dev/null
[ "$(row "$W/full")" = "$(printf '6\t6\t6\t0\t0\t6\t0')" ] || { echo "FAIL: uncapped row"; cat "$W/full"; exit 1; }
! grep -q '^# truncated' "$W/full" || { echo "FAIL: uncapped run marked truncated"; exit 1; }
echo "test_survey_timeout_cap: ok"
