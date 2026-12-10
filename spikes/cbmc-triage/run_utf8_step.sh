#!/bin/sh
# S6 runner: every pulsec survivor in tmt_dts_utf8_step through triage_utf8_step.c.
#   sh run_utf8_step.sh <work dir with the host tmt-cc output of dts.c> <survey.tsv>
# Host and campaign builds number sites differently, so mutants are matched by line and column.
# CBMC runs the runtime's constructor (tf_rt_register_counters) during initialization: its loop
# must be unwound fully, or every path is cut and every check passes vacuously. A reachability
# check (TF_REACH, expected to fail) runs first to show the end of the harness is reached.
set -eu
[ -x /usr/bin/clang ] && export PATH="/usr/bin:$PATH"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=$1 SURVEY=$2
RT=$ROOT/build/eval/tmt-c/src/src/runtime
SRC=$ROOT/build/eval/pulsec/src
TU=$(ls "$W"/inst/tu_*.c)
SITES=$(ls "$W"/objs/*.sites.tsv)
awk -F'\t' '$1 == "SITE2" { print $14 ":" $15 "\t" $2 }' "$SITES" >"$W/linecol.tsv"
awk -F'\t' '!/^#/ && $6 > 0 && $8 == 0 && $14 ~ /dts\.c:[0-9]+:[0-9]+ tmt_dts_utf8_step:/' "$SURVEY" >"$W/survivors.tsv"
cbmc_run() { # <site> <rule> <op> <param hex> <log> [extra flags]
  hs=$1 rule=$2 op=$3 param=$4 log=$5
  shift 5
  cbmc --object-bits 12 --function harness -I"$ROOT/runtime" -I"$ROOT/runtime/generated" -I"$RT" \
    -I"$SRC/native/compiler" -I"$SRC/native/compiler/generated" -I"$SRC/native/compiler/generated/validator" -I"$SRC/native/runtime" \
    -DTMT_V8_VALIDATOR -DTMT_SCALAR_SCANS=1 -DTF_TU="\"$TU\"" -DTF_SITE="${hs}u" -DTF_RULE="${rule}u" -DTF_OP="${op}u" -DTF_PARAM="0x${param}ull" \
    "$ROOT/spikes/cbmc-triage/triage_utf8_step.c" "$ROOT/runtime/tf_rt.c" "$ROOT/runtime/generated/TfInfect.c" "$RT/tmt_c_rt_core.c" \
    --unwind 9 --unwindset tf_rt_register_counters.0:2081 --unwinding-assertions "$@" >"$log" 2>&1
}
rc=0
cbmc_run 0 1 2 0 "$W/cbmc.reach.log" -DTF_REACH || rc=$?
grep -q '^\[harness.assertion.3\] .*assertion 0: FAILURE' "$W/cbmc.reach.log" || { echo "reachability check did not fail (rc $rc): the harness is vacuous" >&2; exit 1; }
! grep ': FAILURE' "$W/cbmc.reach.log" | grep -v -e 'assertion 0: FAILURE' -e 'assertion a == b: FAILURE' | grep -q . || { echo "reachability run has other failures" >&2; grep ': FAILURE' "$W/cbmc.reach.log" >&2; exit 1; }
while IFS="$(printf '\t')" read -r id site rule op param reached infected killed o c t s k label; do
  lc=$(echo "$label" | sed -n 's/^[^:]*:\([0-9]*:[0-9]*\) .*/\1/p')
  hs=$(awk -F'\t' -v k="$lc" '$1 == k { print $2; exit }' "$W/linecol.tsv")
  start=$(date +%s)
  rc=0
  cbmc_run "$hs" "$rule" "$op" "$param" "$W/cbmc.$id.log" --trace || rc=$?
  secs=$(( $(date +%s) - start ))
  v="error($rc)"
  [ "$rc" -eq 0 ] && v=equivalent
  if [ "$rc" -eq 10 ]; then
    # Only the equality assertion may fail; anything else (an unwinding assertion) is an error.
    if [ "$(grep -c ': FAILURE' "$W/cbmc.$id.log")" -eq 1 ] && grep -q 'assertion a == b: FAILURE' "$W/cbmc.$id.log"; then v=differs; fi
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$v" "$secs" "$infected" "$label"
done <"$W/survivors.tsv"
