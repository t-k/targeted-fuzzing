#!/bin/sh
# Campaign container side: kill-search trials for one target harness (docs/design.md, section 7).
#
#   sh eval/trial.sh <target> <harness> <targets.tsv> <run name> [variants]
#
# targets.tsv (eval/select.py): "<id>\t<site>\t<rule>\t<op>\t<param hex>\t<leave>\t<label>", where
# <leave> lists the seed indexes (into seeds/<harness>.list) left out of the corpus, comma
# separated or "-".
#
# Variants (default: lf_plain lf_dist lf_dist_i2s afl afl_cmplog):
#   lf_plain      libFuzzer with comparison tracing and -use_value_profile=1, no help from us
#   lf_dist       lf_plain, and the target site's branch distance in our counters
#   lf_dist_i2s   lf_dist, and our input-to-state mutator for half of the mutations
#   afl           AFL++ (afl-fuzz), stopping at the first crash
#   afl_cmplog    AFL++ with a CmpLog binary (-c)
#
# Environment: TRIALS (10), RUNS (2000000), SECS (300), JOBS (nproc), MAX_LEN (8193).
# Writes results/<target>/<run name>/trials.tsv, one line per trial:
#   id, variant, trial, result, executions, reached, infected, seconds, label
# result is output (outputs differ), property (a check or sanitizer fails only in the mutant run),
# timeout, original (the original fails on the input: a bug of the target) or none.
set -eu
ROOT=$(pwd)
T=$1 H=$2 TARGETS=$3 RUN=$4
shift 4
VARIANTS=${*:-lf_plain lf_dist lf_dist_i2s afl afl_cmplog}
OUT="$ROOT/build/eval/$T/out"
RES="$ROOT/results/$T/$RUN"
D="$ROOT/build/eval/$T/trials/$RUN"
TRIALS=${TRIALS:-10} RUNS=${RUNS:-2000000} SECS=${SECS:-300} JOBS=${JOBS:-$(nproc)} MAX_LEN=${MAX_LEN:-8193}
rm -rf "$D"
mkdir -p "$D" "$RES"
cp "$TARGETS" "$RES/targets.tsv"
cp "$OUT/versions.txt" "$RES/versions.txt"
printf 'variants=%s trials=%s runs=%s secs=%s jobs=%s max_len=%s\n' "$VARIANTS" "$TRIALS" "$RUNS" "$SECS" "$JOBS" \
  "$MAX_LEN" >"$RES/settings.txt"

# Per target: the corpus without the left-out seeds, as a list (libFuzzer) and a directory (AFL++).
n=0
while IFS="$(printf '\t')" read -r id site rule op param leave label; do
  case $id in ''|'#'*) continue ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$site" "$rule" "$op" "$param" "$label" >"$D/target.$n"
  echo "$leave" | tr ',' '\n' | grep -v '^-*$' | awk '{ print $1 + 1 }' >"$D/leave.$n" || true
  awk 'NR == FNR { skip[$1] = 1; next } !(FNR in skip)' "$D/leave.$n" "$OUT/seeds/$H.list" >"$D/seeds.$n"
  paste -sd, "$D/seeds.$n" >"$D/seeds.$n.csv"
  mkdir -p "$D/corpus.$n"
  i=0
  while read -r s; do cp "$s" "$D/corpus.$n/$i"; i=$((i + 1)); done <"$D/seeds.$n"
  n=$((n + 1))
done <"$TARGETS"

cat >"$D/trial.sh" <<EOF
#!/bin/sh
# trial.sh <target index> <variant> <trial>
set -u
t=\$1 v=\$2 s=\$3
IFS="\$(printf '\\t')" read -r id site rule op param label <"$D/target.\$t"
export TF_SITE=\$site TF_RULE=\$rule TF_OP=\$op TF_PARAM=\$param
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1 UBSAN_OPTIONS=halt_on_error=1
d="$D/runs/\$t-\$v-\$s"
mkdir -p "\$d"
start=\$(date +%s)
art=""
execs=""
case \$v in
  lf_*)
    case \$v in lf_plain) fb=0 i2s=0 ;; lf_dist) fb=1 i2s=0 ;; lf_dist_i2s) fb=1 i2s=1 ;; esac
    TF_FEEDBACK=\$fb TF_I2S=\$i2s "$OUT/tf_kill_$H" -seed=\$s -runs=$RUNS -max_total_time=$SECS -max_len=$MAX_LEN \\
      -timeout=10 -rss_limit_mb=2048 -use_value_profile=1 -print_final_stats=1 -seed_inputs=@"$D/seeds.\$t.csv" \\
      -artifact_prefix="\$d/" >"\$d/log" 2>&1
    art=\$(find "\$d" -maxdepth 1 \\( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' \\) | head -n 1)
    execs=\$(sed -n 's/^stat::number_of_executed_units: *//p' "\$d/log" | tail -n 1)
    ;;
  afl*)
    cmplog=""
    [ "\$v" = afl_cmplog ] && cmplog="-c $OUT/tf_kill_cmplog_$H"
    # afl-fuzz refuses ASan settings that do not abort on an error or that symbolize.
    ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:abort_on_error=1:symbolize=0 \\
      UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:symbolize=0 \\
      AFL_BENCH_UNTIL_CRASH=1 AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \\
      AFL_SKIP_CRASHES=1 AFL_NO_STARTUP_CALIBRATION=1 \\
      afl-fuzz -i "$D/corpus.\$t" -o "\$d/afl" -s \$s -V $SECS -E $RUNS -m none -t 10000 -G $MAX_LEN \$cmplog \\
      -- "$OUT/tf_kill_afl_$H" >"\$d/log" 2>&1
    art=\$(find "\$d/afl" -path '*/crashes/id:*' -o -path '*/hangs/id:*' 2>/dev/null | sort | head -n 1)
    execs=\$(echo "\$art" | sed -n 's/.*execs:\\([0-9]*\\).*/\\1/p')
    [ -n "\$execs" ] || execs=\$(sed -n 's/^execs_done *: *//p' "\$d"/afl/*/fuzzer_stats 2>/dev/null | head -n 1)
    ;;
esac
end=\$(date +%s)
# A run that ends at once without a finding failed to start: keep its log (build/ does not survive
# the sandbox).
if [ -z "\$art" ] && [ \$((end - start)) -lt 3 ]; then
  mkdir -p "$RES/errors"
  tail -n 40 "\$d/log" >"$RES/errors/\$t-\$v-\$s.log"
fi
result=none
if [ -n "\$art" ]; then
  # Classify with the libFuzzer binary: the original alone, then both.
  if ! TF_ORIG_ONLY=1 "$OUT/tf_kill_$H" -timeout=30 "\$art" >"\$d/orig.log" 2>&1; then
    result=original
  else
    "$OUT/tf_kill_$H" -timeout=30 "\$art" >"\$d/replay.log" 2>&1 || true
    if grep -q '^TF: kill by output' "\$d/replay.log"; then result=output
    elif grep -q 'ERROR: libFuzzer: timeout' "\$d/replay.log"; then result=timeout
    elif grep -q 'ERROR: \\|runtime error:\\|deadly signal' "\$d/replay.log"; then result=property
    else result=flaky
    fi
  fi
fi
prog=\$(sed -n 's/^TF: runs=[0-9]* reached=\\([0-9]*\\) infected=\\([0-9]*\\).*/\\1\\t\\2/p' "\$d/log" | tail -n 1)
printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' "\$id" "\$v" "\$s" "\$result" "\${execs:-?}" "\${prog:-?	?}" "\$((end - start))" "\$label"
EOF
chmod +x "$D/trial.sh"

t=0
while [ "$t" -lt "$n" ]; do
  for v in $VARIANTS; do
    s=1
    while [ "$s" -le "$TRIALS" ]; do
      echo "$t $v $s"
      s=$((s + 1))
    done
  done
  t=$((t + 1))
done | xargs -r -n 3 -P "$JOBS" "$D/trial.sh" >"$RES/trials.tsv"
echo "trials: $(wc -l <"$RES/trials.tsv") lines in $RES/trials.tsv" >&2
