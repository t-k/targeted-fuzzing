#!/bin/sh
# Campaign container side: kill-search trials for one target harness (docs/design.md, section 7).
#
#   sh eval/trial.sh <target> <harness> <targets.tsv> <run name> [variants]
#
# targets.tsv (eval/select_targets.py): "<id>\t<site>\t<rule>\t<op>\t<param hex>\t<leave>\t<label>", where
# <leave> lists the seed indexes (into seeds/<harness>.list) left out of the corpus, comma
# separated or "-".
#
# Variants (default: lf_plain lf_dist lf_dist_i2s afl afl_cmplog):
#   lf_plain      libFuzzer with comparison tracing and -use_value_profile=1, no help from us
#   lf_dist       lf_plain, and the target site's branch distance in our counters
#   lf_dist_i2s   lf_dist, and our input-to-state mutator for half of the mutations
#   afl           AFL++ (afl-fuzz), stopping at the first crash
#   afl_cmplog    AFL++ with a CmpLog binary (-c)
#   boundary      比較に現れた値を使って初期シードを編集する独立ランナー
#   tf_plain      libtf_fuzzerスタンドアロンエンジン（フィードバックなし）
#   tf_dist       libtf_fuzzer + 距離フィードバック
#   tf_dist_i2s   libtf_fuzzer + 距離フィードバック + 標的I2Sミューテータ
#
# Environment: TRIALS (10), RUNS (2000000), SECS (300), JOBS (nproc), MAX_LEN (8193).
# Writes results/<target>/<run name>/trials.tsv, one line per trial:
#   id, variant, trial, result, executions, reached, infected, seconds, label, best closeness
# (reached and infected count runs; best closeness is 0..64 toward the mutant's infection set,
# 64 when it infects, -1 when never reached)
# result is output (outputs differ), property (a check or sanitizer fails only in the mutant run),
# timeout, original (the original fails on the input: a bug of the target), stateful (outputs
# differ only after some of the inputs run before it; the shortest such history is kept in
# results/<target>/<run name>/stateful/), flaky (a kill that does not replay even so) or none.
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
  # Not NR == FNR: with nothing to leave out the first file is empty, and the seed list itself
  # would be read as the indexes to skip (every hard and infection trial ran without seeds).
  awk 'FILENAME == ARGV[1] { skip[$1] = 1; next } !(FNR in skip)' "$D/leave.$n" "$OUT/seeds/$H.list" >"$D/seeds.$n"
  kept=$(wc -l <"$D/seeds.$n") left=$(grep -c . "$D/leave.$n" || true)
  if [ "$kept" -ne $(($(wc -l <"$OUT/seeds/$H.list") - left)) ]; then
    echo "trial.sh: target $n keeps $kept seeds, expected all but $left" >&2
    exit 1
  fi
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
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_malloc_fill_size=1048576 UBSAN_OPTIONS=halt_on_error=1
d="$D/runs/\$t-\$v-\$s"
mkdir -p "\$d"
start=\$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')
art=""
execs=""
tf_status=""
failed=0
case \$v in
  boundary)
    if timeout -k 5 "$SECS" "$OUT/tf_boundary_$H" "\$site" "\$rule" "\$op" "\$param" "$MAX_LEN" "$RUNS" 32 \
      "$D/seeds.\$t" "\$d/boundary.input" >"\$d/summary" 2>"\$d/log"; then
      if read -r outcome execs <"\$d/summary"; then
        case \$outcome in
          none) ;;
          output) if [ -f "\$d/boundary.input" ]; then art="\$d/boundary.input"; else failed=1; fi ;;
          *) failed=1 ;;
        esac
      else
        failed=1
      fi
    else
      rc=\$?
      # 予算切れ以外の終了は評価不能としてログを残す。
      if [ "\$rc" -ne 124 ]; then failed=1; fi
    fi
    ;;
  tf_*)
    case \$v in tf_plain) fb=0 i2s=0 ;; tf_dist) fb=1 i2s=0 ;; tf_dist_i2s) fb=1 i2s=1 ;; esac
    mkdir -p "\$d/corpus"
    TF_HISTORY_DIR="\$d" TF_FEEDBACK=\$fb TF_I2S=\$i2s "$OUT/tf_kill_engine_$H" -seed=\$s -runs=$RUNS -max_total_time=$SECS -max_len=$MAX_LEN \\
      -timeout=10 -rss_limit_mb=2048 -use_value_profile=1 -print_final_stats=1 -artifact_prefix="\$d/" -tf_summary="\$d/summary.json" \\
      "\$d/corpus" "$D/corpus.\$t" >"\$d/log" 2>&1
    rc=\$?
    if [ -f "\$d/summary.json" ]; then
      eval "\$(python3 - "\$d/summary.json" <<'PY'
import json, shlex, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("tf_status=parse_error")
    raise SystemExit(0)
print("tf_status=" + shlex.quote(str(d.get("status", ""))))
print("execs=" + shlex.quote(str(d.get("execs", ""))))
print("art=" + shlex.quote(str(d.get("artifact_path", ""))))
PY
)"
      case "\$tf_status:\$rc" in
        ok:0)
          if [ -n "\$art" ]; then failed=1; art=""; fi
          ;;
        crash:77|timeout:77)
          if [ -z "\$art" ] || [ ! -f "\$art" ]; then failed=1; art=""; fi
          ;;
        *)
          failed=1
          art=""
          ;;
      esac
    else
      failed=1
      art=""
    fi
    ;;
  lf_*)
    case \$v in lf_plain) fb=0 i2s=0 ;; lf_dist) fb=1 i2s=0 ;; lf_dist_i2s) fb=1 i2s=1 ;; esac
    rc=0
    TF_HISTORY_DIR="\$d" TF_FEEDBACK=\$fb TF_I2S=\$i2s "$OUT/tf_kill_$H" -seed=\$s -runs=$RUNS -max_total_time=$SECS -max_len=$MAX_LEN \\
      -timeout=10 -rss_limit_mb=2048 -use_value_profile=1 -print_final_stats=1 -seed_inputs=@"$D/seeds.\$t.csv" \\
      -artifact_prefix="\$d/" >"\$d/log" 2>&1 || rc=\$?
    art=\$(find "\$d" -maxdepth 1 \\( -name 'crash-*' -o -name 'timeout-*' -o -name 'oom-*' \\) | head -n 1)
    execs=\$(sed -n 's/^stat::number_of_executed_units: *//p' "\$d/log" | tail -n 1)
    if [ -z "\$art" ] && { [ "\$rc" -ne 0 ] || [ -z "\$execs" ]; }; then
      failed=1
    fi
    ;;
  afl*)
    cmplog=""
    [ "\$v" = afl_cmplog ] && cmplog="-c $OUT/tf_kill_cmplog_$H"
    rc=0
    # afl-fuzz refuses ASan settings that do not abort on an error or that symbolize.
    ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_malloc_fill_size=1048576:abort_on_error=1:symbolize=0 \\
      UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:symbolize=0 \\
      AFL_BENCH_UNTIL_CRASH=1 AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \\
      AFL_SKIP_CRASHES=1 AFL_NO_STARTUP_CALIBRATION=1 TF_HISTORY_DIR="\$d" \\
      afl-fuzz -i "$D/corpus.\$t" -o "\$d/afl" -s \$s -V $SECS -E $RUNS -m none -t 10000 -G $MAX_LEN \$cmplog \\
      -- "$OUT/tf_kill_afl_$H" >"\$d/log" 2>&1 || rc=\$?
    art=\$(find "\$d/afl" -path '*/crashes/id:*' -o -path '*/hangs/id:*' 2>/dev/null | sort | head -n 1)
    execs=\$(echo "\$art" | sed -n 's/.*execs:\\([0-9]*\\).*/\\1/p')
    [ -n "\$execs" ] || execs=\$(sed -n 's/^execs_done *: *//p' "\$d"/afl/*/fuzzer_stats 2>/dev/null | head -n 1)
    if [ -z "\$art" ] && { [ "\$rc" -ne 0 ] || [ -z "\$execs" ]; }; then
      failed=1
    fi
    ;;
esac
end=\$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')
secs=\$(python3 -c "print(f'{max(0.0, float(\"\$end\") - float(\"\$start\")):.6f}')")
# A run that ends at once without a finding failed to start: keep its log (build/ does not survive
# the sandbox).
if [ "\$failed" -eq 1 ]; then
  mkdir -p "$RES/errors"
  tail -n 40 "\$d/log" >"$RES/errors/\$t-\$v-\$s.log"
fi
result=none
if [ "\$failed" -eq 1 ]; then result=error; fi
if [ -n "\$art" ]; then
  # Classify with the libFuzzer binary: the original alone, then both.
  if ! TF_ORIG_ONLY=1 "$OUT/tf_kill_$H" -timeout=30 "\$art" >"\$d/orig.log" 2>&1; then
    result=original
    # A failure of the target itself: keep the input and the report (build/ does not survive).
    mkdir -p "$RES/original"
    cp "\$art" "$RES/original/\$t-\$v-\$s.input"
    grep -m 1 -A 30 'ERROR\\|runtime error\\|deadly signal\\|fuzz invariant\\|Assertion' "\$d/orig.log" >"$RES/original/\$t-\$v-\$s.log" || tail -n 40 "\$d/orig.log" >"$RES/original/\$t-\$v-\$s.log"
  else
    "$OUT/tf_kill_$H" -timeout=30 "\$art" >"\$d/replay.log" 2>&1 || true
    if grep -q '^TF: kill by output' "\$d/replay.log"; then result=output
    elif grep -q 'ERROR: libFuzzer: timeout' "\$d/replay.log"; then result=timeout
    elif grep -q 'ERROR: \\|runtime error:\\|deadly signal' "\$d/replay.log"; then result=property
    else
      # The kill may need state an earlier input left in the target (tf_kill.c): replay the
      # history the harness wrote, then the input. If that kills, find the shortest suffix of the
      # history that still kills (binary search), then try its oldest input alone.
      result=flaky
      n=0
      [ -f "\$d/history.bin" ] && n=\$(python3 "$ROOT/eval/history.py" "\$d/history.bin" "\$d")
      replay_suffix() { # <k> [only-oldest]: replay the last k history inputs (or only the oldest of them), then the input
        hist=""
        i=\$((n - \$1))
        if [ "\${2:-}" = only-oldest ]; then hist="\$d/history-\$i"
        else while [ \$i -lt \$n ]; do hist="\$hist \$d/history-\$i"; i=\$((i + 1)); done
        fi
        # shellcheck disable=SC2086
        "$OUT/tf_kill_$H" -timeout=30 \$hist "\$art" >"\$d/replay-history.log" 2>&1 || true
        grep -q '^TF: kill by output\\|ERROR: \\|runtime error:\\|deadly signal' "\$d/replay-history.log"
      }
      if [ \$n -gt 0 ] && replay_suffix \$n; then
        result=stateful
        lo=0 hi=\$n
        while [ \$((hi - lo)) -gt 1 ]; do
          mid=\$(((lo + hi) / 2))
          if replay_suffix \$mid; then hi=\$mid; else lo=\$mid; fi
        done
        replay_suffix \$hi only-oldest && keep=\$((n - hi)) || keep=""
        mkdir -p "$RES/stateful"
        tag="\$t-\$v-\$s"
        if [ -n "\$keep" ]; then
          cp "\$d/history-\$keep" "$RES/stateful/\$tag.before-0"
        else
          i=\$((n - hi)) j=0
          while [ \$i -lt \$n ]; do cp "\$d/history-\$i" "$RES/stateful/\$tag.before-\$j"; i=\$((i + 1)); j=\$((j + 1)); done
        fi
        cp "\$art" "$RES/stateful/\$tag.input"
      fi
    fi
  fi
fi
# The history is 32 MiB a run; only the kept files under stateful/ are needed afterwards.
rm -f "\$d/history.bin" "\$d"/history-*
prog=\$(sed -n 's/^TF: runs=[0-9]* reached=\\([0-9]*\\) infected=\\([0-9]*\\) best=\\(-*[0-9]*\\).*/\\1\\t\\2\\t\\3/p' "\$d/log" | tail -n 1)
best=\$(echo "\$prog" | cut -f3)
prog=\$(echo "\$prog" | cut -f1,2)
printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' "\$id" "\$v" "\$s" "\$result" "\${execs:-?}" "\${prog:-?	?}" "\$secs" "\$label" "\${best:-?}"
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
