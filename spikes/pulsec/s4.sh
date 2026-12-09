#!/bin/sh
# Spike S4: executions until libFuzzer finds an input that kills one mutant, per search variant.
#
#   sh spikes/pulsec/s4.sh <targets.tsv> [trials] [runs] [seconds] [jobs]
#
# targets.tsv: "<site>\t<rule>\t<op>\t<label>\t<seed files to leave out, comma separated or ->"
# (the seeds that already kill the mutant, so the search has to find a kill itself).
# Variants, all the same binary with libFuzzer's comparison tracing and -use_value_profile=1:
#   plain     no help from the runtime
#   dist      the target site's branch distance written into the runtime's counters
#   dist_i2s  dist, and half of the mutations copy an operand seen at the site over the other
# Prints one TSV line per trial: target, variant, seed, result, executions, runs reaching the site,
# runs changing its comparison, seconds. result is output (the trap on a different output),
# sanitizer, timeout, original-crash (the unmutated code fails on the input) or none.
. "$(dirname "$0")/../common.sh"

TARGETS=$1
TRIALS=${2:-5}
RUNS=${3:-2000000}
SECS=${4:-300}
JOBS=${5:-4}
OUT="$BUILD_ROOT/pulsec"
D="$BUILD_ROOT/s4"
rm -rf "$D"
mkdir -p "$D"

n=0
while IFS="$(printf '\t')" read -r site rule op label leave; do
  [ -n "$site" ] || continue
  printf '%s\n' "$leave" | tr ',' '\n' | grep -v '^-$' | grep -v '^$' >"$D/leave.$n" || true
  find "$OUT/seeds" -type f -size +0 | LC_ALL=C sort | grep -vxF -f "$D/leave.$n" | paste -sd, - >"$D/seeds.$n"
  printf '%s\t%s\t%s\t%s\n' "$site" "$rule" "$op" "$label" >"$D/target.$n"
  n=$((n + 1))
done <"$TARGETS"

cat >"$D/trial.sh" <<EOF
#!/bin/sh
# trial.sh <target index> <variant> <seed>
set -u
t=\$1 v=\$2 s=\$3
IFS="\$(printf '\\t')" read -r site rule op label <"$D/target.\$t"
case \$v in
  plain) fb=0; i2s=0 ;;
  dist) fb=1; i2s=0 ;;
  dist_i2s) fb=1; i2s=1 ;;
esac
d="$D/trials/\$t-\$v-\$s"
mkdir -p "\$d"
start=\$(date +%s)
S4_SITE=\$site S4_RULE=\$rule S4_OP=\$op S4_FEEDBACK=\$fb S4_I2S=\$i2s ASAN_OPTIONS=detect_leaks=0 \\
  "$OUT/kill" -seed=\$s -runs=$RUNS -max_total_time=$SECS -max_len=8193 -timeout=10 -rss_limit_mb=2048 \\
  -use_value_profile=1 -print_final_stats=1 -seed_inputs=@"$D/seeds.\$t" -artifact_prefix="\$d/" >"\$d/log" 2>&1
end=\$(date +%s)
result=none
art=\$(find "\$d" -name 'crash-*' -o -name 'timeout-*' | head -n 1)
if [ -n "\$art" ]; then
  if S4_SITE=\$site S4_RULE=\$rule S4_OP=\$op S4_ORIG_ONLY=1 ASAN_OPTIONS=detect_leaks=0 \\
      "$OUT/kill" -timeout=10 "\$art" >"\$d/orig.log" 2>&1; then
    case \$art in
      */timeout-*) result=timeout ;;
      *) if grep -q 'ERROR: AddressSanitizer\|runtime error:' "\$d/log"; then result=sanitizer; else result=output; fi ;;
    esac
  else
    result=original-crash
  fi
fi
execs=\$(sed -n 's/^stat::number_of_executed_units: *//p' "\$d/log" | tail -n 1)
prog=\$(sed -n 's/^S4: runs=[0-9]* reached=\([0-9]*\) infected=\([0-9]*\).*/\1\t\2/p' "\$d/log" | tail -n 1)
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "\$label" "\$v" "\$s" "\$result" "\${execs:-?}" "\${prog:-?	?}" "\$((end - start))"
EOF
chmod +x "$D/trial.sh"

t=0
while [ "$t" -lt "$n" ]; do
  for v in plain dist dist_i2s; do
    s=1
    while [ "$s" -le "$TRIALS" ]; do
      echo "$t $v $s"
      s=$((s + 1))
    done
  done
  t=$((t + 1))
done | xargs -n 3 -P "$JOBS" "$D/trial.sh" | sort
