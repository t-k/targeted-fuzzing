#!/bin/sh
# Spike S2: libFuzzer (macOS, Homebrew LLVM) and counters registered by a probe runtime.
#
#   sh spikes/s2-counters/run.sh [trials] [runs] [seconds] [jobs]
#
# Variants, all on the same target (two chained 64-bit equalities):
#   probe-fb1  TMT-C probes + spike runtime writing branch distance into its registered counters
#   probe-fb0  the same binary with the counters registered but never written (control)
#   plain      the target built with libFuzzer's own instrumentation and -use_value_profile=1
# Prints one TSV line per trial: variant, seed, found (1/0), executions until stop, seconds.
# The corpus stays in memory: on a loaded macOS host each corpus file write took about 45 ms,
# which made the distance-fed variant look 7x slower than it is.
. "$(dirname "$0")/../common.sh"

TRIALS=${1:-5}
RUNS=${2:-3000000}
SECS=${3:-120}
JOBS=${4:-4}
HERE="$SPIKES_DIR/s2-counters"
OUT="$BUILD_ROOT/s2"
rm -rf "$OUT"
mkdir -p "$OUT"

CFLAGS="$SDK_FLAGS -std=c11 -O1 -g -fno-omit-frame-pointer"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=all"
FUZZ="-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all"
INC="-I$TMT_RT_SNAPSHOT -I$SPIKES_DIR/rt"

# shellcheck disable=SC2086
{
  tmt_instrument "$HERE" target.c target.c "$OUT/target_tmt.o" $CFLAGS $SAN
  "$SPIKE_CC" $CFLAGS $SAN $INC -c "$SPIKES_DIR/rt/spike_rt.c" -o "$OUT/spike_rt.o"
  "$SPIKE_CC" $CFLAGS $SAN $INC -c "$TMT_RT_SNAPSHOT/tmt_c_rt_core.c" -o "$OUT/tmt_core.o"
  "$SPIKE_CC" $CFLAGS $FUZZ $INC -c "$HERE/harness.c" -o "$OUT/harness.o"
  "$SPIKE_CC" $SDK_FLAGS $FUZZ "$OUT/harness.o" "$OUT/target_tmt.o" "$OUT/spike_rt.o" "$OUT/tmt_core.o" \
    -o "$OUT/s2_probe"
  "$SPIKE_CC" $CFLAGS $FUZZ "$HERE/harness_plain.c" "$HERE/target.c" -o "$OUT/s2_plain"
}

SITE_A=$(site_id_of "$OUT/target_tmt.sites.tsv" "a == 0x5DEECE66DA1B2C3Dull")
SITE_B=$(site_id_of "$OUT/target_tmt.sites.tsv" "b == 0x0123456789ABCDEFull")
test -n "$SITE_A" && test -n "$SITE_B" || { echo "site IDs not found" >&2; exit 1; }
echo "# sites: a==K1 -> $SITE_A, b==K2 -> $SITE_B" >&2

cat >"$OUT/trial.sh" <<EOF
#!/bin/sh
# trial.sh <variant> <seed>
set -u
v=\$1 s=\$2
d="$OUT/trials/\$v-\$s"
mkdir -p "\$d"
case \$v in
  probe-fb1) bin="$OUT/s2_probe"; fb=1; extra="" ;;
  probe-fb0) bin="$OUT/s2_probe"; fb=0; extra="" ;;
  plain) bin="$OUT/s2_plain"; fb=0; extra="-use_value_profile=1" ;;
esac
start=\$(date +%s)
SPIKE_FEEDBACK=\$fb SPIKE_TARGETS="$SITE_A,$SITE_B" ASAN_OPTIONS=detect_leaks=0 \\
  "\$bin" -seed=\$s -runs=$RUNS -max_total_time=$SECS -max_len=32 -print_final_stats=1 \\
  -rss_limit_mb=1024 -artifact_prefix="\$d/" \$extra >"\$d/log" 2>&1
end=\$(date +%s)
found=0
for f in "\$d"/crash-*; do test -e "\$f" && found=1; done
execs=\$(sed -n 's/^stat::number_of_executed_units: *//p' "\$d/log" | tail -n 1)
printf '%s\t%s\t%s\t%s\t%s\n' "\$v" "\$s" "\$found" "\${execs:-?}" "\$((end - start))"
EOF
chmod +x "$OUT/trial.sh"

for v in probe-fb1 probe-fb0 plain; do
  s=1
  while [ "$s" -le "$TRIALS" ]; do
    echo "$v $s"
    s=$((s + 1))
  done
done | xargs -n 2 -P "$JOBS" "$OUT/trial.sh" | sort -k1,1 -k2,2n
grep -h 'INFO: Loaded\|Extra Counters\|ERROR' "$OUT"/trials/probe-fb1-1/log | head -n 5 >&2
