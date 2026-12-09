#!/bin/sh
# Spikes S1 and S3 on pulsec: export pulsec's HEAD, compile native/compiler/lowering.c with TMT-C
# probes together with -fsanitize=fuzzer,address,undefined, and link
#   fuzz_tmtrt   pulsec's own fuzz target + TMT-C's runtime (S1)
#   fuzz_spike   pulsec's own fuzz target + the spike runtime, probes off (S1)
#   fuzz_plain   pulsec's own fuzz target without probes (S1 reference)
#   switch       the S3 switch harness + the spike runtime
#   kill         the S4 kill-search libFuzzer harness + the spike runtime
#
#   PULSEC_DIR=~/work/pulsec sh spikes/pulsec/build.sh
# pulsec's working tree is only read through `git archive HEAD`.
. "$(dirname "$0")/../common.sh"

PULSEC_DIR=${PULSEC_DIR:-$HOME/work/pulsec}
SRC="$BUILD_ROOT/pulsec-src"
OUT="$BUILD_ROOT/pulsec"
HERE="$SPIKES_DIR/pulsec"
rm -rf "$SRC" "$OUT"
mkdir -p "$SRC" "$OUT/obj"

git -C "$PULSEC_DIR" archive --format=tar HEAD native scripts test | tar -x -C "$SRC"
git -C "$PULSEC_DIR" rev-parse HEAD >"$OUT/pulsec-commit"
node "$HERE/prepare.mjs" "$SRC" "$OUT" >"$OUT/prepare.json"
PARSER=$(cat "$OUT/parser.path")

CFLAGS="$SDK_FLAGS -std=c11 -O1 -g -fno-omit-frame-pointer"
FUZZ="-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined"
DEFS="-DTMT_V8_VALIDATOR"
INC="-I native/compiler/generated -I native/compiler/generated/validator -I native/compiler -I native/runtime"
RTINC="-I$TMT_RT_SNAPSHOT -I$SPIKES_DIR/rt"
O="$OUT/obj"

# shellcheck disable=SC2086
(
  cd "$SRC"
  start=$(date +%s)
  tmt_instrument "$SRC" native/compiler/lowering.c native/compiler/lowering.c "$O/lowering_tmt.o" \
    $CFLAGS $FUZZ $DEFS $INC
  echo "lowering.c with probes: $(( $(date +%s) - start )) s" >&2
  "$SPIKE_CC" $CFLAGS $FUZZ $DEFS $INC -c native/compiler/lowering.c -o "$O/lowering_plain.o"
  for f in native/compiler/fuzz.c native/compiler/fast-strip.c native/compiler/dts.c \
    native/compiler/generated/validator/TmtPulseValidator.c "$PARSER"; do
    "$SPIKE_CC" $CFLAGS $FUZZ $DEFS $INC -c "$f" -o "$O/$(basename "$f" .c).o"
  done
  # Runtimes are not coverage-instrumented, so only the probes' counters reach libFuzzer.
  "$SPIKE_CC" $CFLAGS $SAN $RTINC -c "$TMT_RT_SNAPSHOT/tmt_c_rt.c" -o "$O/tmt_c_rt.o"
  "$SPIKE_CC" $CFLAGS $SAN $RTINC -c "$TMT_RT_SNAPSHOT/tmt_c_rt_core.c" -o "$O/tmt_c_rt_core.o"
  "$SPIKE_CC" $CFLAGS $SAN $RTINC -c "$SPIKES_DIR/rt/spike_rt.c" -o "$O/spike_rt.o"
  "$SPIKE_CC" $CFLAGS $SAN $DEFS $INC $RTINC -c "$HERE/switch.c" -o "$O/switch.o"
  "$SPIKE_CC" $CFLAGS $SAN $DEFS $INC $RTINC -c "$HERE/emit_digest.c" -o "$O/emit_digest.o"
  "$SPIKE_CC" $CFLAGS $FUZZ $DEFS $INC $RTINC -c "$HERE/kill.c" -o "$O/kill.o"

  PARSER_O="$O/$(basename "$PARSER" .c).o"
  COMMON="$O/fuzz.o $O/fast-strip.o $O/dts.o $O/TmtPulseValidator.o $PARSER_O"
  "$SPIKE_CC" $SDK_FLAGS $FUZZ $COMMON "$O/lowering_tmt.o" "$O/tmt_c_rt.o" "$O/tmt_c_rt_core.o" -lpthread \
    -o "$OUT/fuzz_tmtrt"
  "$SPIKE_CC" $SDK_FLAGS $FUZZ $COMMON "$O/lowering_tmt.o" "$O/spike_rt.o" "$O/tmt_c_rt_core.o" -o "$OUT/fuzz_spike"
  "$SPIKE_CC" $SDK_FLAGS $FUZZ $COMMON "$O/lowering_plain.o" -o "$OUT/fuzz_plain"
  # The switch harness has its own main and no libFuzzer; the sanitizer runtime supplies the
  # coverage callbacks that the fuzzer-instrumented objects call.
  "$SPIKE_CC" $SDK_FLAGS $SAN "$O/switch.o" "$O/emit_digest.o" "$O/lowering_tmt.o" "$O/fast-strip.o" "$O/dts.o" \
    "$O/TmtPulseValidator.o" "$PARSER_O" "$O/spike_rt.o" "$O/tmt_c_rt_core.o" -o "$OUT/switch"
  "$SPIKE_CC" $SDK_FLAGS $FUZZ "$O/kill.o" "$O/emit_digest.o" "$O/lowering_tmt.o" "$O/fast-strip.o" "$O/dts.o" \
    "$O/TmtPulseValidator.o" "$PARSER_O" "$O/spike_rt.o" "$O/tmt_c_rt_core.o" -o "$OUT/kill"
)
cp "$O/lowering_tmt.sites.tsv" "$OUT/lowering.sites.tsv"
awk -F'\t' '$1 == "SITE2"' "$OUT/lowering.sites.tsv" | wc -l | sed 's/^ */probe sites: /' >&2
cat "$OUT/prepare.json" >&2
