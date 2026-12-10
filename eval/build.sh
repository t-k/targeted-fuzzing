#!/bin/sh
# Campaign container side: build TMT-C's tmt-cc, then one target's binaries from its staged source
# (eval/stage.sh). Run from the repository root inside the image of containers/Containerfile.
#
#   sh eval/build.sh <target> [flavor...]
#
# Flavors (default: lf):
#   lf      clang with libFuzzer, ASan and UBSan: tf_kill_<h>, tf_survey_<h>, plain_<h>
#   afl     afl-clang-fast with ASan and UBSan: tf_kill_afl_<h> (AFL++'s libFuzzer driver)
#   cmplog  afl-clang-fast with AFL_LLVM_CMPLOG=1: tf_kill_cmplog_<h>
# Every flavor instruments the same sources in the same order, so site IDs agree across flavors;
# the script checks this against the lf site table.
#
# Outputs in build/eval/<target>/out: the binaries, sites.tsv (SITE2 rows), mutants.tsv
# (eval/mutants.py), seeds/<h>.list, and versions.txt.
set -eu
ROOT=$(pwd)
T=$1
shift
FLAVORS=${*:-lf}
E="$ROOT/build/eval"
SRC="$E/$T/src"
TF_OUT="$E/$T/out"
TF_TARGET_DIR="$ROOT/targets/$T"
JOBS=${JOBS:-$(nproc)}
test -f "$SRC/.commit" || { echo "not staged: $T (run eval/stage.sh on the host)" >&2; exit 1; }
mkdir -p "$TF_OUT"

# --- tmt-cc from the staged TMT-C ---------------------------------------------------------------
TMTC="$E/tmt-c"
if [ ! -x "$TMTC/build/tmt-cc" ] || [ "$(cat "$TMTC/build/.commit" 2>/dev/null)" != "$(cat "$TMTC/src/.commit")" ]; then
  make -C "$TMTC/src" -j"$JOBS" BUILD="$TMTC/build" CC=clang LLVM_INC="$(llvm-config --includedir)" \
    "$TMTC/build/tmt-cc" "$TMTC/build/tmtc" >"$TMTC/build.log" 2>&1 || { tail -30 "$TMTC/build.log" >&2; exit 1; }
  cp "$TMTC/src/.commit" "$TMTC/build/.commit"
fi
TMT_CC="$TMTC/build/tmt-cc"
RT="$TMTC/src/src/runtime"
export TMT_LIBCLANG=${TMT_LIBCLANG:-$(llvm-config --libdir)/libclang.so.1}

cd "$SRC"
. "$TF_TARGET_DIR/target.sh"
tf_prepare
LIB_SRCS=$(tf_lib_srcs)

{
  echo "target $T $(cat .commit)"
  echo "tmt-c $(cat "$TMTC/src/.commit")"
  clang --version | head -1
  if command -v afl-fuzz >/dev/null; then echo "aflpp $(cat /usr/local/share/aflpp-commit 2>/dev/null)"; fi
} >"$TF_OUT/versions.txt"

is_instrumented() {
  for i in $TF_INSTRUMENT; do [ "$i" = "$1" ] && return 0; done
  return 1
}

# compile_lib <flavor> <cc> <flags>: every library source, probes on TF_INSTRUMENT, sequentially
# (site IDs are handed out in compile order).
compile_lib() {
  fl=$1 cc=$2
  shift 2
  obj="$TF_OUT/obj-$fl"
  work="$TF_OUT/tmt-work-$fl"
  rm -rf "$obj" "$work"
  mkdir -p "$obj" "$work"
  for i in $TF_INSTRUMENT; do printf 'I\t%s\n' "$i"; done >"$work/targets.tsv"
  for f in $LIB_SRCS; do
    o="$obj/$(echo "$f" | tr '/' '_' | sed 's/\.c$//').o"
    if is_instrumented "$f"; then
      # shellcheck disable=SC2086
      env TMT_WORK_DIR="$work" TMT_PROJECT_ROOT="$SRC" TMT_RUNTIME_DIR="$RT" TMT_TARGETS_FILE="$work/targets.tsv" \
        TMT_REAL_CC="$cc" "$TMT_CC" "$@" $TF_CFLAGS $TF_CPPFLAGS -c "$f" -o "$o"
    else
      # shellcheck disable=SC2086
      "$cc" "$@" $TF_CFLAGS $TF_CPPFLAGS -c "$f" -o "$o"
    fi
    echo "$o"
  done >"$obj.list"
  find "$work" -name '*.sites.tsv' -path '*/objs/*' | sort | xargs cat | awk -F'\t' '$1 == "SITE2"' >"$TF_OUT/sites-$fl.tsv"
}

# compile_tf <flavor> <cc> <flags>: our runtime and harness pieces. Not coverage-instrumented, so
# only the target's code feeds the fuzzer's coverage.
compile_tf() {
  fl=$1 cc=$2
  shift 2
  obj="$TF_OUT/obj-$fl"
  inc="-I$ROOT/harness -I$ROOT/runtime -I$ROOT/runtime/generated -I$RT"
  for f in "$ROOT/runtime/tf_rt.c" "$ROOT/runtime/generated/TfInfect.c" "$RT/tmt_c_rt_core.c" "$ROOT/harness/tf_run.c" "$ROOT/harness/tf_i2s.c" "$ROOT/harness/tf_history.c" \
    "$ROOT/harness/tf_survey.c"; do
    # shellcheck disable=SC2086
    "$cc" "$@" -std=c11 -D_GNU_SOURCE $inc -c "$f" -o "$obj/tf_$(basename "$f" .c).o"
  done
}

for fl in $FLAVORS; do
  case $fl in
    lf) CC=clang COV="-fsanitize=fuzzer-no-link,address,undefined" ;;
    afl|cmplog) CC=afl-clang-fast COV="-fsanitize=address,undefined" ;;
    *) echo "unknown flavor $fl" >&2; exit 2 ;;
  esac
  [ "$fl" = cmplog ] && export AFL_LLVM_CMPLOG=1 || unset AFL_LLVM_CMPLOG
  export AFL_QUIET=1
  # Uninitialized locals get a fixed pattern, so that a mutant that reads past what was written
  # (fast-strip.c:2231, i < count + 1 over an inline array) sees the same bytes on every run instead
  # of what earlier inputs left on the stack; otherwise its kills do not replay.
  BASE="-g -O1 -fno-omit-frame-pointer -fno-sanitize-recover=undefined -ftrivial-auto-var-init=pattern"
  # shellcheck disable=SC2086
  compile_lib "$fl" "$CC" $BASE $COV
  # shellcheck disable=SC2086
  compile_tf "$fl" clang $BASE -fsanitize=address,undefined
  obj="$TF_OUT/obj-$fl"
  LIB_OBJS=$(cat "$obj.list")
  TF_OBJS="$obj/tf_tf_rt.o $obj/tf_TfInfect.o $obj/tf_tmt_c_rt_core.o $obj/tf_tf_run.o"
  RENAME="-DLLVMFuzzerTestOneInput=tf_target_one_input -DLLVMFuzzerInitialize=tf_target_initialize"
  for h in $TF_HARNESSES; do
    "tf_harness_$h"
    EXTRA_OBJS=""
    for x in $H_EXTRA; do
      # shellcheck disable=SC2086
      "$CC" $BASE $COV $TF_CFLAGS $TF_CPPFLAGS -c "$x" -o "$obj/extra_${h}_$(basename "$x" .c).o"
      EXTRA_OBJS="$EXTRA_OBJS $obj/extra_${h}_$(basename "$x" .c).o"
    done
    # shellcheck disable=SC2086
    "$CC" $BASE $COV $TF_CFLAGS $TF_CPPFLAGS $H_DEFS $RENAME -c "$H_SRC" -o "$obj/harness_$h.o"
    # The target's output adapter, per harness: TF_HARNESS_<NAME> says which harness it serves.
    OBSERVE=""
    if [ -f "$TF_TARGET_DIR/observe.c" ]; then
      # shellcheck disable=SC2086
      clang $BASE -fsanitize=address,undefined $TF_CFLAGS $TF_CPPFLAGS $H_DEFS -DTF_HARNESS_$(echo "$h" | tr a-z A-Z)=1 \
        -I"$ROOT/harness" -c "$TF_TARGET_DIR/observe.c" -o "$obj/observe_$h.o"
      OBSERVE="$obj/observe_$h.o"
    fi
    case $fl in
      lf)
        # shellcheck disable=SC2086
        clang $BASE -fsanitize=fuzzer,address,undefined -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/runtime/generated" \
          -I"$RT" -c "$ROOT/harness/tf_kill.c" -o "$obj/tf_kill.o"
        # shellcheck disable=SC2086
        clang -fsanitize=fuzzer,address,undefined "$obj/tf_kill.o" "$obj/tf_tf_i2s.o" "$obj/tf_tf_history.o" $TF_OBJS $OBSERVE \
          "$obj/harness_$h.o" $EXTRA_OBJS $LIB_OBJS $TF_LDLIBS -o "$TF_OUT/tf_kill_$h"
        # The survey has its own main; the sanitizer runtime supplies the coverage callbacks.
        # shellcheck disable=SC2086
        clang -fsanitize=address,undefined "$obj/tf_tf_survey.o" $TF_OBJS $OBSERVE "$obj/harness_$h.o" $EXTRA_OBJS \
          $LIB_OBJS $TF_LDLIBS -o "$TF_OUT/tf_survey_$h"
        ;;
      afl|cmplog)
        # shellcheck disable=SC2086
        clang $BASE -fsanitize=address,undefined -DTF_NO_CUSTOM_MUTATOR -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/runtime/generated" \
          -I"$RT" -c "$ROOT/harness/tf_kill.c" -o "$obj/tf_kill.o"
        # shellcheck disable=SC2086
        afl-clang-fast -fsanitize=fuzzer,address,undefined "$obj/tf_kill.o" "$obj/tf_tf_i2s.o" "$obj/tf_tf_history.o" $TF_OBJS $OBSERVE \
          "$obj/harness_$h.o" $EXTRA_OBJS $LIB_OBJS $TF_LDLIBS -o "$TF_OUT/tf_kill_${fl}_$h"
        ;;
    esac
    # Seeds: the harness's own corpus.
    mkdir -p "$TF_OUT/seeds"
    # shellcheck disable=SC2086
    for s in $H_SEEDS; do [ -f "$s" ] && (cd "$(dirname "$s")" && echo "$(pwd)/$(basename "$s")"); done | sort \
      >"$TF_OUT/seeds/$h.list"
  done
done

# The original harnesses without probes, for baselines that do not need a mutant (B2).
if echo " $FLAVORS " | grep -q ' lf '; then
  obj="$TF_OUT/obj-plain"
  rm -rf "$obj"
  mkdir -p "$obj"
  BASE="-g -O1 -fno-omit-frame-pointer -fno-sanitize-recover=undefined -ftrivial-auto-var-init=pattern -fsanitize=fuzzer,address,undefined"
  # TF_PLAIN_SRCS: sources only this build needs, which the probe runtime provides to the others
  # (targeted-mutation-c's own code calls the runtime's rank functions).
  for f in $LIB_SRCS ${TF_PLAIN_SRCS:-}; do
    # shellcheck disable=SC2086
    clang $BASE $TF_CFLAGS $TF_CPPFLAGS -c "$f" -o "$obj/$(echo "$f" | tr '/' '_' | sed 's/\.c$//').o"
  done
  for h in $TF_HARNESSES; do
    "tf_harness_$h"
    # shellcheck disable=SC2086
    clang $BASE $TF_CFLAGS $TF_CPPFLAGS $H_DEFS $H_SRC $H_EXTRA "$obj"/*.o $TF_LDLIBS -o "$TF_OUT/plain_$h"
  done
fi

# Site IDs must agree across flavors.
for fl in $FLAVORS; do
  if [ "$fl" != lf ] && [ -f "$TF_OUT/sites-lf.tsv" ]; then
    cut -f2,14,15,21 "$TF_OUT/sites-lf.tsv" | sort -n >"$TF_OUT/.ids-lf"
    cut -f2,14,15,21 "$TF_OUT/sites-$fl.tsv" | sort -n >"$TF_OUT/.ids-$fl"
    cmp -s "$TF_OUT/.ids-lf" "$TF_OUT/.ids-$fl" || { echo "site IDs differ between lf and $fl" >&2; exit 1; }
  fi
done
first=$(echo "$FLAVORS" | awk '{print $1}')
cp "$TF_OUT/sites-$first.tsv" "$TF_OUT/sites.tsv"

# Mutants: TMT-C's own list over the instrumented sources, joined with the site table.
# shellcheck disable=SC2086
# (tmtc takes at most 16 --parse-arg.)
"$TMTC/build/tmtc" list --format jsonl $(for p in $TF_CPPFLAGS; do case $p in -I*|-D*) echo "$p" ;; esac; done | head -16 | sed 's/^/--parse-arg /') \
  $TF_INSTRUMENT >"$TF_OUT/list.jsonl" 2>"$TF_OUT/list.err"
python3 "$ROOT/eval/mutants.py" "$TF_OUT/sites.tsv" "$TF_OUT/list.jsonl" >"$TF_OUT/mutants.tsv"
echo "built $T: $(wc -l <"$TF_OUT/sites.tsv") sites, $(wc -l <"$TF_OUT/mutants.tsv") mutants, harnesses: $TF_HARNESSES" >&2
