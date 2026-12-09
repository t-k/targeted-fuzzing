# fireemu-fstar emulator services (test/fuzz/fuzz_targets.c, one harness per FEMU_FUZZ_TARGET_*).
TF_REPO=$HOME/work/fireemu-fstar
TF_COMMIT=7e446a61aa1f66a49a30527c36eb0ce7646bbe6a
TF_PATHS="native test Makefile tmt.toml"
# -std=c11 hides POSIX names such as O_CLOEXEC on glibc (fireemu-fstar is built on macOS).
TF_CFLAGS="-std=c11 -D_GNU_SOURCE"
TF_LDLIBS="-lm -pthread"
TF_HARNESSES="json http1 h2_grpc grpc_dispatch re2 cel functions ws pubsub"
for _h in $TF_HARNESSES; do
  eval "tf_harness_$_h() { H_SRC=test/fuzz/fuzz_targets.c; H_DEFS=-DFEMU_FUZZ_TARGET_$(echo "$_h" | tr a-z A-Z); H_EXTRA=\"\"; H_SEEDS=\"test/fuzz/corpus/$_h/*\"; }"
done
tf_prepare() {
  # The Makefile is the source of truth for the library and its flags, as in scripts/run-fuzz.sh.
  make -pn 2>/dev/null | sed -n 's/^CPPFLAGS = //p' | head -n 1 >"$TF_OUT/cppflags"
  make -pn 2>/dev/null | sed -n 's/^LIB_SRCS := //p' | head -n 1 >"$TF_OUT/lib_srcs"
  TF_CPPFLAGS=$(cat "$TF_OUT/cppflags")
  # tmt.toml's include and exclude globs.
  TF_INSTRUMENT=$(for f in $(cat "$TF_OUT/lib_srcs"); do
    case $f in */generated/*|native/pubsub/femu_ps_diff.c) ;;
      native/base/*|native/codec/*|native/store/*|native/json/*|native/crypto/*|native/io/*|native/wire/*|native/re2/*|native/cel/*|native/services/*|native/functions/*|native/pubsub/*|native/rtdb/*) echo "$f" ;;
    esac; done | tr '\n' ' ')
}
tf_lib_srcs() { cat "$TF_OUT/lib_srcs"; }
