# pulsec native compiler (native/compiler/fuzz.c).
TF_REPO=$HOME/work/pulsec
TF_COMMIT=a4c1fd6bc6bc9bcdb628e2568a9dace137e0ea0b
TF_PATHS="native scripts test"
TF_CPPFLAGS="-DTMT_V8_VALIDATOR -Inative/compiler/generated -Inative/compiler/generated/validator -Inative/compiler -Inative/runtime"
TF_CFLAGS="-std=c11"
TF_LDLIBS=""
TF_INSTRUMENT="native/compiler/lowering.c native/compiler/fast-strip.c native/compiler/dts.c"
TF_HARNESSES="compiler"
tf_harness_compiler() { H_SRC=native/compiler/fuzz.c; H_DEFS=""; H_EXTRA=""; H_SEEDS="$TF_OUT/prepared/seeds/*"; }
tf_prepare() {
  node "$TF_TARGET_DIR/prepare.mjs" . "$TF_OUT/prepared" >"$TF_OUT/prepared.json"
}
tf_lib_srcs() {
  echo native/compiler/lowering.c native/compiler/fast-strip.c native/compiler/dts.c \
    native/compiler/generated/validator/TmtPulseValidator.c "$(cat "$TF_OUT/prepared/parser.path")"
}
