# targeted-mutation-c's own parsers (fuzz/fuzz_*.c).
TF_REPO=$HOME/work/targeted-mutation-c
TF_COMMIT=3af2c9d2e2a6bb51dc8d1722ab11ed10386998a4
TF_PATHS="src fuzz Makefile"
TF_CPPFLAGS="-Isrc/generated -Isrc/runtime -Isrc/c -Ifuzz -I$(llvm-config --includedir 2>/dev/null || echo /usr/include)"
TF_CFLAGS="-std=c11 -Wno-parentheses"
TF_LDLIBS="-lm -lpthread -ldl"
TF_INSTRUMENT="src/c/util.c src/c/config.c src/c/ast_clang.c src/c/instrument.c src/c/tmt_cc.c src/c/cc_flags.c src/c/scan_diag.c src/c/runner.c src/c/baseline.c src/c/source_replay.c src/c/report.c src/c/campaign.c"
TF_HARNESSES="text config records"
# campaign.c calls tmt_rt_rank_i64 and tmt_rt_unrank_i64; the probe runtime links them elsewhere.
TF_PLAIN_SRCS="src/runtime/tmt_c_rt_core.c"
tf_harness_text() { H_SRC=fuzz/fuzz_text.c; H_DEFS=""; H_EXTRA=""; H_SEEDS="fuzz/corpus/text/*"; }
tf_harness_config() { H_SRC=fuzz/fuzz_config.c; H_DEFS=""; H_EXTRA=""; H_SEEDS="fuzz/corpus/config/*"; }
tf_harness_records() { H_SRC=fuzz/fuzz_records.c; H_DEFS=""; H_EXTRA=""; H_SEEDS="fuzz/corpus/records/*"; }
tf_prepare() { :; }
tf_lib_srcs() { echo $TF_INSTRUMENT src/generated/Custard.c; }
