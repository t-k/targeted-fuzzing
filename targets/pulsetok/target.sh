# pulsetok vocabulary loader (test/fuzz_vocab.c).
TF_REPO=$HOME/work/pulsetok
TF_COMMIT=f7cffdc24ece0ab4aa62f5b148bbc175d08ae678
TF_PATHS="native test Makefile"
TF_CPPFLAGS="-Inative/runtime -Inative/include -Inative/generated -Inative/src"
TF_CFLAGS="-std=c11"
TF_LDLIBS="-pthread -lm"
TF_INSTRUMENT="native/src/ptok_utf8_ucat.c native/src/ptok_pretok.c native/src/ptok_unorm.c native/src/ptok_vocab.c native/src/ptok_unigram.c native/src/ptok_hf_json.c native/src/ptok_bpe.c"
TF_HARNESSES="vocab"
tf_harness_vocab() { H_SRC=test/fuzz_vocab.c; H_DEFS=""; H_EXTRA=""; H_SEEDS="test/fuzz_vocab_*.json"; }
tf_prepare() { :; }
tf_lib_srcs() { echo native/generated/PtokWire.c $TF_INSTRUMENT; }
