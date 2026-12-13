#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-fuzzer-adv.XXXXXX")
trap 'rm -rf "$W"' EXIT

# 1. Drop-in C wrapper test (bin/tf-cc rewrites middle/leading/trailing -fsanitize=...fuzzer...)
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=address,fuzzer,undefined -fno-sanitize-recover=all \
  "$ROOT/test/fuzzer_target.c" -o "$W/c_dropin"

# 2. Drop-in C++ wrapper test (bin/tf-cxx links C++ std::string target with libtf_fuzzer.a)
"$ROOT/bin/tf-cxx" -std=c++17 -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  "$ROOT/test/fuzzer_cpp_target.cpp" -o "$W/cpp_dropin"

mkdir -p "$W/cpp_art"
set +e
"$W/cpp_dropin" -seed=7 -max_len=32 -runs=100000 -artifact_prefix="$W/cpp_art/" \
  -tf_summary="$W/cpp_summary.json" >/dev/null 2>"$W/cpp.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL C++ drop-in: expected rc=77, got $rc"; cat "$W/cpp.log"; exit 1; }

# 3. -cleanse_crash=1 test: neutralizes irrelevant bytes while preserving crash
printf 'FUZZxyz123' >"$W/dirty_crash"
TF_TEST_MODE=crash_cov "$W/c_dropin" -cleanse_crash=1 -runs=100 \
  -exact_artifact_path="$W/cleansed.bin" -tf_summary="$W/cleanse.json" "$W/dirty_crash" >/dev/null 2>"$W/cleanse.log"
[ -f "$W/cleansed.bin" ] || { echo "FAIL cleanse: output missing"; cat "$W/cleanse.log"; exit 1; }
[ "$(wc -c <"$W/cleansed.bin" | tr -d ' ')" -eq 10 ] || { echo "FAIL cleanse: length changed"; exit 1; }
[ "$(cat "$W/cleansed.bin")" = "FUZZ      " ] || { echo "FAIL cleanse: expected 'FUZZ      ', got '$(cat "$W/cleansed.bin")'"; exit 1; }

# 4. Shared-memory -fork=2 crash discovery (stops all workers with rc=77)
mkdir -p "$W/fork_art"
set +e
TF_TEST_MODE=crash_cov "$W/c_dropin" -fork=2 -seed=10 -max_len=64 -runs=100000 \
  -artifact_prefix="$W/fork_art/" -tf_summary="$W/fork_crash.json" >/dev/null 2>"$W/fork_crash.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL -fork=2 crash: expected rc=77, got $rc"; cat "$W/fork_crash.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/fork_art")" ] || { echo "FAIL -fork=2: no artifact saved"; exit 1; }

# 5. Shared-memory -fork=2 -ignore_crashes=1 continues until time limit and exits 0
mkdir -p "$W/ign_art"
TF_TEST_MODE=crash_now "$W/c_dropin" -fork=2 -ignore_crashes=1 -seed=1 -max_total_time=1 \
  -artifact_prefix="$W/ign_art/" -tf_summary="$W/ign_summary.json" >/dev/null 2>"$W/ign.log"
python3 - "$W/ign_summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0, d
PY

# 6. Auto-token & balanced-span structure mutator test
cat >"$W/struct_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 16 && memcmp(data, "fn(alpha)(alpha)", 16) == 0) __builtin_trap();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  "$W/struct_target.c" -o "$W/struct_fuzz"
mkdir -p "$W/struct_corp" "$W/struct_art"
printf 'fn(alpha)' >"$W/struct_corp/s1"
printf 'fn(beta)' >"$W/struct_corp/s2"
set +e
"$W/struct_fuzz" -seed=42 -max_len=32 -runs=50000 -artifact_prefix="$W/struct_art/" \
  -tf_summary="$W/struct_summary.json" "$W/struct_corp" >/dev/null 2>"$W/struct.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL structure mutator: expected rc=77, got $rc"; cat "$W/struct.log"; exit 1; }

echo "test_fuzzer_advanced: ok"
