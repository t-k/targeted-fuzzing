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

# 5. Shared-memory -fork=2 -ignore_crashes=1 continues until time limit and exits 0 (when below respawn cap)
mkdir -p "$W/ign_art"
TF_MAX_RESPAWNS=50000 TF_TEST_MODE=crash_now "$W/c_dropin" -fork=2 -ignore_crashes=1 -seed=1 -max_total_time=1 \
  -artifact_prefix="$W/ign_art/" -tf_summary="$W/ign_summary.json" >/dev/null 2>"$W/ign.log"
python3 - "$W/ign_summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0 and d["execs"] > 0 and d["crashes"] > 0, d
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

# 7. Target calling exit(42) or exit(0) in -fork=2 must exit 77 and save a crash artifact
cat >"$W/exit42.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  exit(42);
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/exit42.c" -o "$W/exit42_fuzz"
mkdir -p "$W/e42_art"
set +e
"$W/exit42_fuzz" -fork=2 -runs=1 -artifact_prefix="$W/e42_art/" \
  -tf_summary="$W/e42.json" >/dev/null 2>"$W/e42.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL fork exit(42): expected rc=77, got $rc"; cat "$W/e42.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/e42_art")" ] || { echo "FAIL fork exit(42): no crash artifact saved"; cat "$W/e42.log"; exit 1; }

cat >"$W/exit0.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  exit(0);
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/exit0.c" -o "$W/exit0_fuzz"
mkdir -p "$W/e0_art"
set +e
"$W/exit0_fuzz" -fork=2 -runs=1 -artifact_prefix="$W/e0_art/" \
  -tf_summary="$W/e0.json" >/dev/null 2>"$W/e0.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL fork exit(0): expected rc=77, got $rc"; cat "$W/e0.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/e0_art")" ] || { echo "FAIL fork exit(0): no crash artifact saved"; cat "$W/e0.log"; exit 1; }

# 8. Supervisor-initiated deadline stop on hung worker must NOT be counted as a crash (rc=0, crashes=0)
cat >"$W/hang.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  sleep(30);
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/hang.c" -o "$W/hang_fuzz"
mkdir -p "$W/hang_art"
"$W/hang_fuzz" -fork=2 -max_total_time=1 -timeout=10 -artifact_prefix="$W/hang_art/" \
  -tf_summary="$W/hang.json" >/dev/null 2>"$W/hang.log"
grep -q 'FORK-DONE workers=2 crashes=0 ' "$W/hang.log" || { echo "FAIL fork deadline stop counted as crash"; cat "$W/hang.log"; exit 1; }

# 9. Parent SIGTERM on -fork=2 must exit 130 (interrupted) with crashes=0
mkdir -p "$W/term_art"
"$W/hang_fuzz" -fork=2 -max_total_time=30 -timeout=30 -artifact_prefix="$W/term_art/" \
  -tf_summary="$W/term.json" >/dev/null 2>"$W/term.log" &
spid=$!
sleep 1
kill -TERM "$spid"
set +e
wait "$spid"
rc=$?
set -e
[ "$rc" -eq 130 ] || { echo "FAIL fork parent SIGTERM: expected rc=130, got $rc"; cat "$W/term.log"; exit 1; }
grep -q 'FORK-DONE workers=2 crashes=0 ' "$W/term.log" || { echo "FAIL fork parent SIGTERM counted as crash"; cat "$W/term.log"; exit 1; }

# 10. Multi-TU link must deduplicate identical __sancov_cntrs registrations (no Nx counter inflation)
mkdir -p "$W/multitu"
tu_srcs=""
for idx in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
  cat >"$W/multitu/tu_${idx}.c" <<EOF
int tu_fn_${idx}(int x) { return (x & 1) ? (x + ${idx}) : (x - ${idx}); }
EOF
  tu_srcs="$tu_srcs $W/multitu/tu_${idx}.c"
done
cat >"$W/multitu/main.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int tu_fn_1(int);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && tu_fn_1((int)data[0]) == 42) return 0;
  return 0;
}
EOF
# shellcheck disable=SC2086
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer $tu_srcs "$W/multitu/main.c" -o "$W/multitu_fuzz"
"$W/multitu_fuzz" -runs=10 >/dev/null 2>"$W/multitu.log"
python3 - "$W/multitu.log" <<'PY'
import re, sys
log = open(sys.argv[1]).read()
m = re.search(r"counters=(\d+)", log)
assert m, f"counters= not found in log:\n{log}"
cnt = int(m.group(1))
# 17 tiny TUs have ~50 counters total; without dedup this would be 17x (~850+).
assert 1 <= cnt < 200, f"expected deduplicated counters < 200, got {cnt}:\n{log}"
PY

# 11. -x c / -x c++ stdin probes must not leak language override into appended libtf_fuzzer.a
printf '%s\n' 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }' \
  | "$ROOT/bin/tf-cc" -x c -fsanitize=fuzzer - -o "$W/probe_c"
"$W/probe_c" -runs=1 >/dev/null 2>&1

printf '%s\n' 'extern "C" int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }' \
  | "$ROOT/bin/tf-cxx" -x c++ -fsanitize=fuzzer - -o "$W/probe_cxx"
"$W/probe_cxx" -runs=1 >/dev/null 2>&1

# 12. tf-cc must reject silent user main() override when LLVMFuzzerTestOneInput is defined,
#     while still allowing CMake try_compile probes (main() without LLVMFuzzerTestOneInput) and TF_ALLOW_USER_MAIN=1.
# Compile object without fuzzer coverage hooks so static archive libtf_fuzzer.a would otherwise be skipped by the linker.
cat >"$W/user_main_harness.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }
int main(void) { return 0; }
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -c "$W/user_main_harness.c" -o "$W/user_main_harness.o"
set +e
"$ROOT/bin/tf-cc" -fsanitize=fuzzer "$W/user_main_harness.o" -o "$W/bad_override" 2>"$W/override.log"
rc=$?
set -e
[ "$rc" -ne 0 ] || { echo "FAIL user main override: expected non-zero link error"; exit 1; }
[ ! -e "$W/bad_override" ] || { echo "FAIL user main override: misleading binary was not removed"; exit 1; }
grep -qE 'libtf_fuzzer was NOT linked|duplicate symbol|multiple definition' "$W/override.log" || { echo "FAIL user main override: missing diagnostic"; cat "$W/override.log"; exit 1; }

TF_ALLOW_USER_MAIN=1 "$ROOT/bin/tf-cc" -fsanitize=fuzzer "$W/user_main_harness.o" -o "$W/allowed_override"
"$W/allowed_override"

# Dry-run (-###) must never delete a pre-existing a.out containing user main()
(
  cd "$W"
  cp "$W/allowed_override" "$W/a.out"
  "$ROOT/bin/tf-cc" -### -fsanitize=fuzzer "$W/user_main_harness.o" >/dev/null 2>&1
  [ -f "$W/a.out" ] || { echo "FAIL dry-run deleted pre-existing a.out"; exit 1; }
)

if [ "$(uname -s)" = "Linux" ]; then
  cat >"$W/cmake_probe.c" <<'EOF'
int main(void) { return 0; }
EOF
  "$ROOT/bin/tf-cc" -std=c11 -O1 -fsanitize=fuzzer,address "$W/cmake_probe.c" -o "$W/cmake_probe"
  "$W/cmake_probe"
fi

echo "test_fuzzer_advanced: ok"
