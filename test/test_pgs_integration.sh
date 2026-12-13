#!/bin/sh
# Integration test: bin/tf-cc + proof-guided-sanitizer (pgs-cc / pgs-verify).
# Verifies:
#   1. --pgs-* auto-routing in bin/tf-cc (and explicit TF_REAL_CC=pgs-cc)
#   2. ASan/UBSan check elision on PAL-verified kernel (via --pgs-stats)
#   3. 100% ASan OOB detection & libtf_fuzzer crash artifact (exit 77) on unverified code
#   4. Clean fuzzing execution and exec/s comparison vs standard ASan+UBSan
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PGS_DIR="${PGS_DIR:-$HOME/work/proof-guided-sanitizer}"
PGS_VERIFY="$PGS_DIR/bin/pgs-verify"
PGS_CC="$PGS_DIR/bin/pgs-cc"

if [ ! -x "$PGS_VERIFY" ] || [ ! -x "$PGS_CC" ]; then
  echo "test_pgs_integration: proof-guided-sanitizer not found at $PGS_DIR (set PGS_DIR)" >&2
  exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/tf_pgs_test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

cat >"$TMP/pal_kernel.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

void tf_pgs_xor_copy(_array uint8_t *dst, _array const uint8_t *src, size_t len, uint8_t key)
    _requires(dst._length >= len && src._length >= len)
{
    size_t i = 0;
    while (i < len)
        _invariant(_live(i) && i <= len && dst._length >= len && src._length >= len)
        _decreases(len - i)
    {
        dst[i] = src[i] ^ key;
        i = i + 1;
    }
}

void tf_pgs_unverified_write(uint8_t *buf, size_t idx, uint8_t val) {
    buf[idx] = val;
}
EOF

cat >"$TMP/fuzz_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

extern void tf_pgs_xor_copy(uint8_t *dst, const uint8_t *src, size_t len, uint8_t key);
extern void tf_pgs_unverified_write(uint8_t *buf, size_t idx, uint8_t val);

static uint8_t g_out[4096];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    size_t n = size > sizeof(g_out) ? sizeof(g_out) : size;
    uint8_t key = data[0];
    for (int rep = 0; rep < 32; ++rep) {
        tf_pgs_xor_copy(g_out, data, n, (uint8_t)(key ^ (uint8_t)rep));
    }
    if (getenv("TF_PGS_TRIGGER_BUG") &&
        size >= 4 && data[0] == 'B' && data[1] == 'U' && data[2] == 'G' && data[3] == '!') {
        uint8_t *heap = (uint8_t *)malloc(8);
        if (heap) {
            tf_pgs_unverified_write(heap, 32, 0x42);
            free(heap);
        }
    }
    return 0;
}
EOF

# 1. Verify PAL kernel and emit certificate (matching -std=c11 used at compile time)
"$PGS_VERIFY" --cache-dir "$TMP/pgs-cache" -std=c11 "$TMP/pal_kernel.c" -o "$TMP/pgs.cert.json" >/dev/null

# 2. Build with bin/tf-cc auto-routing --pgs-* to pgs-cc
PGS_DIR="$PGS_DIR" "$ROOT/bin/tf-cc" \
  --pgs-cert="$TMP/pgs.cert.json" \
  --pgs-stats="$TMP/pgs.stats.json" \
  --pgs-strict \
  -O3 -std=c11 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  "$TMP/pal_kernel.c" "$TMP/fuzz_target.c" -o "$TMP/fuzz_pgs"

# 3. Verify stats report elided ASan functions and removed UBSan checks on the certified kernel
python3 - "$TMP/pgs.stats.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
asan_elided = int(data.get("asan_elided_functions", 0))
ubsan_removed = int(data.get("ubsan_checks_removed", 0))
verified_fns = int(data.get("verified_functions", 0))
unverified_fns = int(data.get("unverified_functions", 0))
assert asan_elided >= 1, f"expected asan_elided_functions >= 1, got {data}"
assert ubsan_removed >= 1, f"expected ubsan_checks_removed >= 1, got {data}"
assert verified_fns >= 1, f"expected verified_functions >= 1, got {data}"
assert unverified_fns >= 1, f"expected unverified_functions >= 1, got {data}"
print(f"pgs-stats: verified={verified_fns} unverified={unverified_fns} asan_elided={asan_elided} ubsan_removed={ubsan_removed}")
PY

# 4. Also verify explicit TF_REAL_CC=pgs-cc, space-separated --pgs-cert <path>, and -x c link compatibility (PGS >= v0.3.0)
TF_REAL_CC="$PGS_CC" "$ROOT/bin/tf-cc" \
  --pgs-cert "$TMP/pgs.cert.json" \
  --pgs-strict \
  -O3 -std=c11 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -x c "$TMP/pal_kernel.c" "$TMP/fuzz_target.c" -o "$TMP/fuzz_pgs_explicit"
"$TMP/fuzz_pgs_explicit" -runs=5 >/dev/null 2>&1

# 5. Soundness: unverified heap OOB must still crash with exit 77 and save artifact
mkdir -p "$TMP/art" "$TMP/corpus"
printf 'BUG!' >"$TMP/crash_input"
rc=0
TF_PGS_TRIGGER_BUG=1 "$TMP/fuzz_pgs" -artifact_prefix="$TMP/art/" "$TMP/crash_input" >"$TMP/crash.log" 2>&1 || rc=$?
if [ "$rc" -ne 77 ]; then
  cat "$TMP/crash.log" >&2
  echo "expected exit 77 on unverified heap OOB, got $rc" >&2
  exit 1
fi
grep -q "AddressSanitizer: heap-buffer-overflow" "$TMP/crash.log" || {
  cat "$TMP/crash.log" >&2
  echo "expected ASan heap-buffer-overflow report" >&2
  exit 1
}
ls "$TMP/art"/crash-* >/dev/null 2>&1 || {
  echo "expected libtf_fuzzer crash artifact in $TMP/art/" >&2
  exit 1
}

# 6. Build standard ASan+UBSan baseline with the same Clang used by pgs-cc and compare 2s throughput
#    using separate, identically seeded corpus directories.
PAL_INC="${PAL_ROOT:-$HOME/.local/share/toolchains/pal}/examples"
BASE_CLANG="${PGS_CLANG:-}"
if [ -z "$BASE_CLANG" ]; then
  if [ -x /opt/homebrew/opt/llvm@22/bin/clang ]; then
    BASE_CLANG=/opt/homebrew/opt/llvm@22/bin/clang
  elif [ -x /opt/homebrew/opt/llvm/bin/clang ]; then
    BASE_CLANG=/opt/homebrew/opt/llvm/bin/clang
  else
    BASE_CLANG=/usr/bin/clang
  fi
fi
SDK_FLAGS=""
if [ "$(uname -s)" = "Darwin" ] && [ "$BASE_CLANG" != "/usr/bin/clang" ]; then
  SDK_PATH=$(xcrun --show-sdk-path 2>/dev/null || true)
  [ -n "$SDK_PATH" ] && SDK_FLAGS="-isysroot $SDK_PATH"
fi
# shellcheck disable=SC2086
TF_REAL_CC="$BASE_CLANG" "$ROOT/bin/tf-cc" $SDK_FLAGS \
  -O3 -std=c11 -I"$PAL_INC" -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  "$TMP/pal_kernel.c" "$TMP/fuzz_target.c" -o "$TMP/fuzz_asan"

mkdir -p "$TMP/corpus_asan" "$TMP/corpus_pgs"
python3 - "$TMP/corpus_asan/seed0" "$TMP/corpus_pgs/seed0" <<'PY'
import sys
seed = bytes(range(256)) * 8
for p in sys.argv[1:]:
    open(p, "wb").write(seed)
PY

"$TMP/fuzz_asan" -max_total_time=2 -max_len=2048 -seed=1 -artifact_prefix="$TMP/art/" -tf_summary="$TMP/asan.json" "$TMP/corpus_asan" >/dev/null 2>&1
"$TMP/fuzz_pgs"  -max_total_time=2 -max_len=2048 -seed=1 -artifact_prefix="$TMP/art/" -tf_summary="$TMP/pgs.json"  "$TMP/corpus_pgs"  >/dev/null 2>&1

python3 - "$TMP/asan.json" "$TMP/pgs.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
p = json.load(open(sys.argv[2]))
assert a.get("status") == "ok" and p.get("status") == "ok", (a, p)
a_eps = a["execs"] / (a["elapsed_ns"] / 1e9)
p_eps = p["execs"] / (p["elapsed_ns"] / 1e9)
assert a_eps > 0 and p_eps > 0, (a, p)
ratio = p_eps / a_eps
print(f"test_pgs_integration: PASS (asan={a_eps:.0f} exec/s, pgs={p_eps:.0f} exec/s, ratio={ratio:.2f}x)")
PY
