#!/bin/sh
# Regression & compatibility suite for M1-M4 and S1-S5 (v0.2.1)
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-fuzzer-rel.XXXXXX")
trap 'rm -rf "$W"' EXIT

# Ensure engine is freshly built
make -C "$ROOT" engine >/dev/null

# ---------- M1: Stack overflow (non-ASan and ASan) ----------
cat >"$W/stack_overflow.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
static volatile uint8_t g_sink;
__attribute__((noinline))
static uint8_t recurse(const uint8_t *data, size_t size, unsigned depth) {
  volatile uint8_t buf[1024];
  buf[depth & 1023u] = size ? data[0] : (uint8_t)depth;
  g_sink ^= buf[depth & 1023u];
  uint8_t sub = recurse(data, size, depth + 1u);
  g_sink ^= buf[0];
  return (uint8_t)(sub ^ buf[depth & 1023u]);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && data[0] == 'R') {
    g_sink ^= recurse(data, size, 0);
  }
  return 0;
}
EOF

"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/stack_overflow.c" -o "$W/so_plain"
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address "$W/stack_overflow.c" -o "$W/so_asan"

printf 'R123' >"$W/so_input"
mkdir -p "$W/so_plain_art" "$W/so_asan_art"

set +e
"$W/so_plain" -artifact_prefix="$W/so_plain_art/" -tf_summary="$W/so_plain.json" "$W/so_input" >/dev/null 2>"$W/so_plain.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL M1 plain stack overflow: expected rc=77, got $rc"; cat "$W/so_plain.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/so_plain_art")" ] || { echo "FAIL M1 plain: no artifact"; cat "$W/so_plain.log"; exit 1; }
python3 - "$W/so_plain.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash" and d["exit_code"] == 77 and d["execs"] >= 1 and d["crashes"] >= 1 and d["artifact_path"], d
PY

set +e
"$W/so_asan" -artifact_prefix="$W/so_asan_art/" -tf_summary="$W/so_asan.json" "$W/so_input" >/dev/null 2>"$W/so_asan.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL M1 ASan stack overflow: expected rc=77, got $rc"; cat "$W/so_asan.log"; exit 1; }
grep -q "stack-overflow" "$W/so_asan.log" || { echo "FAIL M1 ASan: missing stack-overflow diagnostic"; cat "$W/so_asan.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/so_asan_art")" ] || { echo "FAIL M1 ASan: no artifact"; cat "$W/so_asan.log"; exit 1; }
python3 - "$W/so_asan.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash" and d["exit_code"] == 77 and d["execs"] >= 1 and d["crashes"] >= 1 and d["artifact_path"], d
PY

# ---------- M2: >4096B replay (no silent truncation) & merge (no truncated files) ----------
cat >"$W/big_input.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 5000 && data[4999] == 'X') __builtin_trap();
  if (size >= 5000 && data[4999] == 'G') {
    static volatile int sink = 0;
    sink += (int)data[4999];
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/big_input.c" -o "$W/big_fuzz"

python3 - "$W/crash5000" "$W/good5000" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"A" * 4999 + b"X")
open(sys.argv[2], "wb").write(b"A" * 4999 + b"G")
PY

mkdir -p "$W/m2_art"
set +e
"$W/big_fuzz" -artifact_prefix="$W/m2_art/" -tf_summary="$W/m2_replay.json" "$W/crash5000" >/dev/null 2>"$W/m2_replay.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL M2 replay 5000B: expected rc=77, got $rc"; cat "$W/m2_replay.log"; exit 1; }

# Merge default (no -max_len): preserves full 5000B file without truncating
mkdir -p "$W/m2_dest_def" "$W/m2_src"
cp "$W/good5000" "$W/m2_src/good5000"
"$W/big_fuzz" -merge=1 "$W/m2_dest_def" "$W/m2_src" >/dev/null 2>"$W/m2_merge_def.log"
merged_file=$(/bin/ls -A "$W/m2_dest_def" | head -n 1)
[ -n "$merged_file" ] || { echo "FAIL M2 merge default: expected 1 file"; cat "$W/m2_merge_def.log"; exit 1; }
[ "$(wc -c <"$W/m2_dest_def/$merged_file" | tr -d ' ')" -eq 5000 ] || {
  echo "FAIL M2 merge default: file was truncated to $(wc -c <"$W/m2_dest_def/$merged_file")"
  exit 1
}

# Merge with explicit -max_len=1024: must skip 5000B file and NEVER write a truncated 1024B file
mkdir -p "$W/m2_dest_exp"
"$W/big_fuzz" -merge=1 -max_len=1024 "$W/m2_dest_exp" "$W/m2_src" >/dev/null 2>"$W/m2_merge_exp.log"
[ -z "$(/bin/ls -A "$W/m2_dest_exp")" ] || {
  echo "FAIL M2 merge explicit max_len: wrote truncated file"
  /bin/ls -la "$W/m2_dest_exp"
  exit 1
}

# ---------- M3: -ignore_crashes=1 exhausting max_respawns must NOT return ok / exit 0 ----------
cat >"$W/always_crash.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  __builtin_trap();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/always_crash.c" -o "$W/always_crash"
mkdir -p "$W/m3_art" "$W/m3_corp"
printf 'seed' >"$W/m3_corp/s1"
set +e
TF_MAX_RESPAWNS=25 "$W/always_crash" -ignore_crashes=1 -max_total_time=15 -artifact_prefix="$W/m3_art/" \
  -tf_summary="$W/m3_summary.json" "$W/m3_corp" >/dev/null 2>"$W/m3.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL M3 exhausted respawns: expected rc=77, got $rc"; cat "$W/m3.log"; exit 1; }
python3 - "$W/m3_summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash_limit", d
assert d["exit_code"] == 77, d
assert d["execs"] > 0, d
assert d["crashes"] >= 26, d
PY

# ---------- M4: ASan SEGV preserves AddressSanitizer diagnostic ----------
cat >"$W/null_write.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && data[0] == 'N') {
    volatile int *p = NULL;
    *p = 42;
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address "$W/null_write.c" -o "$W/null_asan"
printf 'N' >"$W/null_in"
mkdir -p "$W/m4_art"
set +e
"$W/null_asan" -artifact_prefix="$W/m4_art/" -tf_summary="$W/m4.json" "$W/null_in" >/dev/null 2>"$W/m4.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL M4 ASan SEGV: expected rc=77, got $rc"; cat "$W/m4.log"; exit 1; }
grep -q "AddressSanitizer: SEGV" "$W/m4.log" || { echo "FAIL M4: missing AddressSanitizer: SEGV"; cat "$W/m4.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/m4_art")" ] || { echo "FAIL M4: no artifact"; exit 1; }
python3 - "$W/m4.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash" and d["exit_code"] == 77 and d["artifact_path"], d
PY

# ---------- S1: -merge=1 skips crashing, _exit(0), and _exit(2) inputs, leaves no stray artifacts, reports features > 0 & crashes ----------
cat >"$W/merge_mix.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
static volatile int g_m = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && data[0] == 'B') __builtin_trap();
  if (size > 0 && data[0] == 'E') _exit(0);
  if (size > 0 && data[0] == 'C') _exit(2);
  if (size > 0 && data[0] == 'O') g_m += 1;
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/merge_mix.c" -o "$W/merge_mix"
mkdir -p "$W/s1_dest" "$W/s1_src" "$W/s1_cwd"
printf 'B' >"$W/s1_src/01_bad"
printf 'E' >"$W/s1_src/02_exit0"
printf 'C' >"$W/s1_src/03_exit2"
printf 'Ogood' >"$W/s1_src/04_good"
(cd "$W/s1_cwd" && "$W/merge_mix" -merge=1 -tf_summary="$W/s1.json" "$W/s1_dest" "$W/s1_src" >/dev/null 2>"$W/s1.log")
[ -z "$(/bin/ls -A "$W/s1_cwd")" ] || {
  echo "FAIL S1 merge: stray artifact written to CWD"
  /bin/ls -la "$W/s1_cwd"
  exit 1
}
[ "$(/bin/ls -A "$W/s1_dest" | wc -l | tr -d ' ')" -eq 1 ] || {
  echo "FAIL S1 merge crash skip: expected 1 saved file"
  /bin/ls -la "$W/s1_dest"
  cat "$W/s1.log"
  exit 1
}
python3 - "$W/s1.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0 and d["features"] > 0 and d["crashes"] == 3, d
PY

# -merge=1 hitting -max_total_time must still flush already-selected inputs
cat >"$W/merge_slow.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
static volatile int g_ms = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && data[0] == 'F') g_ms += 1;
  if (size > 0 && data[0] == 'S') sleep(5);
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/merge_slow.c" -o "$W/merge_slow"
mkdir -p "$W/s1t_dest" "$W/s1t_src"
printf 'F' >"$W/s1t_src/01_fast"
printf 'SSSS' >"$W/s1t_src/02_slow"
"$W/merge_slow" -merge=1 -max_total_time=1 "$W/s1t_dest" "$W/s1t_src" >/dev/null 2>"$W/s1t.log"
[ "$(/bin/ls -A "$W/s1t_dest" | wc -l | tr -d ' ')" -ge 1 ] || {
  echo "FAIL S1 merge deadline: selected input was lost on timeout"
  cat "$W/s1t.log"
  exit 1
}

# Target calling _exit(130) in -fork=1 must be classified as crash (rc=77), NOT clean interrupt/ok
cat >"$W/exit130.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  _exit(130);
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/exit130.c" -o "$W/exit130_fuzz"
set +e
"$W/exit130_fuzz" -fork=1 -runs=1 -tf_summary="$W/e130.json" >/dev/null 2>"$W/e130.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL fork _exit(130): expected rc=77, got $rc"; cat "$W/e130.log"; exit 1; }
python3 - "$W/e130.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash" and d["exit_code"] == 77 and d["crashes"] >= 1, d
PY

# ---------- S2: SIGINT during hung target terminates within 2s with rc=130 ----------
cat >"$W/hang_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  for (;;) pause();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/hang_target.c" -o "$W/hang_fuzz"
printf 'H' >"$W/hang_in"
python3 - "$W/hang_fuzz" "$W/hang_in" "$W/s2.json" <<'PY'
import json, signal, subprocess, sys, time
p = subprocess.Popen([sys.argv[1], f"-tf_summary={sys.argv[3]}", sys.argv[2]],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.3)
t0 = time.monotonic()
p.send_signal(signal.SIGINT)
rc = p.wait(timeout=3.0)
dt = time.monotonic() - t0
assert rc == 130, f"expected rc=130, got {rc}"
assert dt < 2.0, f"SIGINT took too long: {dt:.2f}s"
d = json.load(open(sys.argv[3]))
assert d["status"] == "interrupted" and d["exit_code"] == 130, d
PY

# ---------- S3: Non-ASan + UBSan alignment check for uint32_t* / uint64_t* reads ----------
cat >"$W/align_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
static volatile uint64_t g_u = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 8) {
    const uint64_t *p64 = (const uint64_t *)data;
    g_u ^= *p64;
  } else if (size >= 4) {
    const uint32_t *p32 = (const uint32_t *)data;
    g_u ^= *p32;
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,undefined -fno-sanitize-recover=all \
  "$W/align_target.c" -o "$W/align_fuzz"
printf '12345' >"$W/odd5"
printf '123456789' >"$W/odd9"
"$W/align_fuzz" "$W/odd5" "$W/odd9" >/dev/null 2>"$W/s3.log"
"$W/align_fuzz" -runs=200 -max_len=31 >/dev/null 2>"$W/s3_fuzz.log"

# ---------- S4: -fork without corpus dir creates & cleans up temporary shared corpus & preserves execs/features on deadline ----------
cat >"$W/simple_ok.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
static volatile int g_s4 = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 0 && data[0] == 'a') g_s4 += 1;
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/simple_ok.c" -o "$W/simple_ok"
"$W/simple_ok" -fork=2 -max_total_time=1 -tf_summary="$W/s4.json" >/dev/null 2>"$W/s4.log"
tmp_corp=$(sed -n 's/.*using temporary shared corpus //p' "$W/s4.log" | head -n 1)
[ -n "$tmp_corp" ] || { echo "FAIL S4: expected temporary shared corpus info log"; cat "$W/s4.log"; exit 1; }
[ ! -d "$tmp_corp" ] || { echo "FAIL S4: temporary shared corpus was not cleaned up: $tmp_corp"; exit 1; }
python3 - "$W/s4.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0 and d["execs"] > 0 and d["features"] > 0, d
PY

# ---------- S5: RSS limit catches 1-input spike and saves oom artifact ----------
cat >"$W/oom_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static void * volatile g_leaks[64];
static volatile uint8_t g_oom_sink = 0;
static int g_n = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  if (g_n < 64) {
    size_t chunk = 32u * 1024u * 1024u;
    uint8_t *p = (uint8_t *)malloc(chunk);
    if (p) {
      memset(p, 0x5a, chunk);
      g_oom_sink ^= p[0] ^ p[chunk - 1u];
      g_leaks[g_n++] = p;
    }
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/oom_target.c" -o "$W/oom_fuzz"
mkdir -p "$W/s5_art"
set +e
"$W/oom_fuzz" -rss_limit_mb=32 -runs=20 -artifact_prefix="$W/s5_art/" \
  -tf_summary="$W/s5.json" >/dev/null 2>"$W/s5.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL S5 OOM: expected rc=77, got $rc"; cat "$W/s5.log"; exit 1; }
[ -n "$(/bin/ls -A "$W/s5_art")" ] || { echo "FAIL S5 OOM: no oom artifact saved"; cat "$W/s5.log"; exit 1; }
python3 - "$W/s5.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "oom" and d["exit_code"] == 77 and d["artifact_path"], d
PY

echo "test_fuzzer_reliability.sh: ALL OK"
