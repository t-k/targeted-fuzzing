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

# P2-2: Repeating the same merge adds no features.
"$W/big_fuzz" -merge=1 "$W/m2_dest_def" "$W/m2_src" >/dev/null 2>"$W/m2_repeat.log"
grep -Fq 'MERGE-OUTER: 0 new files with 0 new features added to ' "$W/m2_repeat.log" || {
  echo "FAIL P2-2: expected zero new files and features on repeat merge"
  cat "$W/m2_repeat.log"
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

# ---------- V3-1: Preflight checks for -tf_summary & -artifact_prefix, and same-content crash reuse ----------
printf 'orig-summary' >"$W/v3_exist.json"
set +e
"$W/simple_ok" -runs=100 -tf_summary="$W/v3_exist.json" >/dev/null 2>"$W/v3_pre1.log"
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL V3-1 existing summary preflight: expected rc=2, got $rc"; exit 1; }
[ "$(cat "$W/v3_exist.json")" = "orig-summary" ] || { echo "FAIL V3-1 existing summary modified"; exit 1; }
grep -q 'already exists' "$W/v3_pre1.log" || { echo "FAIL V3-1 missing reason"; cat "$W/v3_pre1.log"; exit 1; }
! grep -q '^DONE' "$W/v3_pre1.log" || { echo "FAIL V3-1 ran fuzzing before failing preflight"; cat "$W/v3_pre1.log"; exit 1; }

set +e
"$W/simple_ok" -runs=100 -artifact_prefix="$W/no_such_dir/" >/dev/null 2>"$W/v3_pre2.log"
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL V3-1 missing artifact_prefix dir: expected rc=2, got $rc"; exit 1; }
grep -q 'does not exist' "$W/v3_pre2.log" || { echo "FAIL V3-1 missing dir reason"; cat "$W/v3_pre2.log"; exit 1; }

# Same-path collision between -tf_summary and -exact_artifact_path must fail preflight with rc=2
set +e
"$W/simple_ok" -runs=1 -tf_summary="$W/same_out" -exact_artifact_path="$W/./same_out" >/dev/null 2>"$W/v3_same.log"
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL V3-1 same summary/exact path: expected rc=2, got $rc"; exit 1; }

# Read-only cwd must still allow replay/merge when -artifact_prefix is not explicitly set
mkdir -p "$W/ro_cwd"
printf 'ok' >"$W/ro_input"
chmod 555 "$W/ro_cwd"
(cd "$W/ro_cwd" && "$W/simple_ok" "$W/ro_input" >/dev/null 2>&1)
ro_rc=$?
chmod 755 "$W/ro_cwd"
[ "$ro_rc" -eq 0 ] || { echo "FAIL V3-1 read-only cwd replay failed: rc=$ro_rc"; exit 1; }

# ---------- V3-2: Corpus auto max_len > 4096B, truncate warning, minimize/cleanse 6000B & umask perms ----------
cat >"$W/tail6000.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 6000 && data[5999] == '!') abort();
  if (size >= 4 && data[0] == 'B' && data[1] == 'U' && data[2] == 'G' && data[3] == '!') abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/tail6000.c" -o "$W/tail6000"
mkdir -p "$W/v3_tail_dir" "$W/v3_tail_art"
python3 -c 'open("'"$W"'/v3_tail_dir/seed6000", "wb").write(b"A"*5999 + b"!")'
set +e
"$W/tail6000" -runs=0 -artifact_prefix="$W/v3_tail_art/" "$W/v3_tail_dir" >/dev/null 2>"$W/v3_tail.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL V3-2 corpus auto max_len >4096B: expected rc=77, got $rc"; cat "$W/v3_tail.log"; exit 1; }

# Explicit -max_len=100 must clamp and emit warning
"$W/tail6000" -runs=0 -max_len=100 "$W/v3_tail_dir" >/dev/null 2>"$W/v3_clamp.log"
grep -q 'clamped=1' "$W/v3_clamp.log" || { echo "FAIL V3-2 missing clamp warning"; cat "$W/v3_clamp.log"; exit 1; }

# Minimize 6000B crash with default -max_len & verify umask is respected (022 -> 0644, 077 -> 0600)
python3 -c 'open("'"$W"'/big6000_bug", "wb").write(b"BUG!" + b"X"*5996)'
(umask 022 && "$W/tail6000" -minimize_crash=1 -runs=500 -exact_artifact_path="$W/min6000.bin" "$W/big6000_bug" >/dev/null 2>"$W/v3_min.log")
(umask 077 && "$W/tail6000" -minimize_crash=1 -runs=500 -exact_artifact_path="$W/min6000_priv.bin" "$W/big6000_bug" >/dev/null 2>&1)
[ -f "$W/min6000.bin" ] || { echo "FAIL V3-2 minimize 6000B missing output"; cat "$W/v3_min.log"; exit 1; }
python3 - "$W/min6000.bin" "$W/min6000_priv.bin" <<'PY'
import os, stat, sys
st = os.stat(sys.argv[1])
assert st.st_size == 4, f"expected 4 bytes, got {st.st_size}"
assert stat.S_IMODE(st.st_mode) == 0o644, f"expected 0644 under umask 022, got {oct(stat.S_IMODE(st.st_mode))}"
st2 = os.stat(sys.argv[2])
assert stat.S_IMODE(st2.st_mode) == 0o600, f"expected 0600 under umask 077, got {oct(stat.S_IMODE(st2.st_mode))}"
PY

# Cleanse early stop warning
"$W/tail6000" -cleanse_crash=1 -runs=3 -exact_artifact_path="$W/clean6000.bin" "$W/big6000_bug" >/dev/null 2>"$W/v3_clean.log"
grep -q 'WARNING: cleanse stopped early' "$W/v3_clean.log" || { echo "FAIL V3-2 missing cleanse early warning"; cat "$W/v3_clean.log"; exit 1; }

# ---------- V3-3: -fork -ignore_crashes=1 skips crashing seed & aggregates parent stats ----------
cat >"$W/badseed_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static volatile int g_sink = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 3 && data[0] == 'B' && data[1] == 'A' && data[2] == 'D') abort();
  if (size > 0 && data[0] == 'x') g_sink += 1;
  if (size > 1 && data[1] == 'y') g_sink += 2;
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/badseed_target.c" -o "$W/badseed_fuzz"
mkdir -p "$W/v3_fork_corp" "$W/v3_fork_art"
printf 'BAD!' >"$W/v3_fork_corp/00_bad"
printf 'good' >"$W/v3_fork_corp/01_good"
"$W/badseed_fuzz" -fork=2 -ignore_crashes=1 -max_total_time=2 -print_final_stats=1 \
  -artifact_prefix="$W/v3_fork_art/" -tf_summary="$W/v3_fork.json" "$W/v3_fork_corp" >/dev/null 2>"$W/v3_fork.log"
grep -q 'stat::number_of_executed_units:' "$W/v3_fork.log" || { echo "FAIL V3-3 missing aggregated stat::"; cat "$W/v3_fork.log"; exit 1; }
python3 - "$W/v3_fork.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0, d
assert d["execs"] > 50, f"expected fuzzing progress past bad seed, got {d}"
assert d["corpus_size"] >= 2, f"expected corpus_size >= 2, got {d}"
assert d["max_rss_kb"] > 0, d
PY

# Concurrent publication of the same seed must leave one complete artifact.
mkdir "$W/race_corp" "$W/race_art"
python3 -c 'import sys; sys.stdout.buffer.write(b"BAD" + bytes(524285))' >"$W/race_corp/seed"
"$W/badseed_fuzz" -fork=4 -ignore_crashes=1 -max_total_time=2 -max_len=524288 \
  -artifact_prefix="$W/race_art/" "$W/race_corp" 2>"$W/race.log"
if grep -q 'errno=17' "$W/race.log"; then cat "$W/race.log"; exit 1; fi
matched_seed=0
for af in "$W/race_art"/crash-*; do
  [ -f "$af" ] || continue
  if cmp -s "$W/race_corp/seed" "$af"; then matched_seed=1; break; fi
done
[ "$matched_seed" -eq 1 ] || { echo "FAIL race artifact missing seed match"; ls -la "$W/race_art"; cat "$W/race.log"; exit 1; }
[ -z "$(find "$W/race_art" -name '.tf-tmp-*' -print)" ] || { echo "FAIL leftover .tf-tmp"; exit 1; }

"$W/badseed_fuzz" -seed=1 -runs=50 -tf_summary="$W/stats.json" -print_final_stats=1 2>"$W/stats.log" || { echo "FAIL stats run"; cat "$W/stats.log"; exit 1; }
for mode in stats v3_fork; do
  python3 - "$W/$mode.json" <<'PYJSON'
import json, sys
d = json.load(open(sys.argv[1]))
cov = d["cov"]
assert type(cov) is int and cov > 0, d
PYJSON
  grep -Eq '^stat::new_units_added: [0-9]+$' "$W/$mode.log" || { echo "FAIL missing new_units_added ($mode)"; cat "$W/$mode.log"; exit 1; }
  grep -Eq '^stat::slowest_unit_time_sec: [0-9]+$' "$W/$mode.log" || { echo "FAIL missing slowest_unit_time_sec ($mode)"; cat "$W/$mode.log"; exit 1; }
done

# Verify -fork=2 propagates slowest_unit_time_sec >= 1 from workers.
cat >"$W/slow_once.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int slept = 0;
  if (!slept && size > 0 && data[0] == 'S') {
    slept = 1;
    sleep(1);
    usleep(150000);
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/slow_once.c" -o "$W/slow_once"
mkdir -p "$W/slow_corp"
printf 'S' >"$W/slow_corp/s1"
"$W/slow_once" -fork=2 -max_total_time=2 -print_final_stats=1 "$W/slow_corp" 2>"$W/slow_fork.log" || { echo "FAIL slow_once fork"; cat "$W/slow_fork.log"; exit 1; }
grep -Eq '^stat::slowest_unit_time_sec: [1-9][0-9]*$' "$W/slow_fork.log" || { echo "FAIL fork slowest_unit_time_sec was 0"; cat "$W/slow_fork.log"; exit 1; }

# Accept the fixture's JSON grammar with optional siblings and a required boom string.
cat >"$W/structured.c" <<'EOF'
#include <regex.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char buf[128];
  if (size >= sizeof buf) return 0;
  memcpy(buf, data, size);
  buf[size] = 0;
  regex_t re;
  if (regcomp(&re, "^[{](\"z*\":\\[([0-9](,[0-9])*)?\\],)?\"boom\":\"q*\"(,\"k\":[{]\"l\":[{]\"m\":null[}][}])?[}]$", REG_EXTENDED | REG_NOSUB)) return 0;
  int match = regexec(&re, buf, 0, NULL, 0);
  regfree(&re);
  if (!match) abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/structured.c" -o "$W/structured"
printf '%s' '{"zzzzzzzzzzzz":[1,2,3,4,5,6,7,8],"boom":"qqqqqqqqqqqqqqqqqqqqqqqq","k":{"l":{"m":null}}}' >"$W/original.json"
"$W/structured" -minimize_crash=1 -runs=5000 -exact_artifact_path="$W/reduced.json" "$W/original.json" 2>"$W/reduce.log"
[ "$(wc -c <"$W/reduced.json")" -le 16 ] || { cat "$W/reduce.log"; exit 1; }
rc=0
"$W/structured" -artifact_prefix="$W/" "$W/reduced.json" 2>"$W/replay.log" || rc=$?
[ "$rc" -eq 77 ]

# ---------- V3-4: -use_value_profile=0 still breaks 4-byte magic via CMP I2S, exact -runs=100, CLI UX ----------
cat >"$W/magic_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 4) {
    uint32_t v = 0;
    memcpy(&v, data, 4);
    if (v == 0xDEADBEEFu) abort();
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/magic_target.c" -o "$W/magic_fuzz"
mkdir -p "$W/v3_magic_art"
set +e
"$W/magic_fuzz" -use_value_profile=0 -seed=1 -runs=50000 -max_len=16 \
  -artifact_prefix="$W/v3_magic_art/" >/dev/null 2>"$W/v3_magic.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL V3-4 -use_value_profile=0 failed to break 4-byte magic via CMP I2S (rc=$rc)"; cat "$W/v3_magic.log"; exit 1; }

# Exact -runs=100 count on empty corpus & version/help/hints
"$W/simple_ok" -seed=7 -runs=100 -tf_summary="$W/v3_r100a.json" >/dev/null 2>"$W/v3_r100a.log"
"$W/simple_ok" -seed=7 -runs=100 -tf_summary="$W/v3_r100b.json" >/dev/null 2>"$W/v3_r100b.log"
python3 - "$W/v3_r100a.json" "$W/v3_r100b.json" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
b = json.load(open(sys.argv[2]))
assert a["execs"] == 100 and b["execs"] == 100, (a, b)
assert a["features"] == b["features"], f"ASLR non-determinism: {a} vs {b}"
PY
tf_ver=$(sed -n 's/^#define TF_FUZZER_VERSION "\([^"]*\)"/\1/p' "$ROOT/engine/tf_fuzzer.c" | head -n 1)
"$W/simple_ok" -version=1 2>&1 | grep -Fq "libtf_fuzzer $tf_ver" || { echo "FAIL V3-4 -version=1 (expected $tf_ver)"; exit 1; }
"$W/simple_ok" -h 2>&1 | grep -q 'TF_MAX_RESPAWNS' || { echo "FAIL V3-4 -h"; exit 1; }
set +e
"$W/simple_ok" -jobs=2 >/dev/null 2>"$W/v3_jobs.log"
rc=$?
set -e
[ "$rc" -eq 2 ] && grep -q -- '-fork=N' "$W/v3_jobs.log" || { echo "FAIL V3-4 -jobs hint"; cat "$W/v3_jobs.log"; exit 1; }

# ---------- V3-5: Strict dictionary validation & >1024 entries ----------
printf 'noquotes\n' >"$W/bad_dict1"
printf '"unterminated\n' >"$W/bad_dict2"
printf '"bad\\xZZ"\n' >"$W/bad_dict3"
: >"$W/bad_dict4"
python3 -c 'open("'"$W"'/bad_dict5", "wb").write(b"\"ok\"\x00trailing\n")'
for bd in "$W/bad_dict1" "$W/bad_dict2" "$W/bad_dict3" "$W/bad_dict4" "$W/bad_dict5"; do
  set +e
  "$W/simple_ok" -runs=1 -dict="$bd" >/dev/null 2>&1
  rc=$?
  set -e
  [ "$rc" -eq 2 ] || { echo "FAIL V3-5 malformed dict $bd accepted (rc=$rc)"; exit 1; }
done
python3 - "$W/big_dict" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    for i in range(1500):
        f.write(f'"TOK{i:04d}"\n')
    f.write('"Z9Q8W7E6"\n')
PY
cat >"$W/dict_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 8 && memcmp(data, "Z9Q8W7E6", 8) == 0) abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer "$W/dict_target.c" -o "$W/dict_fuzz"
mkdir -p "$W/v3_dict_art"
set +e
"$W/dict_fuzz" -dict="$W/big_dict" -seed=1 -runs=500000 -artifact_prefix="$W/v3_dict_art/" >/dev/null 2>"$W/v3_dict.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL V3-5 >1024 dict entry not found (rc=$rc)"; cat "$W/v3_dict.log"; exit 1; }
grep -q 'loaded 1501 dictionary entries' "$W/v3_dict.log" || { echo "FAIL V3-5 missing dict count"; cat "$W/v3_dict.log"; exit 1; }

# ---------- V3-6: abort() stack trace & LeakSanitizer per-input detection (Linux ASan+LSan) ----------
cat >"$W/abort_trace.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static __attribute__((noinline)) void trigger_bug_abort(void) { abort(); }
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data; (void)size;
  trigger_bug_abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address "$W/abort_trace.c" -o "$W/abort_trace"
mkdir -p "$W/v3_abort_art"
set +e
"$W/abort_trace" -runs=1 -artifact_prefix="$W/v3_abort_art/" >/dev/null 2>"$W/v3_abort.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL V3-6 abort trace rc=$rc"; exit 1; }
grep -qE '#0|LLVMFuzzerTestOneInput|trigger_bug_abort' "$W/v3_abort.log" || { echo "FAIL V3-6 missing abort stack trace"; cat "$W/v3_abort.log"; exit 1; }

if [ "$(uname -s)" = "Linux" ]; then
  cat >"$W/leak_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static void *(*volatile g_alloc)(size_t) = malloc;
static volatile uint8_t g_leak_val = 0;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 1 && data[0] == 'L') {
    uint8_t *p = (uint8_t *)g_alloc(64);
    if (p) {
      p[0] = data[0];
      g_leak_val ^= p[0];
    }
  }
  return 0;
}
EOF
  "$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address "$W/leak_target.c" -o "$W/leak_fuzz"
  mkdir -p "$W/v3_leak_art"
  set +e
  "$W/leak_fuzz" -seed=1 -runs=10000 -artifact_prefix="$W/v3_leak_art/" \
    -tf_summary="$W/v3_leak.json" >/dev/null 2>"$W/v3_leak.log"
  rc=$?
  set -e
  [ "$rc" -eq 77 ] || { echo "FAIL V3-6 Linux LSan leak detection: expected rc=77, got $rc"; cat "$W/v3_leak.log"; exit 1; }
  grep -q 'TF_FUZZER: leak (.*confirmed_on_rerun=1' "$W/v3_leak.log" || { echo "FAIL missing rerun confirmation"; cat "$W/v3_leak.log"; exit 1; }
  python3 - "$W/v3_leak.json" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "leak" and d["exit_code"] == 77, d
assert d["artifact_path"] and os.path.isfile(d["artifact_path"]), d
PY
  "$W/leak_fuzz" -detect_leaks=0 -seed=1 -runs=500 -tf_summary="$W/v3_noleak.json" >/dev/null 2>"$W/v3_noleak.log"
  python3 - "$W/v3_noleak.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0, d
PY

  # P1-1: Real excess==1 leak after >32 cache-growing seeds, followed by another benign cache seed,
  # must accurately isolate and save the leaking input (not the benign follower).
  cat >"$W/leak_after_cap.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static void *volatile cache[128];
static int n_cache;
static void *volatile sink;
__attribute__((noinline)) static void do_one_leak(void) {
  sink = malloc(100);
  sink = 0;
}
__attribute__((noinline)) static void scrub_stack_c(void) {
  volatile char buf[256];
  for (size_t i = 0; i < sizeof buf; ++i) buf[i] = 0;
}
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n && d[0] == 'C' && n_cache < 128) {
    cache[n_cache++] = malloc(8);
    scrub_stack_c();
  }
  if (n && d[0] == 'L') do_one_leak();
  return 0;
}
EOF
  "$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address "$W/leak_after_cap.c" -o "$W/leak_after_cap"
  mkdir -p "$W/cap_corp" "$W/cap_art"
  for idx in $(seq -w 1 35); do printf 'C%s' "$idx" >"$W/cap_corp/a_$idx"; done
  printf 'Lxxxx' >"$W/cap_corp/b_leak"
  printf 'C96' >"$W/cap_corp/c_benign_after1"
  printf 'C97' >"$W/cap_corp/c_benign_after2"
  printf 'C98' >"$W/cap_corp/c_benign_after3"
  printf 'C99' >"$W/cap_corp/c_benign_after4"
  set +e
  "$W/leak_after_cap" -runs=0 -print_final_stats=1 -artifact_prefix="$W/cap_art/" -tf_summary="$W/cap_summary.json" "$W/cap_corp" >/dev/null 2>"$W/cap.log"
  rc=$?
  set -e
  [ "$rc" -eq 77 ] || { echo "FAIL P1-1 leak after cap rc=$rc"; cat "$W/cap.log"; exit 1; }
  grep -q "TF_FUZZER: leak (execs=" "$W/cap.log" || { echo "FAIL P1-1 expected mid-run backoff detection"; cat "$W/cap.log"; exit 1; }
  grep -q "stat::number_of_executed_units:" "$W/cap.log" || { echo "FAIL P1-1 missing print_final_stats on leak exit"; cat "$W/cap.log"; exit 1; }
  python3 - "$W/cap_summary.json" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "leak" and d["exit_code"] == 77, d
p = d["artifact_path"]
assert p and os.path.isfile(p), d
assert open(p, "rb").read() == b"Lxxxx", open(p, "rb").read()
PY

  # Oversized (>64KiB) leaking input skipped during backoff must NOT misattribute leak to next benign seed.
  mkdir -p "$W/big_corp" "$W/big_art"
  for idx in $(seq -w 1 35); do printf 'C%s' "$idx" >"$W/big_corp/a_$idx"; done
  python3 -c "open('$W/big_corp/b_big_leak','wb').write(b'L' + b'x'*70000)"
  printf 'C98' >"$W/big_corp/c_benign_after1"
  printf 'C99' >"$W/big_corp/c_benign_after2"
  set +e
  "$W/leak_after_cap" -runs=0 -artifact_prefix="$W/big_art/" -tf_summary="$W/big_summary.json" "$W/big_corp" >/dev/null 2>"$W/big.log"
  rc=$?
  set -e
  [ "$rc" -eq 77 ] || { echo "FAIL oversized backoff leak rc=$rc"; cat "$W/big.log"; exit 1; }
  grep -q "could not be isolated" "$W/big.log" || { echo "FAIL oversized backoff missing isolation warning"; cat "$W/big.log"; exit 1; }
  grep -q "dropped=1" "$W/big.log" || { echo "FAIL oversized backoff missing dropped=1"; cat "$W/big.log"; exit 1; }
  python3 - "$W/big_summary.json" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "leak" and d["exit_code"] == 77, d
p = d.get("artifact_path", "")
assert not p or open(p, "rb").read() != b"C99", f"misattributed benign input: {p}"
PY

  # Fix Batch 8 (jansson P1-1): -minimize_crash=1 must minimize LSan leak inputs
  cat >"$W/leak_min.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static void *volatile g;
__attribute__((noinline)) static void do_leak_min(void) { g = malloc(77); g = 0; }
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 4 && memcmp(d, "LEAK", 4) == 0) do_leak_min();
  return 0;
}
EOF
  "$ROOT/bin/tf-cc" -std=c11 -O1 -g -fsanitize=fuzzer,address "$W/leak_min.c" -o "$W/leak_min"
  printf 'LEAKtrailing_padding' >"$W/leak_in"
  "$W/leak_min" -minimize_crash=1 -detect_leaks=1 -runs=200 -exact_artifact_path="$W/leak_out" "$W/leak_in" >/dev/null 2>"$W/leak_min.log"
  [ "$(cat "$W/leak_out")" = "LEAK" ] || { echo "FAIL leak minimize expected LEAK, got: $(cat "$W/leak_out")"; cat "$W/leak_min.log"; exit 1; }
  "$W/leak_min" -cleanse_crash=1 -detect_leaks=1 -runs=200 -exact_artifact_path="$W/leak_clean" "$W/leak_in" >/dev/null 2>"$W/leak_clean.log"
  [ "$(cat "$W/leak_clean")" = "LEAK                " ] || { echo "FAIL leak cleanse expected 'LEAK' + 16 spaces, got: '$(cat "$W/leak_clean")'"; cat "$W/leak_clean.log"; exit 1; }
fi

# File replay and compatibility hints
cat >"$W/repeat.c" <<'EOF'
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static unsigned calls;
  (void)data;
  (void)size;
  if (++calls == 3) abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/repeat.c" -o "$W/repeat"
printf x >"$W/unit"
"$W/repeat" "$W/unit" 2>"$W/once.log" || { echo "FAIL default replay"; cat "$W/once.log"; exit 1; }
rc=0
"$W/repeat" -runs=5 -artifact_prefix="$W/" "$W/unit" 2>"$W/repeat.log" || rc=$?
[ "$rc" -eq 77 ] || { echo "FAIL repeated replay rc=$rc"; cat "$W/repeat.log"; exit 1; }
for n in 0 5; do
  expected=$n
  if [ "$n" = 0 ]; then expected=1; fi
  "$W/simple_ok" -runs="$n" -print_final_stats=1 "$W/unit" 2>"$W/count.log" || { echo "FAIL replay runs=$n"; cat "$W/count.log"; exit 1; }
  grep -Fxq "stat::number_of_executed_units: $expected" "$W/count.log" || { echo "FAIL expected $expected units"; cat "$W/count.log"; exit 1; }
done
printf y >"$W/unit2"
"$W/simple_ok" -runs=3 -print_final_stats=1 "$W/unit" "$W/unit2" 2>"$W/multi.log" || { echo "FAIL multi-file replay"; cat "$W/multi.log"; exit 1; }
grep -Fxq 'stat::number_of_executed_units: 6' "$W/multi.log" || { echo "FAIL expected six units"; cat "$W/multi.log"; exit 1; }
"$W/merge_slow" -max_total_time=1 -runs=2 -print_final_stats=1 "$W/s1t_src/02_slow" "$W/unit" 2>"$W/early.log" || { echo "FAIL timed replay"; cat "$W/early.log"; exit 1; }
grep -Fxq 'TF_FUZZER: warning: replay stopped early due to -max_total_time' "$W/early.log" || { echo "FAIL missing deadline warning"; cat "$W/early.log"; exit 1; }
grep -Fxq 'stat::number_of_executed_units: 1' "$W/early.log" || { echo "FAIL deadline count"; cat "$W/early.log"; exit 1; }
[ "$(grep -c '^Executed ' "$W/early.log")" -eq 1 ] || { echo "FAIL deadline reporting"; cat "$W/early.log"; exit 1; }
for opt in len_control reduce_inputs verbosity entropic close_fd_mask; do
  "$W/simple_ok" "-$opt=1" -runs=0 "$W/unit" >/dev/null 2>"$W/opt.log" || { echo "FAIL harmless libFuzzer flag -$opt=1 should be accepted with warning"; cat "$W/opt.log"; exit 1; }
  grep -Fq "WARNING: ignoring libFuzzer compatibility option: -$opt=1" "$W/opt.log" || { echo "FAIL missing warning for -$opt=1"; cat "$W/opt.log"; exit 1; }
  rc=0
  "$W/simple_ok" -strict_flags=0 "-$opt=1" -strict_flags=1 -runs=0 "$W/unit" >/dev/null 2>"$W/opt_strict.log" || rc=$?
  [ "$rc" -eq 2 ] || { echo "FAIL strict_flags -$opt=1 expected rc=2 got $rc"; cat "$W/opt_strict.log"; exit 1; }
done

# Keep pointer comparisons live (explicit uintptr_t + data..data+size) across ASan and non-ASan builds.
cat >"$W/pointers.c" <<'EOF'
#include <stdint.h>
#include <stdlib.h>
static volatile uintptr_t vptr;
static volatile unsigned sink;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint8_t *p = malloc(65);
  vptr = (uintptr_t)p;
  if (vptr != 0 && vptr < (uintptr_t)(p + size)) sink += (size > 0 && data[0] == 42);
  uintptr_t dlo = (uintptr_t)data;
  uintptr_t dhi = (uintptr_t)(data + size);
  vptr = dlo;
  if (vptr < dhi) sink += (data[0] == 7);
  vptr = (uintptr_t)&p;
  if (vptr != 0 && size > 8) sink += (data[8] == 17);
  vptr = 0;
  free(p);
  return 0;
}
EOF
for mode in noasan asan; do
  if [ "$mode" = asan ]; then
    "$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer,address,undefined "$W/pointers.c" -o "$W/pointers_$mode"
  else
    "$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/pointers.c" -o "$W/pointers_$mode"
  fi
  for vp in 0 1; do
    for trial in a b; do
      dir="$W/vp-$mode-$vp-$trial"
      mkdir "$dir"
      "$W/pointers_$mode" -use_value_profile="$vp" -seed=42 -runs=2000 -max_len=64 "$dir" 2>"$dir.log" || { echo "FAIL pointers $mode vp=$vp"; cat "$dir.log"; exit 1; }
      grep -E '^DONE .*execs: 2000 ' "$dir.log" >"$dir.done" || { echo "FAIL pointers DONE $mode vp=$vp"; cat "$dir.log"; exit 1; }
      awk '{print $3, $5}' "$dir.done" >"$dir.stats"
      [ -n "$(/bin/ls -A "$dir")" ] || { echo "FAIL pointers empty corpus $mode vp=$vp"; cat "$dir.log"; exit 1; }
    done
    diff -r "$W/vp-$mode-$vp-a" "$W/vp-$mode-$vp-b" || { echo "FAIL pointers corpus mismatch $mode vp=$vp"; exit 1; }
    cmp "$W/vp-$mode-$vp-a.stats" "$W/vp-$mode-$vp-b.stats" || { echo "FAIL pointers stats mismatch $mode vp=$vp"; exit 1; }
  done
done

# Varied >=4GiB 64-bit integer comparisons must not starve dynamic secondary-mmap pointer filtering under ASLR.
cat >"$W/secondary_ptr.c" <<'EOF'
#include <stdint.h>
#include <stdlib.h>
static volatile uintptr_t vp;
static volatile uint64_t va, vb;
static volatile uint64_t sink;
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint64_t d0 = size ? data[0] : 0;
  for (uint64_t k = 1; k <= 300; ++k) {
    va = (UINT64_C(0x2123) << 32) | (k << 20) | (d0 << 4);
    vb = (UINT64_C(0x2123) << 32) | (k << 20) | 0x55u;
    if (va == vb) sink++;
  }
  uint8_t *p = malloc(300000);
  if (!p) return 0;
  vp = (uintptr_t)p;
  if (vp != 0 && vp < (uintptr_t)(p + size)) sink += (size && data[0] == 7);
  free(p);
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer,address,undefined "$W/secondary_ptr.c" -o "$W/secondary_ptr"
for trial in a b c; do
  dir="$W/secptr-$trial"
  mkdir "$dir"
  "$W/secondary_ptr" -use_value_profile=1 -seed=42 -runs=600 -max_len=32 "$dir" 2>"$dir.log" || { echo "FAIL secptr $trial"; cat "$dir.log"; exit 1; }
  grep -E '^DONE .*execs: 600 ' "$dir.log" | awk '{print $3, $5}' >"$dir.stats"
  [ -s "$dir.stats" ] || { echo "FAIL secptr stats $trial"; cat "$dir.log"; exit 1; }
done
cmp "$W/secptr-a.stats" "$W/secptr-b.stats" || { echo "FAIL secptr stats a vs b"; exit 1; }
cmp "$W/secptr-a.stats" "$W/secptr-c.stats" || { echo "FAIL secptr stats a vs c"; exit 1; }
diff -r "$W/secptr-a" "$W/secptr-b" || { echo "FAIL secptr corpus a vs b"; exit 1; }
diff -r "$W/secptr-a" "$W/secptr-c" || { echo "FAIL secptr corpus a vs c"; exit 1; }

# Non-pointer 32-bit/64-bit switch constants and 64-bit integer constants must NOT be filtered out, and errno must be preserved.
cat >"$W/nonptr_cmp.c" <<'EOF'
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 4) {
    uint32_t v32 = 0;
    memcpy(&v32, data, 4);
    errno = EAGAIN;
    volatile uint64_t neg1 = UINT64_C(0xffffffffffffffff);
    if (neg1 == (uint64_t)v32) return 0;
    if (errno != EAGAIN) _exit(88);
    switch (v32) {
      case 0x89504E47u:
        if (size >= 12) {
          uint64_t v64 = 0;
          memcpy(&v64, data + 4, 8);
          switch (v64) {
            case UINT64_C(0x123456789a):
              abort();
            case UINT64_C(0x1122334455):
            case UINT64_C(0x89504E47):
            case UINT64_C(0xCAFEBABE):
              return 0;
            default:
              break;
          }
        }
        break;
      case 0xCAFEBABEu:
        return 0;
      default:
        break;
    }
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer,address,undefined "$W/nonptr_cmp.c" -o "$W/nonptr_cmp"
mkdir -p "$W/nonptr_corp" "$W/nonptr_art"
printf '0123456789ab' >"$W/nonptr_corp/seed"
rc=0
"$W/nonptr_cmp" -seed=7 -runs=50000 -max_len=16 -artifact_prefix="$W/nonptr_art/" "$W/nonptr_corp" 2>"$W/nonptr.log" || rc=$?
[ "$rc" -eq 77 ] || { echo "FAIL nonptr 32-bit switch + 64-bit const filtered out (rc=$rc)"; cat "$W/nonptr.log"; exit 1; }

# Fix Batch 5: static archive harness link + CMake try_compile compatibility
cat >"$W/arc_harness.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  return (n > 0 && d[0] == 0x5a) ? 0 : 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer-no-link -c "$W/arc_harness.c" -o "$W/arc_harness.o"
ar rcs "$W/libarc_harness.a" "$W/arc_harness.o"
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/libarc_harness.a" -o "$W/arc_fuzz"
"$W/arc_fuzz" -runs=1 >/dev/null 2>&1 || { echo "FAIL static archive harness run"; exit 1; }
cat >"$W/try_compile.c" <<'EOF'
int main(void) { return 0; }
EOF
"$ROOT/bin/tf-cc" -O1 -g "$W/try_compile.c" -o "$W/try_compile_plain"
"$W/try_compile_plain" || { echo "FAIL plain try_compile"; exit 1; }
if [ "$(uname -s)" = "Linux" ]; then
  "$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/try_compile.c" -o "$W/try_compile"
  "$W/try_compile" || { echo "FAIL try_compile with -fsanitize=fuzzer"; exit 1; }
fi

# Fix Batch 5: recursive corpus loading + auto max_len expansion + symlink skip warning (runs=0 and merge=1)
mkdir -p "$W/nest_corp/sub/deep" "$W/nest_dest"
printf 'AAAA' >"$W/nest_corp/sub/deep/seed1"
python3 -c "open('$W/nest_corp/sub/seed2_big','wb').write(b'B'*6000)"
ln -s "$W/nest_corp/sub/deep/seed1" "$W/nest_corp/sym_seed"
"$W/arc_fuzz" -runs=0 "$W/nest_corp" >/dev/null 2>"$W/nest_run.log"
grep -q "max_len=6000" "$W/nest_run.log" || { echo "FAIL recursive max_len auto-expansion"; cat "$W/nest_run.log"; exit 1; }
grep -q "corp: 2 " "$W/nest_run.log" || { echo "FAIL recursive corpus load missed nested seeds"; cat "$W/nest_run.log"; exit 1; }
grep -q "WARNING: corpus .*skipped 1 symlink/non-regular/unreadable/too-deep/hidden entries" "$W/nest_run.log" || { echo "FAIL missing symlink skip warning in load"; cat "$W/nest_run.log"; exit 1; }
"$W/arc_fuzz" -merge=1 "$W/nest_dest" "$W/nest_corp" >/dev/null 2>"$W/nest_merge.log"
grep -q "WARNING: corpus .*skipped 1 symlink/non-regular/unreadable/too-deep/hidden entries" "$W/nest_merge.log" || { echo "FAIL missing symlink skip warning in merge"; cat "$W/nest_merge.log"; exit 1; }
[ "$(/bin/ls -A "$W/nest_dest" | wc -l | tr -d ' ')" -ge 1 ] || { echo "FAIL recursive merge missed nested seed"; cat "$W/nest_merge.log"; exit 1; }

# Fix Batch 5: minimize_crash re-exec happens BEFORE LLVMFuzzerInitialize (init runs exactly once, with symbolize=0)
cat >"$W/init_once.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc; (void)argv;
  const char *p = getenv("TF_INIT_LOG");
  const char *r = getenv("TF_NO_REEXEC_SYM");
  if (p) { FILE *f = fopen(p, "a"); if (f) { fprintf(f, "reexec=%s\n", r ? r : "0"); fclose(f); } }
  return 0;
}
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 2 && d[0] == 'X' && d[1] == 'Y') abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer,address "$W/init_once.c" -o "$W/init_once"
printf 'XYzzzzzz' >"$W/init_crash"
TF_INIT_LOG="$W/init_count.txt" "$W/init_once" -minimize_crash=1 -runs=50 -exact_artifact_path="$W/init_min" "$W/init_crash" >/dev/null 2>&1
[ "$(wc -l <"$W/init_count.txt" | tr -d ' ')" -eq 1 ] || { echo "FAIL LLVMFuzzerInitialize ran more than once"; cat "$W/init_count.txt"; exit 1; }
grep -q "reexec=1" "$W/init_count.txt" || { echo "FAIL minimize_crash did not reexec with symbolize=0"; cat "$W/init_count.txt"; exit 1; }
[ "$(wc -c <"$W/init_min" | tr -d ' ')" -eq 2 ] || { echo "FAIL init_once minimize size"; exit 1; }

# Fix Batch 6: -exact_artifact_path existing fallback emits warning, merge/replay INFO max_len accurate,
# and -fork does not emit false "all N loaded seed(s) produced 0 new coverage"
printf 'KEEP' >"$W/exist_exact"
mkdir -p "$W/fb_art"
set +e
"$W/init_once" -print_final_stats=1 -exact_artifact_path="$W/exist_exact" -artifact_prefix="$W/fb_art/" "$W/init_crash" >/dev/null 2>"$W/fb.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL exact_artifact_path fallback rc=$rc"; cat "$W/fb.log"; exit 1; }
[ "$(cat "$W/exist_exact")" = "KEEP" ] || { echo "FAIL exact_artifact_path overwrote existing file"; exit 1; }
grep -q "WARNING: -exact_artifact_path .* already exists; saved artifact to " "$W/fb.log" || { echo "FAIL missing fallback warning"; cat "$W/fb.log"; exit 1; }
grep -q "stat::number_of_executed_units: 1" "$W/fb.log" || { echo "FAIL missing print_final_stats on crash exit"; cat "$W/fb.log"; exit 1; }
grep -q "stat::average_exec_per_sec:" "$W/fb.log" || { echo "FAIL missing average_exec_per_sec on crash exit"; cat "$W/fb.log"; exit 1; }
grep -q "max_len=67108864" "$W/fb.log" || { echo "FAIL replay INFO max_len misleading"; cat "$W/fb.log"; exit 1; }
grep -q "max_len=67108864" "$W/nest_merge.log" || { echo "FAIL merge INFO max_len misleading"; cat "$W/nest_merge.log"; exit 1; }
"$W/arc_fuzz" -fork=2 -runs=20 "$W/nest_corp" >/dev/null 2>"$W/fork_nowarn.log"
! grep -q "produced 0 new coverage" "$W/fork_nowarn.log" || { echo "FAIL false 0-cov warning in -fork"; cat "$W/fork_nowarn.log"; exit 1; }

# Fix Batch 7: -runs=N counts total executions including initial seeds (matching libFuzzer)
mkdir -p "$W/runs_corp"
printf 'hello' >"$W/runs_corp/s1"
printf 'world' >"$W/runs_corp/s2"
"$W/arc_fuzz" -runs=10 -print_final_stats=1 "$W/runs_corp" >/dev/null 2>"$W/runs10.log"
grep -Eq "^stat::number_of_executed_units: 10$" "$W/runs10.log" || { echo "FAIL -runs=10 with 2 seeds did not total 10"; cat "$W/runs10.log"; exit 1; }
"$W/arc_fuzz" -runs=0 -print_final_stats=1 "$W/runs_corp" >/dev/null 2>"$W/runs0.log"
grep -Eq "^stat::number_of_executed_units: 2$" "$W/runs0.log" || { echo "FAIL -runs=0 with 2 seeds did not run 2"; cat "$W/runs0.log"; exit 1; }
"$W/arc_fuzz" -runs=1 -print_final_stats=1 "$W/runs_corp" >/dev/null 2>"$W/runs1.log"
grep -Eq "^stat::number_of_executed_units: 2$" "$W/runs1.log" || { echo "FAIL -runs=1 with 2 seeds did not run 2"; cat "$W/runs1.log"; exit 1; }

# Fix Batch 7: single-file replay without -artifact_prefix/-exact_artifact_path must not drop ./crash-* in CWD
mkdir -p "$W/clean_cwd" "$W/explicit_cwd"
set +e
(cd "$W/clean_cwd" && "$W/init_once" "$W/init_crash" >/dev/null 2>"$W/clean_replay.log")
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL clean CWD replay rc=$rc"; cat "$W/clean_replay.log"; exit 1; }
[ -z "$(/bin/ls -A "$W/clean_cwd")" ] || { echo "FAIL replay littered CWD with artifact"; /bin/ls -la "$W/clean_cwd"; exit 1; }
! grep -q "failed to save" "$W/clean_replay.log" || { echo "FAIL false save warning on clean replay"; cat "$W/clean_replay.log"; exit 1; }
set +e
(cd "$W/explicit_cwd" && "$W/init_once" -artifact_prefix=./ "$W/init_crash" >/dev/null 2>"$W/explicit_replay.log")
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL explicit prefix replay rc=$rc"; exit 1; }
[ -n "$(/bin/ls -A "$W/explicit_cwd")" ] || { echo "FAIL explicit -artifact_prefix=./ did not save artifact"; exit 1; }

# Fix Batch 9 (nghttp2 P1-2): -ignore_crashes=1 -runs=N must stop when total execs reach budget across respawns
cat >"$W/freq_crash.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static unsigned calls = 0;
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  (void)d; (void)n;
  if (++calls == 40) abort();
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/freq_crash.c" -o "$W/freq_crash"
mkdir -p "$W/fc_corp" "$W/fc_art"
printf 'a' >"$W/fc_corp/s1"
"$W/freq_crash" -fork=1 -ignore_crashes=1 -runs=150 -max_total_time=10 -artifact_prefix="$W/fc_art/" -tf_summary="$W/fc_sum.json" "$W/fc_corp" >/dev/null 2>"$W/fc.log"
python3 - "$W/fc_sum.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok" and d["exit_code"] == 0, d
assert d["crashes"] == 3, d
assert d["execs"] == 150, d
assert "average_exec_per_sec" in d and "new_units_added" in d, d
assert d["seed_str"] == str(d["seed"]), d
PY

# Fix Batch 10: adaptive value profile auto-enables after 1024 stalled runs + nondeterminism diagnostic
"$W/arc_fuzz" -seed=1 -runs=1200 "$W/runs_corp" >/dev/null 2>"$W/avp.log"
grep -q "adaptive value profile enabled after 1024 stalled runs" "$W/avp.log" || { echo "FAIL adaptive VP did not enable after stall"; cat "$W/avp.log"; exit 1; }
! grep -q "nondeterministic" "$W/avp.log" || { echo "FAIL false nondeterminism warning on deterministic target"; cat "$W/avp.log"; exit 1; }
"$W/arc_fuzz" -use_value_profile=0 -seed=1 -runs=1200 "$W/runs_corp" >/dev/null 2>"$W/avp_off.log"
! grep -q "adaptive value profile enabled" "$W/avp_off.log" || { echo "FAIL explicit -use_value_profile=0 triggered adaptive VP"; cat "$W/avp_off.log"; exit 1; }
cat >"$W/nondet.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
static unsigned flip = 0;
volatile int sink;
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  (void)d; (void)n;
  if (++flip == 2) sink++;
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/nondet.c" -o "$W/nondet"
mkdir -p "$W/nondet_corp"
printf 'x' >"$W/nondet_corp/s1"
"$W/nondet" -seed=42 -runs=120 "$W/nondet_corp" >/dev/null 2>"$W/nondet.log"
grep -q "nondeterministic" "$W/nondet.log" || { echo "FAIL missing nondeterminism warning"; cat "$W/nondet.log"; exit 1; }

# Fix Batch 11: reject empty path flags (-tf_summary=, -exact_artifact_path=, -dict=) with exit 2
for badflag in "-tf_summary=" "-exact_artifact_path=" "-dict="; do
  set +e
  "$W/arc_fuzz" "$badflag" -runs=1 "$W/runs_corp" >/dev/null 2>"$W/empty_flag.log"
  rc=$?
  set -e
  if [ "$rc" -ne 2 ]; then
    echo "FAIL empty flag '$badflag' should exit 2, got $rc"
    cat "$W/empty_flag.log"
    exit 1
  fi
done

# Fix Batch 11: exit-time LSan fallback candidate ring saves leak artifact 20/20 times
if [ "$(uname -s)" = "Linux" ]; then
  cat >"$W/leakonly.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static void *volatile sink;
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 4 && memcmp(d, "LEAK", 4) == 0) {
    sink = malloc(77);
    sink = NULL;
  }
  return 0;
}
EOF
  "$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer,address,undefined "$W/leakonly.c" -o "$W/leakonly"
  mkdir -p "$W/leakonly_corp"
  printf 'LEAKxxxx' >"$W/leakonly_corp/s"
  i=1
  while [ "$i" -le 20 ]; do
    rm -rf "$W/lk_art" "$W/lk_sum.json"
    mkdir -p "$W/lk_art"
    set +e
    "$W/leakonly" -runs=1 -artifact_prefix="$W/lk_art/" -tf_summary="$W/lk_sum.json" "$W/leakonly_corp" >/dev/null 2>"$W/lk.log"
    rc=$?
    set -e
    if [ "$rc" -ne 77 ]; then
      echo "FAIL leakonly iter $i expected rc=77 got $rc"
      cat "$W/lk.log"
      exit 1
    fi
    found_art=$(find "$W/lk_art" -maxdepth 1 -type f -name 'leak-*' | head -n 1)
    if [ -z "$found_art" ] || [ "$(cat "$found_art")" != "LEAKxxxx" ]; then
      echo "FAIL leakonly iter $i missing/wrong leak artifact (art='$found_art')"
      cat "$W/lk.log"
      cat "$W/lk_sum.json" 2>/dev/null || true
      exit 1
    fi
    i=$((i + 1))
  done
fi

# Fix Batch 11: P0-1 SIGPIPE saves artifact in -fork + SIGKILL reports signal in log & summary; P2-1 hidden dotfile warning
cat >"$W/sig_test.c" <<'EOF'
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 4 && memcmp(d, "PIPE", 4) == 0) {
    int p[2];
    if (pipe(p) == 0) {
      close(p[0]);
      ssize_t r = write(p[1], "x", 1);
      (void)r;
      close(p[1]);
    }
  } else if (n >= 4 && memcmp(d, "KILL", 4) == 0) {
    raise(SIGKILL);
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -g -fsanitize=fuzzer "$W/sig_test.c" -o "$W/sig_test"
mkdir -p "$W/pipe_corp" "$W/pipe_art" "$W/kill_corp" "$W/kill_art" "$W/dot_corp"
printf 'PIPEzzzz' >"$W/pipe_corp/s1"
printf 'KILLzzzz' >"$W/kill_corp/s1"
printf 'ok' >"$W/dot_corp/visible"
printf 'hid' >"$W/dot_corp/.hidden"

set +e
python3 -c 'import os, signal, sys; signal.signal(signal.SIGPIPE, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])' \
  "$W/sig_test" -fork=2 -max_total_time=4 -artifact_prefix="$W/pipe_art/" -tf_summary="$W/pipe_sum.json" "$W/pipe_corp" >/dev/null 2>"$W/pipe.log"
rc_pipe=$?
set -e
[ "$rc_pipe" -eq 77 ] || { echo "FAIL SIGPIPE fork expected rc=77 got $rc_pipe"; cat "$W/pipe.log"; exit 1; }
pipe_art=$(find "$W/pipe_art" -maxdepth 1 -type f -name 'crash-*' | head -n 1)
[ -n "$pipe_art" ] && [ "$(cat "$pipe_art")" = "PIPEzzzz" ] || { echo "FAIL SIGPIPE fork missing/wrong artifact"; cat "$W/pipe.log"; exit 1; }
python3 - "$W/pipe_sum.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash" and d["signal"] == 13, d
PY

# Verify SIGPIPE outside target (e.g. piped stderr closed by head -n 1) is NOT reported as a crash
mkdir -p "$W/head_corp"
printf 'ok' >"$W/head_corp/visible"
set +e
("$W/sig_test" -runs=10 -tf_summary="$W/head_sum.json" "$W/head_corp" 2>&1; echo $? >"$W/head_rc.txt") | head -n 1 >/dev/null
set -e
if [ -f "$W/head_sum.json" ]; then
  python3 - "$W/head_sum.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] != "crash", d
PY
fi

set +e
"$W/sig_test" -fork=2 -max_total_time=4 -artifact_prefix="$W/kill_art/" -tf_summary="$W/kill_sum.json" "$W/kill_corp" >/dev/null 2>"$W/kill.log"
rc_kill=$?
set -e
[ "$rc_kill" -eq 77 ] || { echo "FAIL SIGKILL fork expected rc=77 got $rc_kill"; cat "$W/kill.log"; exit 1; }
grep -q "terminated by signal 9" "$W/kill.log" || { echo "FAIL SIGKILL fork missing signal diagnostic"; cat "$W/kill.log"; exit 1; }
python3 - "$W/kill_sum.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "crash" and d["signal"] == 9, d
PY

"$W/sig_test" -runs=0 "$W/dot_corp" >/dev/null 2>"$W/dot.log"
grep -q "skipped 1 symlink/non-regular/unreadable/too-deep/hidden" "$W/dot.log" || { echo "FAIL missing hidden dotfile skip warning"; cat "$W/dot.log"; exit 1; }

# Fix Batch 11: lz4 P1-1 counters=0 warning + P2-3 merge new_units_added
cat >"$W/noinst.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }
EOF
"$ROOT/bin/tf-cc" -O1 -c "$W/noinst.c" -o "$W/noinst.o"
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/noinst.o" -o "$W/noinst"
"$W/noinst" -runs=1200 >/dev/null 2>"$W/noinst.log"
grep -q "WARNING: no coverage counters registered (counters=0)" "$W/noinst.log" || { echo "FAIL missing counters=0 warning"; cat "$W/noinst.log"; exit 1; }
! grep -q "adaptive value profile enabled" "$W/noinst.log" || { echo "FAIL adaptive VP enabled when counters=0"; cat "$W/noinst.log"; exit 1; }
mkdir -p "$W/m11_dst" "$W/m11_src"
printf 'abc' >"$W/m11_src/s1"
"$W/sig_test" -merge=1 -tf_summary="$W/m11.json" "$W/m11_dst" "$W/m11_src" >/dev/null 2>"$W/m11.log"
python3 - "$W/m11.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["new_units_added"] >= 1, d
PY

# Fix Batch 12: crash hex/base64 dump, SIGKILL shm artifact recovery, FORK-DONE artifact=, counters=0 strict + tf-cc link warn,
# TF_MAX_ARTIFACTS cap, coalesced compat-flag warn, corpus skip breakdown, REPLAY-OK & (replay), merge pre-banner check, INITED seeds/bytes
grep -q "crashing input (len=8): hex=0x50,0x49,0x50,0x45,0x7a,0x7a,0x7a,0x7a base64=UElQRXp6eno=" "$W/pipe.log" || { echo "FAIL missing crash hex/base64 dump"; cat "$W/pipe.log"; exit 1; }
grep -q "FORK-DONE .*artifact=" "$W/pipe.log" || { echo "FAIL FORK-DONE missing artifact="; cat "$W/pipe.log"; exit 1; }
kill_art=$(find "$W/kill_art" -maxdepth 1 -type f -name 'crash-*' | head -n 1)
[ -n "$kill_art" ] && [ "$(cat "$kill_art")" = "KILLzzzz" ] || { echo "FAIL SIGKILL fork did not recover input from shm"; cat "$W/kill.log"; exit 1; }
grep -q "FORK-DONE .*artifact=" "$W/kill.log" || { echo "FAIL SIGKILL FORK-DONE missing artifact="; cat "$W/kill.log"; exit 1; }

"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/noinst.o" -o "$W/noinst_warn" 2>"$W/noinst_link.log"
grep -q "could not detect SanitizerCoverage instrumentation" "$W/noinst_link.log" || { echo "FAIL tf-cc missing counters=0 link warning"; cat "$W/noinst_link.log"; exit 1; }
set +e
"$W/noinst" -strict_flags=1 -runs=1 >/dev/null 2>"$W/noinst_strict.log"
rc_ns=$?
set -e
[ "$rc_ns" -eq 2 ] || { echo "FAIL counters=0 -strict_flags=1 expected rc=2 got $rc_ns"; cat "$W/noinst_strict.log"; exit 1; }

mkdir -p "$W/cap_art_dir" "$W/cap_corp2"
printf 'a' >"$W/cap_corp2/s1"
TF_MAX_ARTIFACTS=2 "$W/freq_crash" -fork=1 -ignore_crashes=1 -runs=200 -max_total_time=10 -artifact_prefix="$W/cap_art_dir/" "$W/cap_corp2" >/dev/null 2>"$W/cap_art.log"
[ "$(find "$W/cap_art_dir" -maxdepth 1 -type f -name 'crash-*' | wc -l | tr -d ' ')" -le 2 ] || { echo "FAIL TF_MAX_ARTIFACTS=2 exceeded"; ls -la "$W/cap_art_dir"; exit 1; }

"$W/sig_test" -len_control=0 -entropic=1 -runs=0 "$W/dot_corp" >/dev/null 2>"$W/coal.log"
grep -q "WARNING: ignoring libFuzzer compatibility options (2): -len_control=0, -entropic=1" "$W/coal.log" || { echo "FAIL compat-flag warning not coalesced"; cat "$W/coal.log"; exit 1; }
grep -q "hidden=1, symlink=0, nonreg=0, unreadable=0, too_deep=0, e.g. '.hidden'" "$W/coal.log" || { echo "FAIL corpus skip breakdown missing"; cat "$W/coal.log"; exit 1; }
grep -q "INITED .*seeds=1, bytes=2" "$W/coal.log" || { echo "FAIL INITED missing seeds/bytes"; cat "$W/coal.log"; exit 1; }

"$W/sig_test" -runs=1 "$W/dot_corp/visible" >/dev/null 2>"$W/rep_ok.log"
grep -q "max_len=67108864 (replay)" "$W/rep_ok.log" || { echo "FAIL replay INFO missing (replay) tag"; cat "$W/rep_ok.log"; exit 1; }
grep -q "REPLAY-OK: executed 1 file(s), 1 run(s), no crashes" "$W/rep_ok.log" || { echo "FAIL missing REPLAY-OK line"; cat "$W/rep_ok.log"; exit 1; }

set +e
"$W/sig_test" -merge=1 "$W/dot_corp" >/dev/null 2>"$W/m_err.log"
rc_me=$?
set -e
[ "$rc_me" -eq 2 ] || { echo "FAIL merge missing-arg expected rc=2 got $rc_me"; exit 1; }
! grep -q "INFO: libtf_fuzzer" "$W/m_err.log" || { echo "FAIL merge arg error printed after INFO banner"; cat "$W/m_err.log"; exit 1; }

# P1-1: -fork=2 workers share discoveries via local-new corpus + -reload=1
cat >"$W/fork_share.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 2 && d[0] == 'F') {
    if (d[1] == 'Z') {
      __builtin_trap();
    }
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/fork_share.c" -o "$W/fork_share"
mkdir -p "$W/fork_share_corp" "$W/fork_share_art"
printf 'AA' >"$W/fork_share_corp/s0"
set +e
"$W/fork_share" -fork=2 -reload=1 -max_len=4 -max_total_time=10 -artifact_prefix="$W/fork_share_art/" "$W/fork_share_corp" >/dev/null 2>"$W/fork_share.log"
rc_fs=$?
set -e
[ "$rc_fs" -eq 77 ] || { echo "FAIL P1-1 fork_share expected rc=77 got $rc_fs"; cat "$W/fork_share.log"; exit 1; }

# P1-2: -malloc_limit_mb detects untouched large malloc (defaults to rss_limit_mb)
cat >"$W/malloc_lim.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
static void *volatile g_sink;
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  (void)d; (void)n;
  void *p = malloc((size_t)64u * 1024u * 1024u);
  g_sink = p;
  free(p);
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer,address "$W/malloc_lim.c" -o "$W/malloc_lim"
mkdir -p "$W/mlim_art" "$W/mlim_corp"
printf 'x' >"$W/mlim_corp/s0"
set +e
"$W/malloc_lim" -rss_limit_mb=32 -runs=1 -artifact_prefix="$W/mlim_art/" -tf_summary="$W/mlim1.json" "$W/mlim_corp" >/dev/null 2>"$W/mlim1.log"
rc_ml1=$?
set -e
[ "$rc_ml1" -eq 77 ] || { echo "FAIL P1-2 malloc_limit default expected rc=77 got $rc_ml1"; cat "$W/mlim1.log"; exit 1; }
grep -q "TF_FUZZER: oom (malloc_bytes=" "$W/mlim1.log" || { echo "FAIL P1-2 missing malloc oom log"; cat "$W/mlim1.log"; exit 1; }
"$W/malloc_lim" -rss_limit_mb=32 -malloc_limit_mb=128 -runs=1 -tf_summary="$W/mlim2.json" "$W/mlim_corp" >/dev/null 2>"$W/mlim2.log"
"$W/malloc_lim" -rss_limit_mb=32 -malloc_limit_mb=0 -runs=1 -tf_summary="$W/mlim3.json" "$W/mlim_corp" >/dev/null 2>"$W/mlim3.log"

# P2-2: minimize reproduces exit(0) and malloc_limit_mb OOM
cat >"$W/min_exit0.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 2 && d[0] == 'E' && d[1] == 'X') exit(0);
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/min_exit0.c" -o "$W/min_exit0"
printf 'EXzzzzzz' >"$W/ex0.in"
"$W/min_exit0" -minimize_crash=1 -runs=50 -exact_artifact_path="$W/ex0.min" "$W/ex0.in" >/dev/null 2>"$W/ex0_min.log"
[ -f "$W/ex0.min" ] && [ "$(wc -c <"$W/ex0.min" | tr -d ' ')" -eq 2 ] || { echo "FAIL P2-2 minimize exit(0)"; cat "$W/ex0_min.log"; exit 1; }

printf 'ABCD' >"$W/mlim.in"
"$W/malloc_lim" -minimize_crash=1 -rss_limit_mb=32 -runs=20 -exact_artifact_path="$W/mlim.min" "$W/mlim.in" >/dev/null 2>"$W/mlim_min.log"
[ -f "$W/mlim.min" ] && [ "$(wc -c <"$W/mlim.min" | tr -d ' ')" -eq 0 ] || { echo "FAIL P2-2 minimize oom"; cat "$W/mlim_min.log"; exit 1; }

# P2-3: timed-out merge reports MERGE-INCOMPLETE and incomplete summary
mkdir -p "$W/m_inc_dst" "$W/m_inc_src"
printf 'F' >"$W/m_inc_src/01_s"
printf 'S1' >"$W/m_inc_src/02_s"
printf 'S2' >"$W/m_inc_src/03_s"
printf 'S3' >"$W/m_inc_src/04_s"
"$W/merge_slow" -merge=1 -max_total_time=1 -tf_summary="$W/m_inc.json" "$W/m_inc_dst" "$W/m_inc_src" >/dev/null 2>"$W/m_inc.log"
grep -q "MERGE-INCOMPLETE: unprocessed=" "$W/m_inc.log" || { echo "FAIL P2-3 missing MERGE-INCOMPLETE"; cat "$W/m_inc.log"; exit 1; }
python3 - "$W/m_inc.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "incomplete", d
assert d["merge_complete"] is False, d
assert d["merge_unprocessed"] > 0, d
PY

# P2-5: fork workers exit when supervisor is SIGKILLed
mkdir -p "$W/orphan_corp"
printf 'x' >"$W/orphan_corp/s0"
"$W/simple_ok" -fork=2 -max_total_time=30 "$W/orphan_corp" >/dev/null 2>"$W/orphan.log" &
sup_pid=$!
sleep 0.4
children=$(pgrep -P "$sup_pid" || true)
kill -9 "$sup_pid" 2>/dev/null || true
wait "$sup_pid" 2>/dev/null || true
sleep 1.2
for cpid in $children; do
  if kill -0 "$cpid" 2>/dev/null; then
    kill -9 "$cpid" 2>/dev/null || true
    echo "FAIL P2-5 orphan fork worker $cpid still alive after supervisor SIGKILL"
    exit 1
  fi
done

# P2-6: fork worker calling _exit(2) recovers input and continues under -ignore_crashes=1
cat >"$W/exit2_fork.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 1 && d[0] == 'Q') _exit(2);
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/exit2_fork.c" -o "$W/exit2_fork"
mkdir -p "$W/ex2_corp" "$W/ex2_art"
printf 'Q123' >"$W/ex2_corp/s0"
set +e
"$W/exit2_fork" -fork=1 -runs=5 -artifact_prefix="$W/ex2_art/" -tf_summary="$W/ex2.json" "$W/ex2_corp" >/dev/null 2>"$W/ex2.log"
rc_ex2=$?
set -e
[ "$rc_ex2" -eq 77 ] || { echo "FAIL P2-6 _exit(2) in fork expected rc=77 got $rc_ex2"; cat "$W/ex2.log"; exit 1; }
ex2_art=$(find "$W/ex2_art" -maxdepth 1 -type f -name 'crash-*' | head -n 1)
[ -n "$ex2_art" ] && [ "$(cat "$ex2_art")" = "Q123" ] || { echo "FAIL P2-6 _exit(2) artifact not recovered"; cat "$W/ex2.log"; exit 1; }

# P2-7: custom mutator infinite loop interrupted by SIGINT exits 130
cat >"$W/hang_mut.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
static volatile uint64_t g_mspin;
size_t LLVMFuzzerCustomMutator(uint8_t *d, size_t n, size_t max_n, unsigned int seed) {
  (void)d; (void)n; (void)max_n; (void)seed;
  for (;;) g_mspin++;
  return n;
}
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { (void)d; (void)n; return 0; }
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/hang_mut.c" -o "$W/hang_mut"
mkdir -p "$W/hmut_corp"
printf 'a' >"$W/hmut_corp/s0"
"$W/hang_mut" -runs=10 "$W/hmut_corp" >/dev/null 2>"$W/hmut.log" &
hmut_pid=$!
sleep 0.3
kill -INT "$hmut_pid" 2>/dev/null || true
set +e
wait "$hmut_pid"
rc_hmut=$?
set -e
[ "$rc_hmut" -eq 130 ] || { echo "FAIL P2-7 custom mutator SIGINT expected 130 got $rc_hmut"; cat "$W/hmut.log"; exit 1; }

# P2-11: read-only output corpus dir emits warning and counts corpus_save_errors
mkdir -p "$W/ro_corp"
printf 'a' >"$W/ro_corp/s0"
chmod 555 "$W/ro_corp"
"$W/fork_share" -runs=100 -tf_summary="$W/ro_corp.json" "$W/ro_corp" >/dev/null 2>"$W/ro_corp.log" || true
chmod 755 "$W/ro_corp"
grep -q "output corpus directory .* is not writable" "$W/ro_corp.log" || { echo "FAIL P2-11 missing ro corpus warning"; cat "$W/ro_corp.log"; exit 1; }

# P2-12 & P3-12: tf-cc @rspfile rewrites -fsanitize=fuzzer and symlink invocation resolves ROOT
printf -- '-fsanitize=fuzzer\n' >"$W/flags.rsp"
ln -s "$ROOT/bin/tf-cc" "$W/tf-cc-link"
"$W/tf-cc-link" -O1 "@$W/flags.rsp" "$W/fork_share.c" -o "$W/rsp_bin"
nm -P "$W/rsp_bin" | grep -Eq '^_?__tf_fuzzer_engine_present[[:space:]]+[Tt]([[:space:]]|$)' || { echo "FAIL P2-12 @rspfile did not link libtf_fuzzer"; exit 1; }

# P3-4: dictionary allows spaces around '=' and skips >128B entry with warning
python3 - "$W/spaced.dict" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    f.write('kw = "HELLO"\n')
    f.write('big = "' + 'A' * 140 + '"\n')
PY
"$W/simple_ok" -dict="$W/spaced.dict" -runs=1 "$W/dot_corp" >/dev/null 2>"$W/spaced_dict.log"
grep -q "skipping entry exceeding 128 bytes" "$W/spaced_dict.log" || { echo "FAIL P3-4 missing oversize dict warning"; cat "$W/spaced_dict.log"; exit 1; }

# P3-5: -seed=0 selects a non-zero random seed
"$W/simple_ok" -seed=0 -runs=1 -tf_summary="$W/seed0.json" "$W/dot_corp" >/dev/null 2>"$W/seed0.log"
python3 - "$W/seed0.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["seed"] != 0, d
PY

# P3-6: -create_missing_dirs=1 creates missing corpus directory
"$W/simple_ok" -create_missing_dirs=1 -runs=1 "$W/auto_created/sub" >/dev/null 2>"$W/cmdir.log"
[ -d "$W/auto_created/sub" ] || { echo "FAIL P3-6 -create_missing_dirs=1 did not create dir"; cat "$W/cmdir.log"; exit 1; }

# P3-9: merge sanitizes newline in crashing input filename
mkdir -p "$W/nl_dst" "$W/nl_src"
python3 - "$W/nl_src" <<'PY'
import os, sys
p = os.path.join(sys.argv[1], "bad\nINJECTED")
with open(p, "wb") as f:
    f.write(b"EX")
PY
"$W/min_exit0" -merge=1 "$W/nl_dst" "$W/nl_src" >/dev/null 2>"$W/nl_merge.log"
! grep -Fxq "INJECTED" "$W/nl_merge.log" || { echo "FAIL P3-9 unsanitized newline in merge log"; cat "$W/nl_merge.log"; exit 1; }
grep -q "bad?INJECTED" "$W/nl_merge.log" || { echo "FAIL P3-9 sanitized filename missing"; cat "$W/nl_merge.log"; exit 1; }

# Astra-R1 P0-1 & P1-8: space in TMPDIR + quoted "-fsanitize=fuzzer" in @rspfile
mkdir -p "$W/space tmp"
printf 'KEEP' >"$W/space"
printf '"-fsanitize=fuzzer"\n' >"$W/quoted.rsp"
TMPDIR="$W/space tmp" "$ROOT/bin/tf-cc" -O1 "@$W/quoted.rsp" "$W/fork_share.c" -o "$W/qrsp_bin"
[ -f "$W/space" ] && [ "$(cat "$W/space")" = "KEEP" ] || { echo "FAIL P0-1 TMPDIR with space deleted unrelated file"; exit 1; }
nm -P "$W/qrsp_bin" | grep -Eq '^_?__tf_fuzzer_engine_present[[:space:]]+[Tt]([[:space:]]|$)' || { echo "FAIL P1-8 quoted rsp did not link libtf_fuzzer"; exit 1; }

# Astra-R1 P0-2: -reload skips FIFO without hanging
mkdir -p "$W/fifo_corp"
printf 'a' >"$W/fifo_corp/s0"
mkfifo "$W/fifo_corp/p0"
"$W/simple_ok" -reload=1 -max_total_time=2 -runs=1000000 "$W/fifo_corp" >/dev/null 2>"$W/fifo_rl.log"

# Astra-R1 P0-3: minimize enforces parent-side per-input timeout even when SIGALRM is blocked
cat >"$W/blk_alrm.c" <<'EOF'
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 1 && d[0] == 'H') {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    sigprocmask(SIG_BLOCK, &s, NULL);
    for (;;) sleep(1);
  }
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/blk_alrm.c" -o "$W/blk_alrm"
printf 'H123' >"$W/blk.in"
"$W/blk_alrm" -minimize_crash=1 -timeout=1 -runs=5 -exact_artifact_path="$W/blk.min" "$W/blk.in" >/dev/null 2>"$W/blk_min.log"
[ -f "$W/blk.min" ] || { echo "FAIL P0-3 minimize with SIGALRM blocked did not finish"; cat "$W/blk_min.log"; exit 1; }

# Astra-R1 P1-2: >64KiB input calling _exit(2) in -fork=1 is crash (77), not config error (2)
mkdir -p "$W/big_ex2_corp" "$W/big_ex2_art"
python3 - "$W/big_ex2_corp/big" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"Q" + b"A" * 66000)
PY
set +e
"$W/exit2_fork" -fork=1 -runs=5 -artifact_prefix="$W/big_ex2_art/" "$W/big_ex2_corp" >/dev/null 2>"$W/big_ex2.log"
rc_bex2=$?
set -e
[ "$rc_bex2" -eq 77 ] || { echo "FAIL P1-2 >64KiB _exit(2) expected rc=77 got $rc_bex2"; cat "$W/big_ex2.log"; exit 1; }

# P2-4 / P3-2 / P3-3: execute all 62 rows of test/fuzzer_reliability.tsv with strict assertions & seed.tsv inclusion check
cat >"$W/pict_target.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static volatile int g_sink;
__attribute__((noinline)) static int stack_boom(int d) {
  volatile char pad[4096];
  pad[0] = (char)d;
  return d > 0 ? stack_boom(d + 1) + pad[0] : 0;
}
static void trigger_kind(const char *k) {
  if (!k || !k[0]) return;
  if (strcmp(k, "crash_null") == 0) { *(volatile int *)0 = 1; }
  if (strcmp(k, "crash_stack_overflow") == 0) { g_sink = stack_boom(1); }
  if (strcmp(k, "hang") == 0) { sleep(5); }
  if (strcmp(k, "oom_spike") == 0) {
    size_t sz = (size_t)64u * 1024u * 1024u;
    uint8_t *p = (uint8_t *)malloc(sz);
    if (p) {
      for (size_t i = 0; i < sz; i += 4096u) {
        p[i] = (uint8_t)((i >> 12) ^ 0xA5u);
      }
      g_sink = p[0] ^ p[sz - 4096u];
    }
  }
}
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  const char *env_kind = getenv("TF_PICT_KIND");
  if (env_kind && env_kind[0]) {
    trigger_kind(env_kind);
    return 0;
  }
  if (n == 0) return 0;
  if (d[0] == 'N') trigger_kind("crash_null");
  if (d[0] == 'S') trigger_kind("crash_stack_overflow");
  if (d[0] == 'H') trigger_kind("hang");
  if (d[0] == 'O') trigger_kind("oom_spike");
  if (n > 4096) g_sink += (int)d[n - 1];
  return 0;
}
EOF
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer "$W/pict_target.c" -o "$W/pict_none"
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer,address "$W/pict_target.c" -o "$W/pict_asan"
"$ROOT/bin/tf-cc" -O1 -fsanitize=fuzzer,undefined -fno-sanitize-recover=all "$W/pict_target.c" -o "$W/pict_ubsan"
python3 - "$ROOT/test/fuzzer_reliability.tsv" "$ROOT/test/fuzzer_reliability.seed.tsv" "$W" <<'PY'
import csv, json, os, subprocess, sys, tempfile
tsv_path, seed_path, work = sys.argv[1], sys.argv[2], sys.argv[3]
bins = {
    "none": os.path.join(work, "pict_none"),
    "asan": os.path.join(work, "pict_asan"),
    "ubsan": os.path.join(work, "pict_ubsan"),
}
inputs = {
    "normal": b"ok1234",
    "over_max_len": b"A" * 5000,
    "crash_null": b"N",
    "crash_stack_overflow": b"S",
    "hang": b"H",
    "oom_spike": b"O",
}
COLS = ("Mode", "Sanitizer", "InputKind", "MaxLenFlag", "CorpusArg")
VALID = {
    "Mode": {"replay", "merge", "fork_ignore", "fuzz"},
    "Sanitizer": {"none", "asan", "ubsan"},
    "InputKind": {"normal", "over_max_len", "crash_null", "crash_stack_overflow", "hang", "oom_spike"},
    "MaxLenFlag": {"default", "explicit_small"},
    "CorpusArg": {"no_dir", "with_dir"},
}
with open(tsv_path, "r", encoding="utf-8", newline="") as f:
    reader = csv.DictReader(f, delimiter="\t")
    assert tuple(reader.fieldnames or ()) == COLS, f"unexpected columns: {reader.fieldnames}"
    rows = list(reader)
assert len(rows) >= 60, f"expected >= 60 PICT rows, got {len(rows)}"
with open(seed_path, "r", encoding="utf-8", newline="") as f:
    seed_rows = list(csv.DictReader(f, delimiter="\t"))
row_tuples = {tuple(r[c].strip() for c in COLS) for r in rows}
for sr in seed_rows:
    st = tuple(sr[c].strip() for c in COLS)
    assert st in row_tuples, f"required seed row missing from fuzzer_reliability.tsv: {st}"

expected_status = {
    "crash_null": "crash",
    "crash_stack_overflow": "crash",
    "hang": "timeout",
    "oom_spike": "oom",
}
for idx, row in enumerate(rows, start=1):
    for col, allowed in VALID.items():
        assert row[col].strip() in allowed, (idx, col, row[col])
    mode = row["Mode"].strip()
    san = row["Sanitizer"].strip()
    kind = row["InputKind"].strip()
    ml = row["MaxLenFlag"].strip()
    carg = row["CorpusArg"].strip()
    is_crash = kind in expected_status
    with tempfile.TemporaryDirectory(dir=work, prefix=f"p{idx}_") as td:
        art = os.path.join(td, "art")
        os.mkdir(art)
        sjson = os.path.join(td, "summary.json")
        inp = os.path.join(td, "in0")
        with open(inp, "wb") as fp:
            fp.write(inputs[kind])
        env = os.environ.copy()
        if carg == "no_dir" and mode in ("fork_ignore", "fuzz"):
            env["TF_PICT_KIND"] = kind
        else:
            env.pop("TF_PICT_KIND", None)
        rss_arg = "-rss_limit_mb=32" if kind == "oom_spike" else "-rss_limit_mb=512"
        cmd = [bins[san], f"-artifact_prefix={art}/", f"-tf_summary={sjson}", "-timeout=1", rss_arg]
        if ml == "explicit_small":
            cmd.append("-max_len=16")
        if mode == "replay":
            cmd.extend(["-runs=1", inp])
            p = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            sd = json.load(open(sjson))
            if not is_crash:
                assert p.returncode == 0 and sd["status"] == "ok", (idx, row, p.returncode, sd)
            else:
                assert p.returncode == 77 and sd["status"] == expected_status[kind], (idx, row, p.returncode, sd)
        elif mode == "merge":
            dst = os.path.join(td, "dst")
            src = os.path.join(td, "src")
            os.mkdir(dst); os.mkdir(src)
            with open(os.path.join(src, "s0"), "wb") as fp:
                fp.write(inputs[kind])
            cmd.extend(["-merge=1", "-max_total_time=3", dst, src])
            p = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            sd = json.load(open(sjson))
            assert p.returncode == 0 and sd["status"] == "ok", (idx, row, p.returncode, sd)
            if is_crash:
                assert len(os.listdir(dst)) == 0, (idx, row, os.listdir(dst))
        elif mode == "fork_ignore":
            cmd.extend(["-fork=1", "-ignore_crashes=1", "-runs=1", "-max_total_time=3"])
            if carg == "with_dir":
                cd = os.path.join(td, "corp")
                os.mkdir(cd)
                with open(os.path.join(cd, "s0"), "wb") as fp:
                    fp.write(inputs[kind])
                cmd.append(cd)
            p = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            sd = json.load(open(sjson))
            if not is_crash:
                assert p.returncode == 0 and sd["crashes"] == 0, (idx, row, p.returncode, sd)
            else:
                assert p.returncode == 0 and sd["crashes"] >= 1, (idx, row, p.returncode, sd)
        elif mode == "fuzz":
            cmd.extend(["-runs=1", "-max_total_time=3"])
            if carg == "with_dir":
                cd = os.path.join(td, "corp")
                os.mkdir(cd)
                with open(os.path.join(cd, "s0"), "wb") as fp:
                    fp.write(inputs[kind])
                cmd.append(cd)
            p = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            sd = json.load(open(sjson))
            if not is_crash:
                assert p.returncode == 0 and sd["status"] == "ok", (idx, row, p.returncode, sd)
            else:
                assert p.returncode == 77 and sd["status"] == expected_status[kind], (idx, row, p.returncode, sd)
PY

# Astra-R4 P2-2: consecutive @a.rsp @b.rsp where a.rsp ends with -I
printf -- '-I\n' >"$W/a_inc.rsp"
printf -- '"%s"\n-fsanitize=fuzzer\n' "$W" >"$W/b_inc.rsp"
"$ROOT/bin/tf-cc" -O1 "@$W/a_inc.rsp" "@$W/b_inc.rsp" "$W/fork_share.c" -o "$W/ab_rsp_bin"
nm -P "$W/ab_rsp_bin" | grep -Eq '^_?__tf_fuzzer_engine_present[[:space:]]+[Tt]([[:space:]]|$)' || { echo "FAIL P2-2 consecutive rsp did not link libtf_fuzzer"; exit 1; }

# Astra-R3 P1-2: -fork=1 -ignore_crashes=1 -runs=3 resumes at 03_bad without re-running 01_good
mkdir -p "$W/r3_corp" "$W/r3_art"
printf 'good' >"$W/r3_corp/01_good"
printf 'Qbad1' >"$W/r3_corp/02_bad"
printf 'Qbad2' >"$W/r3_corp/03_bad"
"$W/exit2_fork" -fork=1 -ignore_crashes=1 -runs=3 -artifact_prefix="$W/r3_art/" -tf_summary="$W/r3.json" "$W/r3_corp" >/dev/null 2>"$W/r3.log"
python3 - "$W/r3.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["crashes"] == 2, d
assert d["execs"] == 3, d
PY

# Astra-R2 P2-7: @rspfile with -Xlinker -S must NOT be misclassified as compile_only
printf -- '-fsanitize=fuzzer\n-Xlinker\n-S\n' >"$W/xlinker.rsp"
if [ "$(uname -s)" = "Darwin" ]; then
  # macOS ld supports -S (strip debug symbols)
  "$ROOT/bin/tf-cc" -O1 "@$W/xlinker.rsp" "$W/fork_share.c" -o "$W/xlinker_bin"
  nm -P "$W/xlinker_bin" | grep -Eq '^_?__tf_fuzzer_engine_present[[:space:]]+[Tt]([[:space:]]|$)' || { echo "FAIL P2-7 -Xlinker -S in rsp broke linking"; exit 1; }
fi

echo "test_fuzzer_reliability.sh: ALL OK"
