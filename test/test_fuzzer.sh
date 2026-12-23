#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-fuzzer.XXXXXX")
trap 'rm -rf "$W"' EXIT

CC=${CC:-/usr/bin/clang}
CFLAGS="-std=c11 -O1 -g -pthread -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all"

# 1. Build libtf_fuzzer object and link against -fsanitize=fuzzer-no-link targets
$CC $CFLAGS -I"$ROOT/engine" -c "$ROOT/engine/tf_fuzzer.c" -o "$W/tf_fuzzer.o"
$CC $CFLAGS -fsanitize=fuzzer-no-link -c "$ROOT/test/fuzzer_target.c" -o "$W/target.o"
$CC $CFLAGS "$W/tf_fuzzer.o" "$W/target.o" -o "$W/fuzz_target"

$CC $CFLAGS -fsanitize=fuzzer-no-link -c "$ROOT/test/fuzzer_custom_target.c" -o "$W/custom_target.o"
$CC $CFLAGS "$W/tf_fuzzer.o" "$W/custom_target.o" -o "$W/fuzz_custom"

# Helper to check JSON summary fields via python3
check_summary() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
path, expect_status, expect_rc = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(path, "r", encoding="utf-8") as f:
    d = json.load(f)
assert d["status"] == expect_status, f"status {d['status']} != {expect_status}"
assert d["exit_code"] == expect_rc, f"exit_code {d['exit_code']} != {expect_rc}"
assert isinstance(d["elapsed_ns"], int) and d["elapsed_ns"] >= 0
assert isinstance(d["init_ns"], int) and d["init_ns"] >= 0
if expect_status in ("crash", "timeout"):
    assert d["artifact_path"], "missing artifact_path on crash/timeout"
PY
}

# 2. Run all PICT rows from test/fuzzer.tsv
idx=0
grep -v '^Mode' "$ROOT/test/fuzzer.tsv" | while read -r mode target corpus flag; do
  idx=$((idx + 1))
  case_dir="$W/case_$idx"
  mkdir -p "$case_dir/corpus" "$case_dir/art"
  summary="$case_dir/summary.json"
  seed_file="$case_dir/corpus/seed0"
  seed_sha=""
  if [ "$corpus" = "seeded" ]; then
    printf 'hello\n' >"$seed_file"
    seed_sha=$(shasum -a 256 "$seed_file" | awk '{print $1}')
  fi

  extra_flags=""
  check_ascii=0
  case "$flag" in
    valid) ;;
    unknown) extra_flags="-definitely_unknown_flag=1" ;;
    only_ascii) extra_flags="-only_ascii=1"; check_ascii=1 ;;
  esac

  runs_flag="-runs=100000"
  if [ "$mode" = "seed_only" ]; then
    runs_flag="-runs=0"
  fi

  target_arg="$case_dir/corpus"
  if [ "$mode" = "replay" ]; then
    target_arg="$seed_file"
    runs_flag=""
  fi

  set +e
  # shellcheck disable=SC2086
  TF_TEST_MODE="$target" TF_CHECK_ASCII="$check_ascii" "$W/fuzz_target" \
    -seed=42 -max_len=64 -artifact_prefix="$case_dir/art/" -tf_summary="$summary" \
    $runs_flag $extra_flags "$target_arg" >/dev/null 2>"$case_dir/stderr.log"
  rc=$?
  set -e

  # Verify original seed is completely untouched
  if [ "$corpus" = "seeded" ]; then
    after_sha=$(shasum -a 256 "$seed_file" | awk '{print $1}')
    [ "$seed_sha" = "$after_sha" ] || { echo "FAIL case $idx: seed modified"; exit 1; }
  fi

  if [ "$flag" = "unknown" ]; then
    [ "$rc" -eq 2 ] || { echo "FAIL case $idx: expected rc=2, got $rc"; exit 1; }
    check_summary "$summary" "error" 2
    continue
  fi

  case "$mode:$target" in
    *:crash_now)
      [ "$rc" -eq 77 ] || { echo "FAIL case $idx ($mode/$target): expected rc=77, got $rc"; exit 1; }
      check_summary "$summary" "crash" 77
      ;;
    fuzz:crash_cov)
      [ "$rc" -eq 77 ] || { echo "FAIL case $idx ($mode/$target/$flag): expected rc=77, got $rc"; cat "$case_dir/stderr.log"; exit 1; }
      check_summary "$summary" "crash" 77
      ;;
    *)
      [ "$rc" -eq 0 ] || { echo "FAIL case $idx ($mode/$target): expected rc=0, got $rc"; cat "$case_dir/stderr.log"; exit 1; }
      check_summary "$summary" "ok" 0
      ;;
  esac
done

# 3. Verify timeout detection and artifact preservation
mkdir -p "$W/to_art"
set +e
TF_TEST_MODE=timeout "$W/fuzz_target" -seed=1 -timeout=1 -runs=5 \
  -artifact_prefix="$W/to_art/" -tf_summary="$W/to_summary.json" >/dev/null 2>"$W/to.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL timeout: expected rc=77, got $rc"; exit 1; }
check_summary "$W/to_summary.json" "timeout" 77

# 4. Verify exact_artifact_path never overwrites an existing file
printf 'keepme' >"$W/existing_art"
set +e
TF_TEST_MODE=crash_now "$W/fuzz_target" -seed=1 -runs=1 \
  -artifact_prefix="$W/" -exact_artifact_path="$W/existing_art" -tf_summary="$W/ex_summary.json" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL exact_artifact_path: expected rc=77, got $rc"; exit 1; }
[ "$(cat "$W/existing_art")" = "keepme" ] || { echo "FAIL: existing artifact overwritten"; exit 1; }

# 5. Verify custom mutator + LLVMFuzzerMutate drop-in compatibility
mkdir -p "$W/custom_art"
set +e
"$W/fuzz_custom" -seed=7 -runs=100 -artifact_prefix="$W/custom_art/" \
  -tf_summary="$W/custom_summary.json" >/dev/null 2>"$W/custom.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL custom mutator: expected rc=77, got $rc"; cat "$W/custom.log"; exit 1; }
check_summary "$W/custom_summary.json" "crash" 77

# 6. Verify crash artifact replays cleanly in single-file replay mode (independent of PICT row order)
mkdir -p "$W/replay_src_art" "$W/replay_art"
set +e
TF_TEST_MODE=crash_cov "$W/fuzz_target" -seed=42 -max_len=64 -runs=20000 \
  -artifact_prefix="$W/replay_src_art/" -tf_summary="$W/replay_src.json" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL replay setup: expected rc=77, got $rc"; exit 1; }
cov_art=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["artifact_path"])' "$W/replay_src.json")
[ -f "$cov_art" ] || { echo "FAIL: cov artifact missing at $cov_art"; exit 1; }
set +e
TF_TEST_MODE=crash_cov "$W/fuzz_target" -artifact_prefix="$W/replay_art/" -tf_summary="$W/cov_replay.json" "$cov_art" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL cov replay: expected rc=77, got $rc"; exit 1; }
check_summary "$W/cov_replay.json" "crash" 77

# 6b. Verify non-ASan static libtf_fuzzer.a + ASan target catches 1-byte OOB and invokes death callback
$CC -std=c11 -O2 -g -pthread -Wall -Wextra -Werror -I"$ROOT/engine" -c "$ROOT/engine/tf_fuzzer.c" -o "$W/tf_fuzzer_noasan.o"
ar rcs "$W/libtf_fuzzer_noasan.a" "$W/tf_fuzzer_noasan.o"
$CC $CFLAGS "$W/target.o" "$W/libtf_fuzzer_noasan.a" -o "$W/fuzz_static_asan"
mkdir -p "$W/oob_art"
set +e
TF_TEST_MODE=oob1 "$W/fuzz_static_asan" -seed=1 -max_len=64 -runs=5 \
  -artifact_prefix="$W/oob_art/" -tf_summary="$W/oob_summary.json" >/dev/null 2>"$W/oob.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL static lib + ASan OOB: expected rc=77, got $rc"; cat "$W/oob.log"; exit 1; }
check_summary "$W/oob_summary.json" "crash" 77

# 6c. Verify summary file never overwrites existing file (O_EXCL) and UTF-8 artifact paths round-trip in JSON
printf 'do-not-overwrite' >"$W/existing_summary.json"
set +e
TF_TEST_MODE=ok "$W/fuzz_target" -seed=1 -runs=1 -tf_summary="$W/existing_summary.json" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL existing summary: expected rc=2, got $rc"; exit 1; }
[ "$(cat "$W/existing_summary.json")" = "do-not-overwrite" ] || { echo "FAIL: summary overwrote existing file"; exit 1; }

utf8_dir="$W/成果物"
mkdir -p "$utf8_dir"
set +e
TF_TEST_MODE=crash_now "$W/fuzz_target" -seed=1 -runs=1 \
  -artifact_prefix="$utf8_dir/" -tf_summary="$W/utf8_summary.json" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL utf8 artifact: expected rc=77, got $rc"; exit 1; }
python3 - "$W/utf8_summary.json" <<'PY'
import json, os, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
p = d["artifact_path"]
assert "成果物" in p, f"UTF-8 path corrupted: {p}"
assert os.path.isfile(p), f"UTF-8 artifact file not found: {p}"
PY

# 6d. Verify LLVMFuzzerInitialize consumes custom target flag before engine flag parsing
TF_TEST_MODE=ok "$W/fuzz_target" --custom-target-flag -seed=1 -runs=5 -tf_summary="$W/init_flag.json" >/dev/null 2>&1
check_summary "$W/init_flag.json" "ok" 0

# 6e. Verify LLVMFuzzerTestOneInput returning -1 rejects input from corpus
mkdir -p "$W/reject_corpus"
TF_TEST_MODE=reject "$W/fuzz_target" -seed=1 -runs=20 -tf_summary="$W/reject_summary.json" "$W/reject_corpus" >/dev/null 2>&1
check_summary "$W/reject_summary.json" "ok" 0
[ -z "$(/bin/ls -A "$W/reject_corpus")" ] || { echo "FAIL: rejected input saved to corpus"; exit 1; }

# 6e2. Verify strcmp/strncmp weak hooks do not read past NUL terminator or mismatch boundary under ASan
TF_TEST_MODE=strhooks "$W/fuzz_target" -seed=1 -runs=20 -tf_summary="$W/strhooks_summary.json" >/dev/null 2>&1
check_summary "$W/strhooks_summary.json" "ok" 0

# 6f. CLI numeric/flag boundary checks (from tmtc mutation gaps)
TF_TEST_MODE=ok "$W/fuzz_target" -help >/dev/null 2>&1
TF_TEST_MODE=ok "$W/fuzz_target" --help >/dev/null 2>&1
TF_TEST_MODE=ok "$W/fuzz_target" -help=1 >/dev/null 2>&1
TF_TEST_MODE=ok "$W/fuzz_target" -seed=0 -runs=0 -timeout=0 -max_len=1048576 -only_ascii=0 -print_final_stats=1 >/dev/null 2>&1
TF_TEST_MODE=ok "$W/fuzz_target" -seed=9 -runs=9 -timeout=86400 -max_len=1 >/dev/null 2>&1
TF_TEST_MODE=ok "$W/fuzz_target" -seed=1 -runs=-1 -max_total_time=1 >/dev/null 2>&1
for bad_flag in -runs=-2 -runs=-/ -runs=-: -runs=/ -runs=: -seed=/ -seed=: -max_len=0 -max_len=1048577 -timeout=86401 -only_ascii=2 -help=2 -unknown=1; do
  if TF_TEST_MODE=ok "$W/fuzz_target" "$bad_flag" >/dev/null 2>&1; then
    echo "FAIL: bad flag accepted: $bad_flag"
    exit 1
  fi
done

# 7. Verify 32-bit magic comparison solved via CmpTrace I2S (no byte-by-byte coverage gradient)
mkdir -p "$W/magic_art"
set +e
TF_TEST_MODE=magic32 "$W/fuzz_target" -seed=123 -max_len=16 -runs=50000 \
  -artifact_prefix="$W/magic_art/" -tf_summary="$W/magic_summary.json" >/dev/null 2>"$W/magic.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL magic32: expected rc=77, got $rc"; cat "$W/magic.log"; exit 1; }
check_summary "$W/magic_summary.json" "crash" 77

# 8. Verify -dict=PATH solves 8-byte token comparison
printf '"DEADBEEF"\n' >"$W/tokens.dict"
mkdir -p "$W/dict_art"
set +e
TF_TEST_MODE=dict "$W/fuzz_target" -seed=99 -max_len=32 -runs=20000 -dict="$W/tokens.dict" \
  -artifact_prefix="$W/dict_art/" -tf_summary="$W/dict_summary.json" >/dev/null 2>"$W/dict.log"
rc=$?
set -e
[ "$rc" -eq 77 ] || { echo "FAIL dict: expected rc=77, got $rc"; cat "$W/dict.log"; exit 1; }
check_summary "$W/dict_summary.json" "crash" 77

# 9. Verify drop-in link with existing harness/tf_kill.c (no libFuzzer)
RT="$ROOT/build/eval/tmt-c/src/src/runtime"
if [ -f "$RT/tmt_c_rt_core.c" ]; then
  $CC $CFLAGS -fsanitize=fuzzer-no-link -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/runtime/generated" -I"$RT" \
    "$ROOT/harness/tf_kill.c" "$ROOT/harness/tf_run.c" "$ROOT/harness/tf_i2s.c" "$ROOT/harness/tf_bandit.c" "$ROOT/harness/tf_history.c" \
    "$ROOT/test/boundary_target.c" "$ROOT/runtime/tf_rt.c" "$ROOT/runtime/generated/TfInfect.c" \
    "$RT/tmt_c_rt_core.c" "$W/tf_fuzzer.o" -o "$W/tf_kill_dropin"
  mkdir -p "$W/kill_corpus" "$W/kill_art"
  printf 'A' >"$W/kill_corpus/seed"
  set +e
  TF_SITE=0 TF_RULE=1 TF_OP=2 TF_PARAM=0 TF_FEEDBACK=1 TF_I2S=1 \
    "$W/tf_kill_dropin" -seed=1 -max_len=8 -runs=5000 -artifact_prefix="$W/kill_art/" \
    -tf_summary="$W/kill_summary.json" "$W/kill_corpus" >/dev/null 2>"$W/kill.log"
  rc=$?
  set -e
  [ "$rc" -eq 77 ] || { echo "FAIL tf_kill drop-in: expected rc=77, got $rc"; cat "$W/kill.log"; exit 1; }
  check_summary "$W/kill_summary.json" "crash" 77
fi

echo "test_fuzzer: ok"
