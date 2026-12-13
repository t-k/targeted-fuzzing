#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-fuzzer-ops.XXXXXX")
trap 'rm -rf "$W"' EXIT

CC=${CC:-/usr/bin/clang}
CFLAGS="-std=c11 -O1 -g -pthread -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all"

$CC $CFLAGS -I"$ROOT/engine" -c "$ROOT/engine/tf_fuzzer.c" -o "$W/tf_fuzzer.o"
$CC $CFLAGS -fsanitize=fuzzer-no-link -c "$ROOT/test/fuzzer_target.c" -o "$W/target.o"
$CC $CFLAGS "$W/tf_fuzzer.o" "$W/target.o" -o "$W/fuzz_target"

# Helper: run all PICT rows from test/fuzzer_ops.tsv
idx=0
grep -v '^Op' "$ROOT/test/fuzzer_ops.tsv" | while read -r op state dest budget; do
  idx=$((idx + 1))
  d="$W/case_$idx"
  mkdir -p "$d"
  summary="$d/summary.json"

  if [ "$op" = "merge" ]; then
    mkdir -p "$d/dest" "$d/src"
    printf 'AAAA' >"$d/dest/orig_seed"
    orig_sha=$(shasum -a 256 "$d/dest/orig_seed" | awk '{print $1}')

    if [ "$state" = "missing_path" ]; then
      set +e
      TF_TEST_MODE=crash_cov "$W/fuzz_target" -merge=1 -tf_summary="$summary" "$d/dest" "$d/no_such_dir" >/dev/null 2>&1
      rc=$?
      set -e
      [ "$rc" -eq 2 ] || { echo "FAIL merge missing_path case $idx: rc=$rc"; exit 1; }
      continue
    fi

    if [ "$state" = "valid_new" ]; then
      # Two inputs reaching deeper branches: shorter "FUZ0" and longer "FUZ0XXXX"
      printf 'FUZ0' >"$d/src/short_fuz"
      printf 'FUZ0XXXX' >"$d/src/long_fuz"
      # If dest=existing_file, pre-create collision for "FUZ0" hash
      if [ "$dest" = "existing_file" ]; then
        fuz_hex=$(python3 -c 'import hashlib; print(hashlib.sha256(b"FUZ0").hexdigest()[:16])')
        printf 'existing-keep' >"$d/dest/$fuz_hex"
      fi
    elif [ "$state" = "duplicate_only" ]; then
      printf 'AAAA' >"$d/src/dup_seed"
    fi

    TF_TEST_MODE=crash_cov "$W/fuzz_target" -merge=1 -tf_summary="$summary" "$d/dest" "$d/src" >/dev/null 2>"$d/merge.log"

    # Original seed must be completely intact
    after_sha=$(shasum -a 256 "$d/dest/orig_seed" | awk '{print $1}')
    [ "$orig_sha" = "$after_sha" ] || { echo "FAIL merge case $idx: orig_seed modified"; exit 1; }

    if [ "$state" = "valid_new" ] && [ "$dest" = "existing_file" ]; then
      [ "$(cat "$d/dest/$fuz_hex")" = "existing-keep" ] || { echo "FAIL merge case $idx: existing file overwritten"; exit 1; }
      # Disambiguated file (<hex>-1) must have been saved so coverage is not lost
      [ -f "$d/dest/${fuz_hex}-1" ] || { echo "FAIL merge case $idx: expected disambiguated file ${fuz_hex}-1"; cat "$d/merge.log"; exit 1; }
      [ "$(cat "$d/dest/${fuz_hex}-1")" = "FUZ0" ] || { echo "FAIL merge case $idx: unexpected disambiguated content"; exit 1; }
    elif [ "$state" = "valid_new" ]; then
      # Shorter FUZ0 should have been merged
      fuz_hex=$(python3 -c 'import hashlib; print(hashlib.sha256(b"FUZ0").hexdigest()[:16])')
      [ -f "$d/dest/$fuz_hex" ] || { echo "FAIL merge case $idx: expected FUZ0 merged"; cat "$d/merge.log"; exit 1; }
    elif [ "$state" = "duplicate_only" ]; then
      # Only orig_seed should remain in dest
      count=$(/bin/ls -1 "$d/dest" | wc -l | tr -d ' ')
      [ "$count" -eq 1 ] || { echo "FAIL merge case $idx: duplicate should not add files (count=$count)"; exit 1; }
    fi
  else
    # minimize_crash=1
    if [ "$state" = "missing_path" ]; then
      set +e
      TF_TEST_MODE=crash_cov "$W/fuzz_target" -minimize_crash=1 -tf_summary="$summary" "$d/no_such_file" >/dev/null 2>&1
      rc=$?
      set -e
      [ "$rc" -eq 2 ] || { echo "FAIL minimize missing_path case $idx: rc=$rc"; exit 1; }
      continue
    fi

    crash_file="$d/input"
    if [ "$state" = "no_crash" ]; then
      printf 'NOT_A_CRASH_INPUT' >"$crash_file"
    else
      # Padded crash input: "FUZZ" + 16 trailing junk bytes -> should minimize down to 4 bytes ("FUZZ")
      printf 'FUZZ0123456789abcdef' >"$crash_file"
    fi
    orig_sha=$(shasum -a 256 "$crash_file" | awk '{print $1}')

    out_art="$d/minimized.bin"
    if [ "$dest" = "existing_file" ]; then
      printf 'keep-existing' >"$out_art"
    fi

    runs_opt="-runs=200"
    if [ "$budget" = "tight" ]; then
      runs_opt="-runs=2"
    fi

    set +e
    TF_TEST_MODE=crash_cov "$W/fuzz_target" -minimize_crash=1 -timeout=5 $runs_opt \
      -exact_artifact_path="$out_art" -tf_summary="$summary" "$crash_file" >/dev/null 2>"$d/min.log"
    rc=$?
    set -e

    # Original crash file must never be modified
    after_sha=$(shasum -a 256 "$crash_file" | awk '{print $1}')
    [ "$orig_sha" = "$after_sha" ] || { echo "FAIL minimize case $idx: input modified"; exit 1; }

    if [ "$state" = "no_crash" ] || [ "$dest" = "existing_file" ]; then
      [ "$rc" -eq 2 ] || { echo "FAIL minimize case $idx ($state/$dest): expected rc=2, got $rc"; cat "$d/min.log"; exit 1; }
      if [ "$dest" = "existing_file" ]; then
        [ "$(cat "$out_art")" = "keep-existing" ] || { echo "FAIL minimize case $idx: existing dest overwritten"; exit 1; }
      fi
    else
      [ "$rc" -eq 0 ] || { echo "FAIL minimize case $idx: expected rc=0, got $rc"; cat "$d/min.log"; exit 1; }
      [ -f "$out_art" ] || { echo "FAIL minimize case $idx: output missing"; exit 1; }
      orig_sz=$(wc -c <"$crash_file" | tr -d ' ')
      min_sz=$(wc -c <"$out_art" | tr -d ' ')
      [ "$min_sz" -le "$orig_sz" ] || { echo "FAIL minimize case $idx: grew $orig_sz -> $min_sz"; exit 1; }
      if [ "$budget" = "sufficient" ]; then
        [ "$min_sz" -eq 4 ] || { echo "FAIL minimize case $idx: expected 4 bytes, got $min_sz"; cat "$d/min.log"; exit 1; }
        [ "$(cat "$out_art")" = "FUZZ" ] || { echo "FAIL minimize case $idx: unexpected content"; exit 1; }
      fi
      # Verify minimized output still reproduces the crash in replay mode
      mkdir -p "$d/repro_art"
      set +e
      TF_TEST_MODE=crash_cov "$W/fuzz_target" -artifact_prefix="$d/repro_art/" "$out_art" >/dev/null 2>&1
      repro_rc=$?
      set -e
      [ "$repro_rc" -eq 77 ] || { echo "FAIL minimize case $idx: minimized artifact did not crash (rc=$repro_rc)"; exit 1; }
    fi
  fi
done

# Verify ASan crash minimization with -exact_artifact_path and -tf_summary (child must not preempt parent outputs)
printf 'ABCDEFGH' >"$W/asan_crash"
TF_TEST_MODE=oob1 "$W/fuzz_target" -minimize_crash=1 -runs=50 -exact_artifact_path="$W/asan_min.bin" \
  -tf_summary="$W/asan_min.json" "$W/asan_crash" >/dev/null 2>"$W/asan_min.log"
[ -f "$W/asan_min.bin" ] || { echo "FAIL ASan minimize: output missing"; cat "$W/asan_min.log"; exit 1; }
[ "$(wc -c <"$W/asan_min.bin" | tr -d ' ')" -eq 1 ] || { echo "FAIL ASan minimize: expected 1 byte"; exit 1; }

# Verify input exceeding -max_len is rejected instead of silently truncated in -minimize_crash=1
printf 'FUZZ0123456789' >"$W/too_big"
set +e
TF_TEST_MODE=crash_cov "$W/fuzz_target" -minimize_crash=1 -max_len=8 -exact_artifact_path="$W/too_big_out" \
  "$W/too_big" >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL max_len overflow in minimize: expected rc=2, got $rc"; exit 1; }
[ ! -e "$W/too_big_out" ] || { echo "FAIL: output created for oversized input"; exit 1; }

# Verify contradictory flags (-merge=1 -minimize_crash=1) rejected with exit 2
set +e
"$W/fuzz_target" -merge=1 -minimize_crash=1 >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || { echo "FAIL conflicting flags: expected rc=2, got $rc"; exit 1; }

echo "test_fuzzer_ops: ok"
