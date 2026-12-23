#!/bin/sh
# Verify C-with-PAL contracts in engine/tf_policy.h via pal (c2pulse) + F*.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

pal=${PAL_EXE:-$(command -v pal 2>/dev/null || echo "$HOME/.local/share/toolchains/pal/target/release/pal")}
pal_root=${PAL_ROOT:-"$HOME/.local/share/toolchains/pal"}
fstar=${FSTAR_EXE:-$(command -v fstar.exe 2>/dev/null || echo "$HOME/.local/bin/fstar.exe")}

if [ ! -x "$pal" ]; then
  echo "pal binary not found (set PAL_EXE)" >&2
  exit 1
fi
if [ ! -d "$pal_root/pulse" ]; then
  echo "PAL pulse library directory not found at $pal_root/pulse" >&2
  exit 1
fi

out="$ROOT/build/pal-policy"
cache="$ROOT/build/pal-policy-cache"
rm -rf "$out"
mkdir -p "$out" "$cache"

echo "[pal] translating engine/tf_policy.h"
"$pal" --portable -o "$out" -Iengine -I"$pal_root/examples" -DC2PULSE verify/pal_policy_entry.c

FSTAR_FLAGS="--report_assumes error --z3rlimit 40 --warn_error -241-247-271-288"

check_mod() {
  # shellcheck disable=SC2086
  "$fstar" $FSTAR_FLAGS --include "$pal_root/pulse" --include "$out" \
    --cache_checked_modules --cache_dir "$cache" "$@"
}

if [ -f "$out/.dependencies" ]; then
  while IFS= read -r module; do
    [ -n "$module" ] || continue
    echo "[pal] verifying dep $module"
    check_mod "$out/$module"
  done < "$out/.dependencies"
fi

for fn in \
  tf_input_len_action \
  tf_input_effective_len \
  tf_fork_should_respawn \
  tf_fork_is_respawn_exhausted \
  tf_fork_final_status \
  tf_aligned_guard_offset \
  tf_corpus_auto_max_len \
  tf_minimize_read_limit \
  verify_tf_input_len_action \
  verify_tf_input_effective_len \
  verify_tf_fork_should_respawn \
  verify_tf_fork_is_respawn_exhausted \
  verify_tf_fork_final_status \
  verify_tf_aligned_guard_offset \
  verify_tf_corpus_auto_max_len \
  verify_tf_minimize_read_limit; do
  found=0
  for fst in "$out/Func_${fn}.fst" "$out/FuncImpl_${fn}.fst"; do
    if [ -f "$fst" ]; then
      found=1
      echo "[pal] verifying $(basename "$fst")"
      check_mod "$fst"
    fi
  done
  if [ "$found" -eq 0 ]; then
    echo "[pal] ERROR: missing generated .fst for $fn" >&2
    /bin/ls -la "$out" >&2
    exit 1
  fi
done

echo "[pal] all tf_policy.h contracts verified"
