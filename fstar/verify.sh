#!/bin/sh
# Verify the F* modules and check that runtime/generated holds their current extraction.
#
#   sh fstar/verify.sh            verify, extract, and diff against runtime/generated
#   sh fstar/verify.sh --update   verify, extract, and write runtime/generated
#
# TMT-C's modules (TmtCTypes, TmtCInterval) come from its pinned commit, staged by eval/stage.sh.
# This F* checks one file per invocation, in dependency order, writing .checked files that the
# extraction reads.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
fstar=${FSTAR_EXE:-$(command -v fstar.exe || echo "$HOME/.local/bin/fstar.exe")}
krml=${KARAMEL_EXE:-$(command -v krml || echo "$HOME/.local/bin/krml")}
TMTC_FSTAR="$ROOT/build/eval/tmt-c/src/src/fstar"
test -f "$TMTC_FSTAR/TmtCTypes.fst" || { echo "TMT-C is not staged: sh eval/stage.sh" >&2; exit 1; }
cache="$ROOT/build/fstar-cache"
mkdir -p "$cache"
scratch=$(mktemp -d "$ROOT/build/fstar-extract.XXXXXX")
trap 'rm -rf "$scratch"' EXIT

for m in "$TMTC_FSTAR/TmtCTypes.fst" "$TMTC_FSTAR/TmtCInterval.fst" fstar/TfInfect.fst; do
  echo "[fstar] $(basename "$m")"
  "$fstar" --report_assumes error --warn_error -288 --cache_checked_modules --cache_dir "$cache" \
    --include "$TMTC_FSTAR" --include fstar "$m" >"$scratch/log" 2>&1 || { cat "$scratch/log" >&2; exit 1; }
done

echo "[fstar] extracting"
"$fstar" --include "$TMTC_FSTAR" --include fstar --cache_dir "$cache" --codegen KrmlC \
  --custard_entry TfInfect.infect_set --custard_entry TfInfect.distance --custard_entry TfInfect.nearest \
  -o "$scratch/tf.krml" fstar/TfInfect.fst >"$scratch/log" 2>&1 || { cat "$scratch/log" >&2; exit 1; }
"$krml" -minimal -drop Prims -ftail-calls -add-early-include '"tmt_krml_runtime.h"' \
  -bundle 'Custard=*[rename=TfInfect,rename-prefix]' -skip-compilation -tmpdir "$scratch" "$scratch/tf.krml" \
  >"$scratch/log" 2>&1 || { cat "$scratch/log" >&2; exit 1; }
for bad in init_globals krml_checked_int_t; do
  if grep -q "$bad" "$scratch/TfInfect.h" "$scratch/TfInfect.c"; then
    echo "extracted code uses $bad (a computational use of a mathematical integer, or mutable globals)" >&2
    exit 1
  fi
done
mkdir -p "$scratch/stable"
for f in TfInfect.c TfInfect.h; do
  sed 's/[[:blank:]]*$//; /KaRaMeL invocation:/d' "$scratch/$f" >"$scratch/stable/$f"
done
if [ "${1:-}" = "--update" ]; then
  mkdir -p runtime/generated
  cp "$scratch/stable/TfInfect.c" "$scratch/stable/TfInfect.h" runtime/generated/
  echo "[fstar] updated runtime/generated/TfInfect.{c,h}"
else
  diff -u runtime/generated/TfInfect.c "$scratch/stable/TfInfect.c"
  diff -u runtime/generated/TfInfect.h "$scratch/stable/TfInfect.h"
  echo "[fstar] runtime/generated/TfInfect.{c,h} match the extraction"
fi
