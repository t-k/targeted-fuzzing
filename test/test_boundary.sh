#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RT=$ROOT/build/eval/tmt-c/src/src/runtime
W=$(mktemp -d "${TMPDIR:-/tmp}/tf-boundary.XXXXXX")
trap 'rm -rf "$W"' EXIT
${CC:-/usr/bin/clang} -std=c11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Wall -Wextra -Werror -I"$ROOT/harness" -I"$ROOT/runtime" -I"$ROOT/runtime/generated" -I"$RT" \
  "$ROOT/harness/tf_boundary.c" "$ROOT/harness/tf_run.c" "$ROOT/harness/tf_i2s.c" "$ROOT/test/boundary_target.c" \
  "$ROOT/runtime/tf_rt.c" "$ROOT/runtime/generated/TfInfect.c" "$RT/tmt_c_rt_core.c" -o "$W/boundary"

printf B >"$W/seed"
printf A >"$W/edit"
printf '!' >"$W/neither"
for trigger in seed edit neither; do
  printf '%s\n' "$W/$trigger" >"$W/$trigger.list"
done

grep -v '^Trigger' "$ROOT/test/boundary.tsv" | while read -r trigger budget edits; do
  witness="$W/$trigger-$budget-$edits"
  result=$("$W/boundary" 0 1 2 0 8 "$budget" "$edits" "$W/$trigger.list" "$witness")
  executions=${result##* }
  [ "$executions" -ge 1 ] && [ "$executions" -le "$budget" ] || { echo "bad executions: $result"; exit 1; }
  case "$trigger:$budget:$edits" in
    seed:*|edit:8:4)
      cmp "$W/seed" "$witness"
      [ "$result" = "output $executions" ]
      ;;
    *)
      [ ! -e "$witness" ]
      [ "$result" = "none $executions" ]
      ;;
  esac
done

# 元のシードで検出できる場合は、先に読んだシードの編集より優先する。
printf '%s\n' "$W/edit" "$W/seed" >"$W/both.list"
result=$("$W/boundary" 0 1 2 0 8 2 4 "$W/both.list" "$W/ordered")
[ "$result" = 'output 2' ]
cmp "$W/seed" "$W/ordered"

# 検出した場合も既存ファイルを上書きしない。
printf saved >"$W/existing"
if "$W/boundary" 0 1 2 0 8 1 0 "$W/seed.list" "$W/existing"; then exit 1; fi
[ "$(cat "$W/existing")" = saved ]
if "$W/boundary" 0 1 2 0 8 -1 0 "$W/seed.list" "$W/invalid"; then exit 1; fi
: >"$W/empty.list"
if "$W/boundary" 0 1 2 0 8 1 0 "$W/empty.list" "$W/invalid"; then exit 1; fi
test ! -e "$W/invalid"
