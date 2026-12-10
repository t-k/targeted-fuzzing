#!/bin/sh
# The kill search's input history (harness/tf_history.c, eval/history.py) survives abort() and keeps
# the newest inputs in order: few inputs (all kept), more than the slot ring, and enough bytes to
# wrap the byte ring.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
CC=${CC:-cc}
"$CC" -std=c11 -D_GNU_SOURCE -O1 -I"$ROOT/harness" "$ROOT/test/history_check.c" "$ROOT/harness/tf_history.c" -o "$W/check"
expect() { # <pushed> <kept> [every how many inputs one is 3 MiB]
  big=${3:-1000}
  rm -rf "$W/h"; mkdir "$W/h"
  if (exec "$W/check" "$W/h" "$1" "$big") 2>/dev/null; then echo "FAIL: did not abort"; exit 1; fi
  got=$(python3 "$ROOT/eval/history.py" "$W/h/history.bin" "$W/h")
  [ "$got" = "$2" ] || { echo "FAIL: $1 pushed, $got kept, expected $2"; exit 1; }
  python3 - "$W/h" "$1" "$2" "$big" <<'PY'
import sys
d, pushed, kept, big = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
for j in range(kept):
    i = pushed - kept + j
    size = (3 << 20) if i % big == big - 1 else i % 37
    want = bytes((i * 31 + k) & 255 for k in range(size))
    got = open(f"{d}/history-{j}", "rb").read()
    if got != want:
        sys.exit(f"FAIL: input {i} (history-{j}) differs: {len(got)} bytes, expected {len(want)}")
PY
  echo "ok: $1 pushed, $2 kept"
}
expect 0 0
expect 5 5
expect 4096 4096
expect 5000 4096
# 12000 inputs: the slot ring keeps 4096 (7904..11999), which hold four 3 MiB inputs and fit in 32 MiB.
expect 12000 4096
# Every 10th input is 3 MiB: the 32 MiB byte ring, not the slots, limits what is kept (100 inputs).
expect 5000 "$(python3 -c '
big = 10
sizes = [(3 << 20) if i % big == big - 1 else i % 37 for i in range(5000)]
total = sum(sizes)
kept = 0
pos = total
for i in range(4999, -1, -1):
    pos -= sizes[i]
    if total - pos > 32 << 20 or kept == 4096:
        break
    kept += 1
print(kept)')" 10
