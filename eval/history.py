#!/usr/bin/env python3
"""Extracts the inputs kept in a kill search's history.bin (harness/tf_kill.c).

    python3 eval/history.py <history.bin> <out dir>

Writes <out dir>/history-0 (oldest) .. history-<n-1> and prints n.
"""
import struct
import sys

SLOTS = 4096
DATA = 32 << 20
MAGIC = 0x31545349484654


def main():
    path, out = sys.argv[1], sys.argv[2]
    with open(path, "rb") as f:
        blob = f.read()
    magic, count, total = struct.unpack_from("<QQQ", blob, 0)
    if magic != MAGIC:
        print(0)
        return
    slots = 24
    data = slots + SLOTS * 16
    kept = []
    i = count
    while i > 0 and count - (i - 1) <= SLOTS:
        pos, size = struct.unpack_from("<QQ", blob, slots + ((i - 1) % SLOTS) * 16)
        if pos + size > total or total - pos > DATA:
            break
        at = pos % DATA
        first = min(size, DATA - at)
        kept.append(blob[data + at:data + at + first] + blob[data:data + size - first])
        i -= 1
    kept.reverse()
    for n, b in enumerate(kept):
        with open(f"{out}/history-{n}", "wb") as f:
            f.write(b)
    print(len(kept))


if __name__ == "__main__":
    main()
