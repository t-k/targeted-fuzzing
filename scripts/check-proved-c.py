#!/usr/bin/env python3
"""Verify that all non-test, non-generated C source files are accounted for in verification/unproved-c.tsv."""
from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TSV = ROOT / "verification" / "unproved-c.tsv"
SOURCE_DIRS = ("engine", "runtime", "harness")


def main() -> int:
    if not TSV.is_file():
        print(f"ERROR: missing {TSV}", file=sys.stderr)
        return 1

    registered: set[str] = set()
    with TSV.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        for lineno, row in enumerate(reader, start=2):
            path = (row.get("file") or "").strip()
            reason = (row.get("reason") or "").strip()
            alt = (row.get("alternative_verification") or "").strip()
            if not path or not reason or not alt:
                print(f"ERROR: {TSV}:{lineno}: empty required column", file=sys.stderr)
                return 1
            if not (ROOT / path).is_file():
                print(f"ERROR: {TSV}:{lineno}: registered file does not exist: {path}", file=sys.stderr)
                return 1
            registered.add(path)

    missing: list[str] = []
    for dname in SOURCE_DIRS:
        d = ROOT / dname
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*.c")):
            rel = p.relative_to(ROOT).as_posix()
            if "/generated/" in f"/{rel}":
                continue
            if rel not in registered:
                missing.append(rel)

    if missing:
        print("ERROR: unregistered C source file(s) not covered by verification/unproved-c.tsv:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 1

    print(f"check-proved-c: OK ({len(registered)} C/H source files accounted for)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
