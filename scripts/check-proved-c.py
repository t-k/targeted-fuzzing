#!/usr/bin/env python3
"""Verify that C/header functions are accounted for in PAL verification or verification/unproved-c.tsv."""
from __future__ import annotations

import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TSV = ROOT / "verification" / "unproved-c.tsv"
PAL_SCRIPT = ROOT / "verify" / "verify-pal.sh"
POLICY_HDR = ROOT / "engine" / "tf_policy.h"
SOURCE_DIRS = ("engine", "runtime", "harness")

# Match C static/inline function definitions in headers (e.g., engine/tf_policy.h)
FUNC_DEF_RE = re.compile(
    r"^\s*(?:static\s+)?(?:inline\s+)?(?:unsigned\s+|signed\s+|const\s+)?"
    r"(?:void|bool|int|uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t|size_t)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    re.MULTILINE,
)


def main() -> int:
    if not TSV.is_file():
        print(f"ERROR: missing {TSV}", file=sys.stderr)
        return 1

    registered_files: set[str] = set()
    seen_entries: set[tuple[str, str]] = set()
    with TSV.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        for lineno, row in enumerate(reader, start=2):
            path = (row.get("file") or "").strip()
            scope = (row.get("function_or_scope") or "").strip()
            reason = (row.get("reason") or "").strip()
            alt = (row.get("alternative_verification") or "").strip()
            if not path or not scope or not reason or not alt:
                print(f"ERROR: {TSV}:{lineno}: empty required column", file=sys.stderr)
                return 1
            if not (ROOT / path).is_file():
                print(f"ERROR: {TSV}:{lineno}: registered file does not exist: {path}", file=sys.stderr)
                return 1
            if (path, scope) in seen_entries:
                print(f"ERROR: {TSV}:{lineno}: duplicate (file, function_or_scope): {path} {scope}", file=sys.stderr)
                return 1
            seen_entries.add((path, scope))
            registered_files.add(path)

    # 1. Every non-generated .c file in engine/, runtime/, harness/ must be registered.
    missing_files: list[str] = []
    for dname in SOURCE_DIRS:
        d = ROOT / dname
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*.c")):
            rel = p.relative_to(ROOT).as_posix()
            if "/generated/" in f"/{rel}":
                continue
            if rel not in registered_files:
                missing_files.append(rel)

    if missing_files:
        print("ERROR: unregistered C source file(s) not covered by verification/unproved-c.tsv:", file=sys.stderr)
        for m in missing_files:
            print(f"  - {m}", file=sys.stderr)
        return 1

    # 2. Every function defined in engine/tf_policy.h must be listed by exact token in verify/verify-pal.sh.
    if not POLICY_HDR.is_file() or not PAL_SCRIPT.is_file():
        print(f"ERROR: missing required PAL files ({POLICY_HDR} or {PAL_SCRIPT})", file=sys.stderr)
        return 1
    policy_src = POLICY_HDR.read_text(encoding="utf-8")
    pal_src = PAL_SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"for\s+fn\s+in\s+(.*?);\s*do", pal_src, re.DOTALL)
    if not m:
        print(f"ERROR: could not parse 'for fn in ...; do' list in {PAL_SCRIPT}", file=sys.stderr)
        return 1
    pal_tokens = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", m.group(1)))
    policy_fns = sorted(set(FUNC_DEF_RE.findall(policy_src)))
    missing_pal = [fn for fn in policy_fns if fn not in pal_tokens]
    if missing_pal:
        print("ERROR: engine/tf_policy.h function(s) not registered by exact name in verify/verify-pal.sh:", file=sys.stderr)
        for fn in missing_pal:
            print(f"  - {fn}", file=sys.stderr)
        return 1

    # 3. Any header in engine/, runtime/, harness/ with inline function definitions (other than
    #    PAL-proved engine/tf_policy.h) must also be registered in verification/unproved-c.tsv.
    missing_hdrs: list[str] = []
    for dname in SOURCE_DIRS:
        d = ROOT / dname
        if not d.is_dir():
            continue
        for p in sorted(d.rglob("*.h")):
            rel = p.relative_to(ROOT).as_posix()
            if "/generated/" in f"/{rel}" or rel == "engine/tf_policy.h":
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"^\s*static\s+inline\s+", text, re.MULTILINE) and rel not in registered_files:
                missing_hdrs.append(rel)
    if missing_hdrs:
        print("ERROR: unregistered header(s) with static inline functions:", file=sys.stderr)
        for h in missing_hdrs:
            print(f"  - {h}", file=sys.stderr)
        return 1

    print(
        f"check-proved-c: OK ({len(registered_files)} unproved files accounted for, "
        f"{len(policy_fns)} PAL functions verified in verify-pal.sh)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
