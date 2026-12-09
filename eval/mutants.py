#!/usr/bin/env python3
"""Join TMT-C's mutant list with the site table of an instrumented build.

    mutants.py <sites.tsv> <list.jsonl> > mutants.tsv

sites.tsv   SITE2 rows written by tmt-cc for every instrumented object of one build
list.jsonl  `tmtc list --format jsonl` over the same files

Output: "<id>\t<site>\t<rule>\t<op_or_mode>\t<param hex>\t<label>" per probe mutant, the format
harness/tf_survey.c reads. Mutants TMT-C can only test by rebuilding the source (not probe
eligible), suppressed mutants, and mutants whose site cannot be identified are left out and
counted on stderr.

The encoding follows TMT-C (src/c/instrument.c, push_mutant): boundary flips < and <=, > and >=;
negation takes the complement operator; threshold keeps the operator and replaces the constant
by K-1 or K+1; margin uses mode 1 for "rhs - 1" and 2 for "rhs + 1".
"""
import json
import re
import sys

RULES = {"comparison-boundary": 1, "comparison-negation": 2, "integer-threshold": 3, "comparison-margin": 4}
LT, LE, GT, GE, EQ, NE = 1, 2, 3, 4, 5, 6
BOUNDARY = {LT: LE, LE: LT, GT: GE, GE: GT}
NEGATION = {LT: GE, LE: GT, GT: LE, GE: LT, EQ: NE, NE: EQ}
WIDTH = {1: 32, 2: 32, 3: 64, 4: 64}  # TMT domain: i32, u32, i64, u64
LITERAL = re.compile(r"(-?)\s*\(?\s*(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\s*\)*\s*$")


def load_sites(path):
    sites, dup = {}, set()
    with open(path) as f:
        for line in f:
            col = line.rstrip("\n").split("\t")
            if col[0] != "SITE2":
                continue
            key = (col[20], int(col[13]), int(col[14]))
            if key in sites:
                dup.add(key)
            sites[key] = {
                "id": int(col[1]),
                "dom": int(col[3]),
                "op": int(col[4]),
                "eligible": col[16] == "1",
                "const": int(col[19], 16) if col[17] == "1" else None,
            }
    for key in dup:
        del sites[key]
    return sites, len(dup)


def threshold_param(site, replacement):
    m = LITERAL.search(replacement)
    if not m or site["const"] is None:
        return None
    value = int(m.group(2), 0) * (-1 if m.group(1) else 1)
    mask = (1 << WIDTH.get(site["dom"], 64)) - 1
    k = site["const"] & mask
    value &= mask
    if value not in ((k - 1) & mask, (k + 1) & mask):
        return None
    # Signed domains carry the parameter sign-extended to 64 bits.
    if site["dom"] == 1 and value >> 31:
        value |= 0xFFFFFFFF00000000
    return value


def main():
    sites, ambiguous = load_sites(sys.argv[1])
    skipped = {"not probe eligible": 0, "suppressed": 0, "no site": 0, "unsupported rule": 0, "bad parameter": 0}
    written = 0
    with open(sys.argv[2]) as f:
        for line in f:
            m = json.loads(line)
            if "rule" not in m:
                continue
            rule = RULES.get(m["rule"])
            if rule is None:
                skipped["unsupported rule"] += 1
                continue
            if m.get("suppressed"):
                skipped["suppressed"] += 1
                continue
            site = sites.get((m["file"], m["line"], m["col"]))
            if site is None:
                skipped["no site"] += 1
                continue
            if not site["eligible"]:
                skipped["not probe eligible"] += 1
                continue
            param = 0
            if rule == 1:
                op = BOUNDARY.get(site["op"])
            elif rule == 2:
                op = NEGATION.get(site["op"])
            elif rule == 3:
                op = site["op"]
                param = threshold_param(site, m["replacement"])
            else:
                op = 1 if re.search(r"\)\s*-\s*1[uUlL]*\)\s*$", m["replacement"]) else 2
            if op is None or param is None:
                skipped["bad parameter"] += 1
                continue
            label = f'{m["file"]}:{m["line"]}:{m["col"]} {m["fn"]}: {m["original"]} -> {m["replacement"]}'
            label = label.replace("\t", " ").replace("\n", " ")
            print(f'{m["id"]}\t{site["id"]}\t{rule}\t{op}\t{param:x}\t{label}')
            written += 1
    print(f"mutants.py: {written} mutants; ambiguous sites {ambiguous}; skipped {skipped}", file=sys.stderr)


if __name__ == "__main__":
    main()
