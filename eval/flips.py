#!/usr/bin/env python3
"""Flip pseudo-mutants (TF_RULE_FLIP, runtime/tf_rt.h) for the sites of a survey's survivors.

    flips.py <survey.tsv> [evaluations] > flips.tsv

For every site with a mutant that some seed reaches but no seed kills, one line per evaluation
index k in `evaluations` (comma separated, default 0,1,2,3; 0 flips every evaluation), in the
format eval/survey.sh reads. The ID is the site and k; the label is the site's, from the survey.
Survey the result with MUTANTS=flips.tsv NAME=flip sh eval/survey.sh <target>, then join with
eval/flips_report.py.
"""
import sys


def main():
    ks = [int(k) for k in (sys.argv[2] if len(sys.argv) > 2 else "0,1,2,3").split(",")]
    sites = {}
    with open(sys.argv[1]) as f:
        for line in f:
            if line.startswith("#"):
                continue
            c = line.rstrip("\n").split("\t")
            if len(c) < 14 or c[5] in ("error", "-"):
                continue
            if int(c[5]) > 0 and int(c[7]) == 0:
                # The label is "<file>:<line>:<col> <function>: <mutation>"; keep up to the function.
                sites.setdefault(c[1], c[13].split(": ")[0])
    for site, label in sorted(sites.items(), key=lambda t: int(t[0])):
        for k in ks:
            print(f"{int(site):08x}{k:08x}\t{site}\t100\t0\t{k:x}\t{label} flip@{k}")


if __name__ == "__main__":
    main()
