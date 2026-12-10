#!/usr/bin/env python3
"""Classify a survey's survivors with the flip survey of their sites (eval/flips.py).

    flips_report.py <survey.tsv> <flip-survey.tsv>

A survivor is a mutant that some seed reaches and no seed kills. With F = some seed is killed
(output, property, crash, timeout or sanitizer) when the site's comparison is flipped at one of
the surveyed evaluations, and I = some seed infects the mutant:

  infection     F and not I: the change would reach the output, no seed changes the comparison;
                the infection distance (TfInfect) is the component for it
  pattern       F and I: seeds change the comparison, but not at the evaluations whose flip is
                seen (or not alone); more inputs near the infecting ones
  propagation   not F: no surveyed flip reaches the output from the seeds; propagation feedback,
                the oracle, or an equivalent mutant
  logical       the site is a logical operator, which the flip does not cover
"""
import sys
from collections import Counter, defaultdict


def rows(path):
    with open(path) as f:
        for line in f:
            if line.startswith("#"):
                continue
            c = line.rstrip("\n").split("\t")
            if len(c) >= 14 and c[5] not in ("error", "-"):
                yield c


def main():
    flipped = defaultdict(bool)
    flip_reached = defaultdict(bool)
    flip_infected = defaultdict(bool)
    for c in rows(sys.argv[2]):
        site = c[1]
        flip_reached[site] |= int(c[5]) > 0
        flip_infected[site] |= int(c[6]) > 0
        flipped[site] |= int(c[7]) > 0
    classes = Counter()
    by_function = defaultdict(Counter)
    for c in rows(sys.argv[1]):
        if int(c[5]) == 0 or int(c[7]) > 0:
            continue
        site, infected = c[1], int(c[6]) > 0
        if site not in flip_reached:
            cls = "not surveyed"
        elif not flip_infected[site]:
            cls = "logical"  # reached, but the flip never changed a result: not a comparison probe
        elif flipped[site]:
            cls = "pattern" if infected else "infection"
        else:
            cls = "propagation"
        classes[cls] += 1
        by_function[c[13].split(": ")[0].split(" ")[-1]][cls] += 1
    total = sum(classes.values())
    print("class\tsurvivors\tshare")
    for cls in ("infection", "pattern", "propagation", "logical", "not surveyed"):
        if classes[cls]:
            print(f"{cls}\t{classes[cls]}\t{classes[cls] / total:.1%}")
    print()
    print("function\tsurvivors\tinfection\tpattern\tpropagation\tlogical")
    for fn, cnt in sorted(by_function.items(), key=lambda t: -sum(t[1].values()))[:25]:
        print(f"{fn}\t{sum(cnt.values())}\t{cnt['infection']}\t{cnt['pattern']}\t{cnt['propagation']}\t{cnt['logical']}")


if __name__ == "__main__":
    main()
