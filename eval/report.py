#!/usr/bin/env python3
"""Compare search variants on kill-search trials (eval/trial.sh).

    report.py <trials.tsv> [baseline variant] [metric]

metric: execs (default) or seconds. A trial without a kill is censored: it ranks after every kill
(its value is treated as infinite). For each target and variant this prints the kills, the median
(">budget" when half or more of the trials found nothing), and against the baseline variant the
Vargha-Delaney A12 (probability that the variant needs less than the baseline, ties counting half)
and the two-sided Mann-Whitney U p-value (normal approximation with tie correction).
"""
import math
import sys
from collections import defaultdict

KILLS = {"output", "property", "timeout", "stateful"}


def a12(xs, ys):
    """P(X < Y) + 0.5 P(X == Y); smaller values are better, so > 0.5 favours xs."""
    gt = eq = 0
    for x in xs:
        for y in ys:
            if x < y:
                gt += 1
            elif x == y:
                eq += 1
    return (gt + 0.5 * eq) / (len(xs) * len(ys))


def mann_whitney_p(xs, ys):
    values = sorted([(v, 0) for v in xs] + [(v, 1) for v in ys], key=lambda t: t[0])
    n1, n2 = len(xs), len(ys)
    ranks = [0.0] * len(values)
    ties = 0.0
    i = 0
    while i < len(values):
        j = i
        while j + 1 < len(values) and values[j + 1][0] == values[i][0]:
            j += 1
        r = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[k] = r
        t = j - i + 1
        ties += t**3 - t
        i = j + 1
    r1 = sum(r for r, (_, g) in zip(ranks, values) if g == 0)
    u = r1 - n1 * (n1 + 1) / 2
    n = n1 + n2
    var = n1 * n2 / 12 * ((n + 1) - ties / (n * (n - 1)))
    if var <= 0:
        return 1.0
    z = (abs(u - n1 * n2 / 2) - 0.5) / math.sqrt(var)
    return math.erfc(max(z, 0) / math.sqrt(2))


def median(xs):
    s = sorted(xs)
    m = s[(len(s) - 1) // 2] if len(s) % 2 else (s[len(s) // 2 - 1] + s[len(s) // 2]) / 2
    return ">budget" if math.isinf(m) else f"{m:.0f}"


def main():
    path = sys.argv[1]
    baseline = sys.argv[2] if len(sys.argv) > 2 else "lf_plain"
    metric = sys.argv[3] if len(sys.argv) > 3 else "execs"
    col = 4 if metric == "execs" else 7
    data = defaultdict(lambda: defaultdict(list))
    labels, outcomes = {}, defaultdict(lambda: defaultdict(int))
    with open(path) as f:
        for line in f:
            c = line.rstrip("\n").split("\t")
            if len(c) < 9:
                continue
            tid, variant, result = c[0], c[1], c[3]
            labels[tid] = c[8]
            outcomes[variant][result] += 1
            killed = result in KILLS and c[col] not in ("?", "")
            data[tid][variant].append(float(c[col]) if killed else math.inf)
    variants = sorted({v for t in data.values() for v in t}, key=lambda v: (v != baseline, v))
    print(f"metric: {metric}; baseline: {baseline}")
    print("target\tvariant\tkills\tmedian\tA12 vs baseline\tp")
    wins = defaultdict(lambda: [0, 0, 0])  # better, worse, no difference (p < 0.05)
    for tid in sorted(data, key=lambda t: labels[t]):
        base = data[tid].get(baseline)
        for v in variants:
            xs = data[tid].get(v)
            if not xs:
                continue
            kills = sum(1 for x in xs if not math.isinf(x))
            cmp = ""
            if base and v != baseline:
                a = a12(xs, base)
                p = mann_whitney_p(xs, base)
                cmp = f"{a:.2f}\t{p:.3f}"
                wins[v][0 if p < 0.05 and a > 0.5 else 1 if p < 0.05 else 2] += 1
            print(f"{labels[tid][:70]}\t{v}\t{kills}/{len(xs)}\t{median(xs)}\t{cmp}")
    print()
    print("variant\tbetter\tworse\tno significant difference (targets, p < 0.05)")
    for v in variants:
        if v != baseline:
            print(f"{v}\t{wins[v][0]}\t{wins[v][1]}\t{wins[v][2]}")
    print()
    print("variant\toutcomes")
    for v in variants:
        print(f"{v}\t" + ", ".join(f"{k} {n}" for k, n in sorted(outcomes[v].items())))


if __name__ == "__main__":
    main()
