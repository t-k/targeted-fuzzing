#!/usr/bin/env python3
"""Compare search variants on kill-search trials (eval/trial.sh).

    report.py <trials.tsv> [baseline variant] [metric]

metric: execs (default) or seconds. A trial without a kill is censored: it ranks after every kill
(its value is treated as infinite). For each target and variant this prints the kills, the median
(">budget" when half or more of the trials found nothing), and against the baseline variant the
Vargha-Delaney A12 (probability that the variant needs less than the baseline, ties counting half)
and the two-sided Mann-Whitney U p-value (normal approximation with tie correction).

Across targets, per variant: the mean A12, total kills, and the two-sided Wilcoxon signed-rank
p-value of A12 - 0.5 over the targets (targets where A12 is exactly 0.5, such as those no variant
kills, are left out; exact distribution by enumeration of signs when at most 20 remain, normal
approximation otherwise). Ten trials a target rarely give p < 0.05 for one target; the pooled test
asks whether a variant is better on targets in general.
"""
import math
import sys
from collections import defaultdict

if __package__:
    from .evidence import KILLS, rows
else:
    from evidence import KILLS, rows


def interval(count, n):
    # Wilsonの95%信頼区間
    z = 1.959963984540054
    p = count / n
    center = count + z*z/2
    radius = z * math.sqrt(count*(1-p) + z*z/4)
    return f"{max(0, (center-radius)/(n+z*z)):.3f}–{min(1, (center+radius)/(n+z*z)):.3f}"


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


def wilcoxon_p(ds):
    """Two-sided signed-rank p-value of the differences ds (zeros dropped, average ranks for ties)."""
    ds = [d for d in ds if abs(d) > 1e-12]
    n = len(ds)
    if n == 0:
        return 1.0
    order = sorted(range(n), key=lambda i: abs(ds[i]))
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(abs(ds[order[j + 1]]) - abs(ds[order[i]])) < 1e-12:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    w = sum(r for r, d in zip(ranks, ds) if d > 0)
    mean = n * (n + 1) / 4
    if n <= 20:
        # Exact: the statistic over all 2^n sign assignments, with ranks doubled to stay integral.
        dist = {0: 1}
        for r in ranks:
            r2 = int(round(2 * r))
            nxt = defaultdict(int)
            for k, c in dist.items():
                nxt[k] += c
                nxt[k + r2] += c
            dist = nxt
        dev = abs(2 * w - 2 * mean)
        extreme = sum(c for k, c in dist.items() if abs(k - 2 * mean) >= dev - 1e-9)
        return min(1.0, extreme / 2**n)
    var = sum(r * r for r in ranks) / 4
    z = (abs(w - mean) - 0.5) / math.sqrt(var)
    return math.erfc(max(z, 0) / math.sqrt(2))


def median(xs):
    s = sorted(xs)
    m = s[(len(s) - 1) // 2] if len(s) % 2 else (s[len(s) // 2 - 1] + s[len(s) // 2]) / 2
    return ">budget" if math.isinf(m) else f"{m:.12g}"


def main():
    path = sys.argv[1]
    baseline = sys.argv[2] if len(sys.argv) > 2 else "lf_plain"
    metric = sys.argv[3] if len(sys.argv) > 3 else "execs"
    if metric not in ("execs", "seconds"):
        raise ValueError("指標が不正です")
    col = 4 if metric == "execs" else 7
    data = defaultdict(lambda: defaultdict(list))
    labels, outcomes = {}, defaultdict(lambda: defaultdict(int))
    with open(path) as f:
        for c in rows(f):
            tid, variant, result = c[0], c[1], c[3]
            labels[tid] = c[8]
            outcomes[variant][result] += 1
            if result == "error":
                continue
            # infは未検出、Noneは検出済みで計測値が欠けた試行。
            value = math.inf
            if result in KILLS:
                value = None if c[col] in ("?", "") else float(c[col])
            data[tid][variant].append(value)
    variants = sorted(outcomes, key=lambda v: (v != baseline, v))
    print(f"metric: {metric}; baseline: {baseline}")
    print("target\tvariant\tkills\tmedian\tA12 vs baseline\tp")
    wins = defaultdict(lambda: [0, 0, 0])  # better, worse, no difference (p < 0.05)
    a12s = defaultdict(list)
    for tid in sorted(data, key=lambda t: labels[t]):
        base = data[tid].get(baseline)
        for v in variants:
            xs = data[tid].get(v)
            if not xs:
                continue
            kills = sum(x != math.inf for x in xs)
            measured = None not in xs
            cmp = ""
            if base and v != baseline:
                cmp = "n/a\tn/a"
                if measured and None not in base:
                    a = a12(xs, base)
                    a12s[v].append(a)
                    p = mann_whitney_p(xs, base)
                    cmp = f"{a:.2f}\t{p:.3f}"
                    wins[v][0 if p < 0.05 and a > 0.5 else 1 if p < 0.05 else 2] += 1
            middle = median(xs) if measured else "n/a"
            print(f"{labels[tid][:70]}\t{v}\t{kills}/{len(xs)}\t{middle}\t{cmp}")
    print()
    print("variant\tbetter\tworse\tno significant difference (targets, p < 0.05)")
    for v in variants:
        if v != baseline:
            print(f"{v}\t{wins[v][0]}\t{wins[v][1]}\t{wins[v][2]}")
    print()
    print("variant\ttargets\tmean A12\tkills\tWilcoxon p (A12 - 0.5 over targets)")
    for v in variants:
        kills = sum(x != math.inf for t in data.values() for x in t.get(v, []))
        trials = sum(len(t.get(v, [])) for t in data.values())
        if v == baseline:
            targets = sum(v in t for t in data.values())
            print(f"{v}\t{targets}\t-\t{kills}/{trials}\t-")
        elif a12s[v]:
            print(f"{v}\t{len(a12s[v])}\t{sum(a12s[v]) / len(a12s[v]):.3f}\t{kills}/{trials}\t{wilcoxon_p([a - 0.5 for a in a12s[v]]):.3f}")
        else:
            print(f"{v}\t0\t-\t{kills}/{trials}\t-")
    print()
    print("variant\tvalid\tinvalid\tdetected targets\tdetected trials")
    for v in variants:
        groups = [t[v] for t in data.values() if v in t]
        counts = [sum(x != math.inf for x in group) for group in groups]
        valid = sum(map(len, groups))
        detected = sum(k > 0 for k in counts)
        print(f"{v}\t{valid}\t{outcomes[v].get('error', 0)}\t{detected}/{len(groups)}\t{sum(counts)}/{valid}")
    print("target id\tvariant\trate\tWilson 95%")
    for tid, groups in sorted(data.items()):
        for v, group in sorted(groups.items()):
            count = sum(x != math.inf for x in group)
            print(f"{tid}\t{v}\t{count/len(group):.3f}\t{interval(count, len(group))}")
    print("variant\toutcomes")
    for v in variants:
        print(f"{v}\t" + ", ".join(f"{k} {n}" for k, n in sorted(outcomes[v].items())))


if __name__ == "__main__":
    main()
