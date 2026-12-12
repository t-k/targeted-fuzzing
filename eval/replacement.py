#!/usr/bin/env python3
"""同じ試行設定で実行したB1・B2の結果から置き換えの評価条件を確認する。"""

import argparse
import csv
import math
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

from .evidence import KILLS, rows, verify
from .report import a12, mann_whitney_p

OTHER_OUTCOMES = {"none", "original", "flaky"}
MIN_TRIALS = 10
ALPHA = 0.05


def read_run(files, baseline, candidate):
    settings = files["settings.txt"].read().strip()
    match = re.fullmatch(
        r"variants=(.+) trials=([0-9]+) runs=([0-9]+) secs=([0-9]+) jobs=([0-9]+) max_len=([0-9]+)",
        settings,
    )
    if not match:
        raise ValueError("settings.txtの形式が不正です")
    attempts, *limits = map(int, match.groups()[1:])
    if attempts < MIN_TRIALS or min(limits) < 1:
        raise ValueError(f"試行には{MIN_TRIALS}回以上の反復と正の予算が必要です")
    if not {baseline, candidate} <= set(match[1].split()):
        raise ValueError("settings.txtに基準方式と候補方式の両方が必要です")
    labels = {}
    with files["targets.tsv"] as source:
        for row in csv.reader(source, delimiter="\t", quoting=csv.QUOTE_NONE):
            if not row or row[0].startswith("#"):
                continue
            if len(row) != 7 or not row[0] or not row[6] or row[0] in labels:
                raise ValueError("targets.tsvに不正な対象または重複があります")
            labels[row[0]] = row[6]
    if not labels:
        raise ValueError("評価対象がありません")

    trials = defaultdict(dict)
    with files["trials.tsv"] as source:
        for line, row in enumerate(rows(source), 1):
            target, variant, attempt, result, execs, _, _, seconds, label = row[:9]
            if variant not in (baseline, candidate):
                continue
            if target not in labels or labels[target] != label:
                raise ValueError(f"trials.tsvの{line}行目の対象がtargets.tsvと一致しません")
            key = (target, variant)
            attempt = int(attempt)
            if not 1 <= attempt <= attempts or attempt in trials[key]:
                raise ValueError(f"trials.tsvの{line}行目の試行番号が範囲外または重複しています")
            if result in KILLS:
                if not execs.isdecimal() or seconds in ("", "?"):
                    raise ValueError(f"trials.tsvの{line}行目の検出に実行回数または秒数がありません")
                measurement = float(seconds)
            elif result in OTHER_OUTCOMES:
                measurement = math.inf
            else:
                raise ValueError(f"trials.tsvの{line}行目に未知の結果があります")
            trials[key][attempt] = measurement

    for target in labels:
        for variant in (baseline, candidate):
            if len(trials[target, variant]) != attempts:
                raise ValueError(f"{target}/{variant}の試行が不足しています")
        yield target, labels[target], list(trials[target, baseline].values()), list(trials[target, candidate].values())


def assess(benchmark, comparisons):
    effects = []
    baseline_kills = candidate_kills = 0
    baseline_targets = candidate_targets = 0
    for location, label, baseline, candidate in comparisons:
        baseline_targets += any(map(math.isfinite, baseline))
        candidate_targets += any(map(math.isfinite, candidate))
        baseline_kills += sum(math.isfinite(value) for value in baseline)
        candidate_kills += sum(math.isfinite(value) for value in candidate)
        effects.append((
            mann_whitney_p(candidate, baseline), a12(candidate, baseline),
            median(candidate), median(baseline), location, label,
        ))

    # Holm法で同じ評価セット内の複数比較を補正する。
    improved = False
    failures = []
    for index, (p, effect, current, reference, location, label) in enumerate(sorted(effects)):
        if p > ALPHA / (len(effects) - index):
            break
        if effect < 0.5:
            before = "予算超過" if math.isinf(reference) else f"{reference:g}秒"
            after = "予算超過" if math.isinf(current) else f"{current:g}秒"
            failures.append(f"{location} {label}の検出までの試行時間が悪化しました（中央値 {before} → {after}）")
        elif current < reference:
            improved = True
    if candidate_targets < baseline_targets:
        failures.append("検出対象数が減りました")
    if candidate_kills < baseline_kills:
        failures.append("検出件数が減りました")
    if not improved:
        failures.append("中央値の改善が確認できた対象がありません")

    print(f"{benchmark} {len(effects)}対象、検出対象 {baseline_targets} → {candidate_targets}、検出 {baseline_kills} → {candidate_kills}")
    for failure in failures:
        print(f"  {failure}")
    return not failures


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="lf_plain")
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--b1", type=Path, action="append", default=[])
    parser.add_argument("--b2", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    if args.baseline == args.candidate:
        parser.error("基準方式と候補方式は異なる名前が必要です")

    accepted = complete = True
    seen = set()
    datasets = set()
    targets = set()
    for benchmark, paths in (("B1", args.b1), ("B2", args.b2)):
        if not paths:
            print(f"{benchmark}の試行結果がありません")
            complete = False
            continue
        comparisons = []
        valid = True
        for path in paths:
            resolved = path.resolve()
            if resolved in seen:
                print(f"{benchmark} {path} 評価ディレクトリが重複しています")
                valid = False
                continue
            seen.add(resolved)
            try:
                dataset, files = verify(path, benchmark)
                records = list(read_run(files, args.baseline, args.candidate))
                ids = {record[0] for record in records}
                if dataset in datasets or targets.intersection(ids):
                    raise ValueError("データセットまたは対象IDが重複しています")
                datasets.add(dataset)
                targets.update(ids)
            except (OSError, ValueError) as error:
                print(f"{benchmark} {path} {error}")
                valid = False
                continue
            comparisons.extend((f"{path}/{target}", label, base, candidate) for target, label, base, candidate in records)
        if valid:
            accepted = assess(benchmark, comparisons) and accepted
        complete = complete and valid

    if not complete:
        print("判定保留")
        return 2
    if not accepted:
        print("置き換え条件を満たしていません")
        return 1
    print("置き換えの評価条件を満たしました")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
