import csv
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from eval import replacement


def write_run(path, outcome, evidence="complete"):
    path.mkdir()
    (path / "settings.txt").write_text(
        "variants=lf_plain candidate trials=10 runs=10000 secs=60 jobs=2 max_len=8193\n"
    )
    (path / "targets.tsv").write_text("target\t1\t2\t3\t0\t-\tcase\n")
    rows = []
    for variant in ("lf_plain", "candidate"):
        for attempt in range(1, 11):
            result, seconds = "output", 20
            if variant == "candidate":
                if outcome == "improved":
                    seconds = 5
                elif outcome == "slower":
                    seconds = 40
                elif outcome == "fewer":
                    seconds = 5
                    if attempt == 10:
                        result = "none"
            rows.append(["target", variant, attempt, result, 200, "?", "?", seconds, "case"])
    if evidence == "missing":
        rows.pop()
    elif evidence == "duplicate":
        rows.append(rows[-1])
    elif evidence == "unmeasured":
        rows[-2][7] = "?"
    with (path / "trials.tsv").open("w", newline="") as stream:
        csv.writer(stream, delimiter="\t").writerows(rows)


def run_gate(b1, b2=None):
    args = ["--candidate", "candidate", "--b1", str(b1)]
    if b2 is not None:
        args += ["--b2", str(b2)]
    output = io.StringIO()
    with redirect_stdout(output):
        status = replacement.main(args)
    return status, output.getvalue()


class ReplacementTests(unittest.TestCase):
    def test_acceptance_matrix(self):
        codes = {"improved": 0, "tied": 1, "fewer": 1, "slower": 1}
        with Path(__file__).with_name("replacement.tsv").open(newline="") as stream:
            cases = list(csv.DictReader(stream, delimiter="\t"))
        for case in cases:
            with self.subTest(**case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                write_run(root / "b1", case["Outcome"], case["Evidence"])
                has_b2 = case["Benchmark"] == "both"
                if has_b2:
                    write_run(root / "b2", "improved")
                status, output = run_gate(root / "b1", root / "b2" if has_b2 else None)
                expected = 2 if not has_b2 or case["Evidence"] != "complete" else codes[case["Outcome"]]
                self.assertEqual(status, expected, output)
                if expected == 2:
                    self.assertIn("判定保留", output)
                elif case["Outcome"] == "fewer":
                    self.assertIn("検出件数が減りました", output)
                elif expected == 1:
                    self.assertIn("置き換え条件を満たしていません", output)

    def test_b2_can_prevent_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_run(root / "b1", "improved")
            write_run(root / "b2", "slower")
            status, output = run_gate(root / "b1", root / "b2")
        self.assertEqual(status, 1, output)
        self.assertIn("B2", output)
        self.assertIn("試行時間が悪化", output)

    def test_censored_median_is_shown_as_budget_exceeded(self):
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertFalse(replacement.assess("B1", [("a", "case", [20] * 10, [float("inf")] * 10)]))
        self.assertIn("中央値 20秒 → 予算超過", output.getvalue())

    def test_b1_cannot_be_submitted_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_run(root / "b1", "improved")
            status, output = run_gate(root / "b1", root / "b1")
        self.assertEqual(status, 2, output)
        self.assertIn("重複", output)

    def test_invalid_evidence(self):
        cases = {
            "errors": lambda root: (root / "errors").mkdir(),
            "target": lambda root: (root / "targets.tsv").write_text("other\t1\t2\t3\t0\t-\tcase\n"),
            "variant": lambda root: (root / "settings.txt").write_text(
                "variants=lf_plain other trials=10 runs=10000 secs=60 jobs=2 max_len=8193\n"
            ),
        }
        for case, invalidate in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                write_run(root / "b1", "improved")
                write_run(root / "b2", "improved")
                invalidate(root / "b1")
                status, output = run_gate(root / "b1", root / "b2")
                self.assertEqual(status, 2, output)

    def test_an_improvement_must_pass_holm_correction(self):
        comparisons = [
            ("a", "win", [20] * 10, [10] * 10),
            ("b", "tie", [20] * 10, [20] * 10),
        ]
        with redirect_stdout(io.StringIO()):
            with patch.object(replacement, "mann_whitney_p", side_effect=[0.03, 1]):
                self.assertFalse(replacement.assess("B1", comparisons))
            with patch.object(replacement, "mann_whitney_p", side_effect=[0.025, 1]):
                self.assertTrue(replacement.assess("B1", comparisons))

    def test_holm_threshold_changes_after_first_comparison(self):
        comparisons = [
            ("a", "win", [20] * 10, [10] * 10),
            ("b", "loss", [20] * 10, [40] * 10),
        ]
        output = io.StringIO()
        with redirect_stdout(output):
            with patch.object(replacement, "mann_whitney_p", side_effect=[0.01, 0.04]):
                self.assertFalse(replacement.assess("B1", comparisons))
        self.assertIn("中央値 20秒 → 40秒", output.getvalue())

    def test_speedup_requires_both_a_lower_median_and_favorable_ranks(self):
        cases = [
            ([20] * 10, [10] * 4 + [20] * 6),
            ([0] * 4 + [20] * 6, [10] * 6 + [100] * 4),
        ]
        for baseline, candidate in cases:
            with self.subTest(baseline=baseline, candidate=candidate):
                with redirect_stdout(io.StringIO()), patch.object(replacement, "mann_whitney_p", return_value=0.01):
                    self.assertFalse(replacement.assess("B1", [("a", "case", baseline, candidate)]))
