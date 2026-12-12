import csv
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from eval import replacement, evidence as archive_io


def write_run(path, outcome, evidence="complete", modify=None):
    dest = path
    path = path.with_name(path.name + "-raw")
    path.mkdir()
    (path / "versions.txt").write_text("source v1")
    target = dest.name
    (path / "settings.txt").write_text(
        "variants=lf_plain candidate trials=10 runs=10000 secs=60 jobs=2 max_len=8193\n"
    )
    (path / "targets.tsv").write_text(f"{target}\t1\t2\t3\t0\t-\tcase\n")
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
            rows.append([target, variant, attempt, result, 200, "?", "?", seconds, "case"])
    if evidence == "missing":
        rows.pop()
    elif evidence == "duplicate":
        rows.append(rows[-1])
    elif evidence == "unmeasured":
        rows[-2][7] = "?"
    with (path / "trials.tsv").open("w", newline="") as stream:
        csv.writer(stream, delimiter="\t").writerows(rows)
    if modify:
        modify(path)
    archive_io.archive(path, dest, dest.name.upper(), target, "a"*40, "clean", "test")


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
                if case == "errors":
                    with self.assertRaises(ValueError):
                        write_run(root / "b1", "improved", modify=invalidate)
                    continue
                write_run(root / "b1", "improved", modify=invalidate)
                write_run(root / "b2", "improved")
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

    def test_archive_matrix(self):
        with Path(__file__).with_name("archive.tsv").open() as stream:
            for kind, change, exists in list(csv.reader(stream, delimiter="\t"))[1:]:
                with self.subTest(kind=kind, change=change, exists=exists), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    path = root / kind.lower()
                    write_run(path, "improved")
                    if exists == "yes":
                        with self.assertRaises(FileExistsError):
                            archive_io.archive(root / (path.name + "-raw"), path, kind, "other", "b"*40, "clean", "test")
                    if change != "clean":
                        suffix = ".tsv" if change in ("targets", "trials") else ".txt"
                        (path / (change + suffix)).write_text("changed")
                        with self.assertRaises(ValueError):
                            archive_io.verify(path, kind)
                    else:
                        self.assertEqual(archive_io.verify(path, kind)[0], path.name)
                        with self.assertRaises(ValueError):
                            archive_io.verify(path, "B2" if kind == "B1" else "B1")

    def test_duplicate_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_run(root / "b1", "improved")
            archive_io.archive(root / "b1-raw", root / "b2", "B2", "other", "a"*40, "clean", "test")
            self.assertEqual(run_gate(root / "b1", root / "b2")[0], 2)

    def test_distinct_targets(self):
        missing = float("inf")
        rows = [("a", "win", [20]*8 + [missing]*2, [5]*10),
                ("b", "loss", [20] + [missing]*9, [missing]*10)]
        with redirect_stdout(io.StringIO()):
            self.assertFalse(replacement.assess("B1", rows))

    def test_fractional_times_and_error(self):
        for result, expected in (("output", 0), ("error", 2)):
            with tempfile.TemporaryDirectory() as tmp:
                def modify(path):
                    trials = path / "trials.tsv"
                    text = trials.read_text().replace("\t5\tb1", "\t0.005\tb1")
                    trials.write_text(text.replace("\toutput\t", f"\t{result}\t"))

                root = Path(tmp)
                write_run(root / "b1", "improved", modify=modify)
                write_run(root / "b2", "improved")
                self.assertEqual(run_gate(root / "b1", root / "b2")[0], expected)
                (root / "b1" / "manifest.json").unlink()
                self.assertEqual(run_gate(root / "b1", root / "b2")[0], 2)
