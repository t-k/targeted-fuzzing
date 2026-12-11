import csv
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from eval import report


def trial(target, variant, result, execs, seconds, number=1):
    return (target, variant, number, result, execs, 0, 0, seconds, target)


def render(rows, metric):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "trials.tsv"
        with path.open("w", newline="") as stream:
            csv.writer(stream, delimiter="\t", lineterminator="\n").writerows(rows)
        output = io.StringIO()
        with patch.object(sys, "argv", ["report.py", str(path), "base", metric]):
            with redirect_stdout(output):
                report.main()
        return output.getvalue().splitlines()


class ReportTests(unittest.TestCase):
    def test_result_and_measurement_combinations(self):
        values = {"measured": "17", "unknown": "?", "empty": ""}
        with Path(__file__).with_name("report.tsv").open(newline="") as stream:
            cases = list(csv.DictReader(stream, delimiter="\t"))
        for case in cases:
            with self.subTest(**case):
                result, metric, measurement = case["Result"], case["Metric"], case["Value"]
                value = values[measurement]
                execs, seconds = (value, "91") if metric == "execs" else ("91", value)
                lines = render([trial("target", "base", result, execs, seconds)], metric)
                if result in ("output", "property", "timeout", "stateful"):
                    kills = "1/1"
                    median = "17" if measurement == "measured" else "n/a"
                else:
                    kills = "0/1"
                    median = ">budget"
                self.assertIn(f"target\tbase\t{kills}\t{median}\t", lines)
                self.assertIn(f"base\t1\t-\t{kills}\t-", lines)

    def test_missing_measurements_skip_only_affected_comparisons(self):
        rows = [
            trial("missing-base", "base", "output", "?", 1),
            trial("missing-base", "new", "output", 5, 1),
            trial("missing-new", "base", "none", 99, 1),
            trial("missing-new", "new", "timeout", "?", 1),
            trial("missing-new", "new", "output", 20, 1, number=2),
            trial("complete", "base", "none", "?", 1),
            trial("complete", "new", "output", 10, 1),
        ]
        lines = render(rows, "execs")
        self.assertIn("missing-base\tnew\t1/1\t5\tn/a\tn/a", lines)
        self.assertIn("missing-new\tnew\t2/2\tn/a\tn/a\tn/a", lines)
        self.assertIn("complete\tnew\t1/1\t10\t1.00\t1.000", lines)
        self.assertIn("new\t0\t0\t1", lines)
        self.assertIn("new\t1\t1.000\t4/4\t1.000", lines)

    def test_pooled_counts_remain_without_a_comparable_baseline(self):
        lines = render([
            trial("target", "base", "none", 100, 1),
            trial("target", "new", "stateful", "?", 1),
            trial("unpaired", "new", "property", 8, 1),
        ], "execs")
        self.assertIn("unpaired\tnew\t1/1\t8\t", lines)
        self.assertIn("base\t1\t-\t0/1\t-", lines)
        self.assertIn("new\t0\t-\t2/2\t-", lines)
