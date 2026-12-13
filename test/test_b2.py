import csv
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eval import b2, evidence, replacement  # noqa: E402


MOCK_DRIVER = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

mode = os.environ["MOCK_OUTCOME"]
engine = os.environ["MOCK_ENGINE"]

art_prefix = "./"
summary_path = None
positionals = []
for a in sys.argv[1:]:
    if a.startswith("-artifact_prefix="):
        art_prefix = a.split("=", 1)[1]
    elif a.startswith("-tf_summary="):
        summary_path = Path(a.split("=", 1)[1])
    elif not a.startswith("-"):
        positionals.append(a)

# Replay mode: single positional file
is_replay = len(positionals) == 1 and Path(positionals[0]).is_file()
if is_replay:
    if mode == "crash_repro":
        sys.stderr.write("TF_FUZZER: crash\\n")
        raise SystemExit(77)
    if mode == "timeout":
        sys.stderr.write("TF_FUZZER: timeout\\n")
        raise SystemExit(77)
    if mode == "crash_flaky":
        raise SystemExit(0)
    raise SystemExit(0)

if mode == "exec_error":
    if engine == "tf_plain" and summary_path:
        summary_path.write_text(json.dumps({"status": "error", "exit_code": 2, "elapsed_ns": 1000, "execs": 0, "artifact_path": ""}))
    raise SystemExit(2)

if mode == "none":
    if engine == "tf_plain" and summary_path:
        summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "elapsed_ns": 5000000, "execs": 100, "artifact_path": ""}))
    else:
        sys.stderr.write("stat::number_of_executed_units: 100\\n")
    raise SystemExit(0)

kind = "timeout" if mode == "timeout" else "crash"
art = Path(f"{art_prefix}{kind}-0123456789abcdef")
art.write_bytes(b"FUZZ")
if engine == "tf_plain" and summary_path:
    summary_path.write_text(json.dumps({"status": kind, "exit_code": 77, "elapsed_ns": 2000000, "execs": 12, "artifact_path": str(art)}))
else:
    sys.stderr.write("stat::number_of_executed_units: 12\\n")
raise SystemExit(77)
"""


class TestB2Runner(unittest.TestCase):
    def _make_mock_bin(self, path: Path) -> Path:
        path.write_text(MOCK_DRIVER, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_pict_matrix(self):
        pict_path = ROOT / "test" / "b2.tsv"
        with pict_path.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertGreaterEqual(len(rows), 7)

        for idx, row in enumerate(rows, 1):
            engine = row["Engine"]
            outcome = row["Outcome"]
            dest_exists = row["DestExists"] == "yes"
            with self.subTest(case=idx, engine=engine, outcome=outcome, dest_exists=dest_exists):
                with tempfile.TemporaryDirectory() as td:
                    base = Path(td)
                    mock = self._make_mock_bin(base / "mock_fuzz")
                    seed_dir = base / "seeds"
                    seed_dir.mkdir()
                    seed_file = seed_dir / "s0"
                    seed_file.write_bytes(b"seed-data")

                    cfg = {
                        "variants": [engine],
                        "trials": 1,
                        "runs": 50,
                        "secs": 5,
                        "jobs": 1,
                        "max_len": 64,
                        "targets": [
                            {
                                "id": f"b2:case-{idx}",
                                "label": f"bug-{idx}",
                                "binaries": {engine: str(mock)},
                                "env": {"MOCK_OUTCOME": outcome, "MOCK_ENGINE": engine},
                                "corpus": str(seed_dir),
                            }
                        ],
                    }
                    cfg_path = base / "b2.json"
                    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                    out_dir = base / "raw"
                    if dest_exists:
                        out_dir.mkdir()
                        with self.assertRaises(FileExistsError):
                            b2.run_benchmark(cfg_path, out_dir)
                        continue

                    b2.run_benchmark(cfg_path, out_dir)
                    # Original seed must be completely untouched
                    self.assertEqual(seed_file.read_bytes(), b"seed-data")
                    self.assertEqual(list(seed_dir.iterdir()), [seed_file])

                    with (out_dir / "trials.tsv").open("r", encoding="utf-8") as tf:
                        trial_rows = list(evidence.rows(tf))
                    self.assertEqual(len(trial_rows), 1)
                    got_result = trial_rows[0][3]
                    expected = {
                        "crash_repro": "property",
                        "crash_flaky": "flaky",
                        "timeout": "timeout",
                        "none": "none",
                        "exec_error": "error",
                    }[outcome]
                    self.assertEqual(got_result, expected)
                    if outcome == "exec_error":
                        self.assertTrue((out_dir / "errors").is_dir())
                    else:
                        self.assertFalse((out_dir / "errors").exists())

    def test_e2e_real_engine_b2_archive_and_replacement(self):
        """libtf_fuzzer実バイナリでB2を実行し、evidence.pyとreplacement.pyを通すE2E検証。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cc = os.environ.get("CC", "/usr/bin/clang")
            cflags = ["-std=c11", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
            obj_eng = base / "tf_fuzzer.o"
            obj_tgt = base / "target.o"
            bin_tf = base / "bug_tf"

            subprocess.run(
                [cc, *cflags, f"-I{ROOT / 'engine'}", "-c", str(ROOT / "engine" / "tf_fuzzer.c"), "-o", str(obj_eng)],
                check=True,
            )
            subprocess.run(
                [cc, *cflags, "-fsanitize=fuzzer-no-link", "-c", str(ROOT / "test" / "fuzzer_target.c"), "-o", str(obj_tgt)],
                check=True,
            )
            subprocess.run([cc, *cflags, str(obj_eng), str(obj_tgt), "-o", str(bin_tf)], check=True)

            # Use a slower mock baseline vs real libtf_fuzzer candidate across 10 trials
            bin_base = self._make_mock_bin(base / "base_slow")
            cfg = {
                "variants": ["lf_plain", "tf_plain"],
                "trials": 10,
                "runs": 50000,
                "secs": 10,
                "jobs": 2,
                "max_len": 64,
                "targets": [
                    {
                        "id": "b2:synth-fuzz",
                        "label": "synth:fuzz-magic",
                        "binaries": {"lf_plain": str(bin_base), "tf_plain": str(bin_tf)},
                        "env": {"TF_TEST_MODE": "crash_cov", "MOCK_OUTCOME": "none", "MOCK_ENGINE": "lf_plain"},
                    }
                ],
            }
            cfg_path = base / "b2.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            raw_b2 = base / "raw_b2"
            b2.run_benchmark(cfg_path, raw_b2)

            arch_b2 = base / "arch_b2"
            evidence.archive(
                raw_b2,
                arch_b2,
                "B2",
                dataset="b2-synth-test",
                revision="0" * 40,
                diff="clean",
                environment="test-env",
            )
            ds, files = evidence.verify(arch_b2, "B2")
            self.assertEqual(ds, "b2-synth-test")
            records = list(replacement.read_run(files, "lf_plain", "tf_plain"))
            self.assertEqual(len(records), 1)
            _, _, base_times, cand_times = records[0]
            self.assertEqual(len(base_times), 10)
            self.assertEqual(len(cand_times), 10)
            # Candidate (real libtf_fuzzer) should find the crash in all 10 trials and persist artifacts
            self.assertTrue(all(t < float("inf") for t in cand_times))
            self.assertTrue((raw_b2 / "artifacts" / "b2_synth-fuzz-tf_plain-1.input").is_file())

    def test_default_max_len_and_stderr_regex_filter(self):
        """max_len省略時の既定値動作とexpected_stderr_regex不一致の除外を確認する。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mock = self._make_mock_bin(base / "mock_fuzz")
            cfg = {
                "variants": ["tf_plain"],
                "trials": 1,
                "runs": 10,
                "secs": 5,
                "targets": [
                    {
                        "id": "b2:regex-miss",
                        "label": "bug-regex",
                        "binaries": {"tf_plain": str(mock)},
                        "env": {"MOCK_OUTCOME": "crash_repro", "MOCK_ENGINE": "tf_plain"},
                        "expected_stderr_regex": "SPECIFIC_BUG_SIGNATURE_NOT_PRESENT",
                    }
                ],
            }
            cfg_path = base / "b2.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            out_dir = base / "raw"
            b2.run_benchmark(cfg_path, out_dir)
            with (out_dir / "trials.tsv").open("r", encoding="utf-8") as tf:
                trial_rows = list(evidence.rows(tf))
            self.assertEqual(trial_rows[0][3], "flaky")


if __name__ == "__main__":
    unittest.main()
