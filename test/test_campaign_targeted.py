from __future__ import annotations

import csv
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from eval import campaign_targeted as ct  # noqa: E402


MOCK_TARGET = """#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path

site = os.environ.get("TF_SITE", "0")
orig_only = os.environ.get("TF_ORIG_ONLY", "0") == "1"
prop = os.environ.get("TF_PROP", "0") == "1"
behavior = os.environ.get("MOCK_BEHAVIOR", "")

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

# Replay single file
if len(positionals) == 1 and Path(positionals[0]).is_file():
    if behavior == "hang_repro_orig" and orig_only:
        time.sleep(5)
    if behavior == "hang_repro_mut" and not orig_only:
        time.sleep(5)
    if orig_only:
        if summary_path:
            summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 1, "elapsed_ns": 1000, "artifact_path": ""}))
        raise SystemExit(0)
    data = Path(positionals[0]).read_bytes()
    killed = (
        (site == "1" and b"REACH_FN" in data)
        or (site == "2" and b"REACH_FN" in data)
        or (site == "3" and prop and b"PROP_HIT" in data)
    )
    if killed:
        if summary_path:
            summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 1, "elapsed_ns": 1000, "artifact_path": ""}))
        raise SystemExit(77)
    raise SystemExit(0)

if behavior == "hang_explore":
    time.sleep(5)

out_corp = Path(positionals[0])
seed_dirs = [Path(p) for p in positionals[1:]]
has_reach_seed = False
for sd in seed_dirs:
    if sd.is_dir():
        for f in sd.iterdir():
            if not f.is_symlink() and f.is_file() and b"REACH_FN" in f.read_bytes():
                has_reach_seed = True

if behavior == "bad_artifact":
    # Write artifact outside art_dir
    escaped = out_corp.parent / "escaped_file"
    escaped.write_bytes(b"REACH_FN_PAYLOAD")
    if summary_path:
        summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "elapsed_ns": 1000, "artifact_path": str(escaped)}))
    raise SystemExit(77)

if behavior == "poison_corpus":
    # Put a symlink and an oversize file in out_corp
    secret = out_corp.parent / "secret.txt"
    secret.write_bytes(b"SECRET_DO_NOT_HARVEST")
    (out_corp / "sym").symlink_to(secret)
    (out_corp / "huge").write_bytes(b"A" * 5000)
    (out_corp / "good").write_bytes(b"GOOD_SMALL")
    if summary_path:
        summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 1, "elapsed_ns": 1000, "artifact_path": ""}))
    raise SystemExit(0)

if site == "1":
    (out_corp / "discovered_reach").write_bytes(b"REACH_FN_PAYLOAD")
    art = Path(f"{art_prefix}crash-site1")
    art.write_bytes(b"REACH_FN_PAYLOAD")
    sys.stderr.write("TF: runs=10 reached=5 infected=2 best=64 i2s_hits=1 i2s_pct=40 prop_div=0 prop_trunc=0\\n")
    if summary_path:
        summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 10, "elapsed_ns": 1000000, "artifact_path": str(art)}))
    raise SystemExit(77)

if site == "2":
    if has_reach_seed:
        art = Path(f"{art_prefix}crash-site2")
        art.write_bytes(b"REACH_FN_PAYLOAD")
        sys.stderr.write("TF: runs=5 reached=3 infected=1 best=64 i2s_hits=1 i2s_pct=40 prop_div=0 prop_trunc=0\\n")
        if summary_path:
            summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "elapsed_ns": 1000000, "artifact_path": str(art)}))
        raise SystemExit(77)
    sys.stderr.write("TF: runs=100 reached=0 infected=0 best=-1 i2s_hits=0 i2s_pct=15 prop_div=0 prop_trunc=0\\n")
    if summary_path:
        summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 100, "elapsed_ns": 1000000, "artifact_path": ""}))
    raise SystemExit(0)

if site == "3":
    if prop:
        art = Path(f"{art_prefix}crash-site3")
        art.write_bytes(b"PROP_HIT")
        sys.stderr.write("TF: runs=20 reached=10 infected=5 best=64 i2s_hits=2 i2s_pct=40 prop_div=4 prop_trunc=0\\n")
        if summary_path:
            summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 20, "elapsed_ns": 1000000, "artifact_path": str(art)}))
        raise SystemExit(77)
    sys.stderr.write("TF: runs=100 reached=10 infected=5 best=64 i2s_hits=0 i2s_pct=15 prop_div=0 prop_trunc=0\\n")
    if summary_path:
        summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 100, "elapsed_ns": 1000000, "artifact_path": ""}))
    raise SystemExit(0)

sys.stderr.write("TF: runs=100 reached=50 infected=20 best=64 i2s_hits=0 i2s_pct=5 prop_div=0 prop_trunc=0 prop_checked=%d\\n" % (20 if prop else 0))
if summary_path:
    summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 100, "elapsed_ns": 1000000, "artifact_path": ""}))
raise SystemExit(0)
"""


def _write_mock(base: Path) -> Path:
    mock_bin = base / "mock_tf_kill"
    mock_bin.write_text(MOCK_TARGET, encoding="utf-8")
    mock_bin.chmod(mock_bin.stat().st_mode | stat.S_IXUSR)
    return mock_bin


def _survey_row(mid: str, site: str, reached: int, infected: int, killed: int, label: str) -> str:
    return f"{mid}\t{site}\t1\t2\t0\t{reached}\t{infected}\t{killed}\t0\t0\t0\t0\t0\t{label}\n"


class TestCampaignTargeted(unittest.TestCase):
    def test_pict_strategy_and_priority(self):
        pict_path = ROOT / "test" / "prop_campaign.tsv"
        with pict_path.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertGreaterEqual(len(rows), 6)

        for row in rows:
            mc = row["MutantClass"]
            sp = row["SharedPool"]
            po = row["ProbeOutcome"]
            bm = row["BudgetMode"]
            env_flags, init_prio = ct.strategy_for_class(mc)
            self.assertIn("TF_FEEDBACK", env_flags)
            self.assertIn("TF_I2S", env_flags)
            self.assertIn("TF_PROP", env_flags)
            self.assertGreater(init_prio, 0)
            if mc in ("pattern_limited", "propagation_limited"):
                self.assertEqual(env_flags["TF_PROP"], "1")
            self.assertIn(bm, ("normal", "tight"))

            t = ct.MutantTarget(
                id="m1", site="1", rule="1", op="2", param="0",
                label="a.c:10:1 foo: x < y", file_path="a.c", func_name="foo",
                mutant_class=mc,
                killed=(po == "killed_in_probe"),
                reached=10 if po in ("reached_only", "infected_div") else 0,
                infected=5 if po == "infected_div" else 0,
                best_level=64 if po == "infected_div" else (40 if po == "reached_only" else -1),
                prop_div=3 if po == "infected_div" else 0,
            )
            p = ct.exploit_priority(t, has_shared_func=(sp == "same_func"), has_shared_file=(sp == "same_file"))
            if po == "killed_in_probe":
                self.assertEqual(p, -1)
            elif po == "infected_div":
                self.assertGreater(p, 150)

    def test_load_targets_14col_survey_and_flip_same_site(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text(
                "m1605a\t1605\t1\t2\t0\t-\tsrc/a.c:10:1 fn_a: x < y\n"
                "m1605b\t1605\t2\t3\t0\t-\tsrc/a.c:10:1 fn_a: x < y\n"
                "m_prop\t2000\t1\t2\t0\t-\tsrc/b.c:20:1 fn_b: u == v\n"
                "m_unreach\t3000\t1\t2\t0\t-\tsrc/c.c:30:1 fn_c: p != q\n"
                "m_nosurvey_flip\t4000\t1\t2\t0\t-\tsrc/d.c:40:1 fn_d: r < s\n",
                encoding="utf-8",
            )
            survey_tsv = base / "survey.tsv"
            survey_tsv.write_text(
                _survey_row("m1605a", "1605", reached=50, infected=27, killed=0, label="src/a.c:10:1 fn_a: x < y")
                + _survey_row("m1605b", "1605", reached=50, infected=0, killed=0, label="src/a.c:10:1 fn_a: x < y")
                + _survey_row("m_prop", "2000", reached=10, infected=5, killed=0, label="src/b.c:20:1 fn_b: u == v")
                + _survey_row("m_unreach", "3000", reached=0, infected=0, killed=0, label="src/c.c:30:1 fn_c: p != q")
                + _survey_row("m_nosurvey_flip", "4000", reached=10, infected=0, killed=0, label="src/d.c:40:1 fn_d: r < s"),
                encoding="utf-8",
            )
            flips_tsv = base / "flips.tsv"
            flips_tsv.write_text(
                _survey_row("f1605", "1605", reached=50, infected=50, killed=5, label="src/a.c:10:1 fn_a: x < y")
                + _survey_row("f2000", "2000", reached=10, infected=10, killed=0, label="src/b.c:20:1 fn_b: u == v")
                + _survey_row("f4000", "4000", reached=10, infected=0, killed=0, label="src/d.c:40:1 fn_d: r < s"),
                encoding="utf-8",
            )
            targets = {t.id: t for t in ct.load_targets(targets_tsv, survey_tsv, flips_tsv)}
            self.assertEqual(targets["m1605a"].mutant_class, "pattern_limited")
            self.assertEqual(targets["m1605b"].mutant_class, "infection_limited")
            self.assertEqual(targets["m_prop"].mutant_class, "propagation_limited")
            self.assertEqual(targets["m_unreach"].mutant_class, "unreached")
            # flip had infected=0 -> NOT classified as propagation_limited
            self.assertEqual(targets["m_nosurvey_flip"].mutant_class, "infection_limited")

    def test_adaptive_beats_baseline_and_relative_paths(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mock_bin = _write_mock(base)
            seed_dir = base / "seeds"
            seed_dir.mkdir()
            (seed_dir / "s0").write_bytes(b"INIT")

            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text(
                "m1\t1\t1\t2\t0\t-\tsrc/parser.c:10:1 parse_expr: a < b\n"
                "m2\t2\t1\t2\t0\t-\tsrc/parser.c:25:1 parse_expr: c < d\n"
                "m3\t3\t1\t2\t0\t-\tsrc/lower.c:50:1 lower_stmt: e == f\n"
                "m4\t4\t1\t2\t0\t-\tsrc/lower.c:90:1 lower_stmt: g != h\n",
                encoding="utf-8",
            )
            survey_tsv = base / "survey.tsv"
            survey_tsv.write_text(
                _survey_row("m1", "1", 10, 0, 0, "src/parser.c:10:1 parse_expr: a < b")
                + _survey_row("m2", "2", 0, 0, 0, "src/parser.c:25:1 parse_expr: c < d")
                + _survey_row("m3", "3", 10, 5, 0, "src/lower.c:50:1 lower_stmt: e == f")
                + _survey_row("m4", "4", 50, 20, 0, "src/lower.c:90:1 lower_stmt: g != h"),
                encoding="utf-8",
            )
            flips_tsv = base / "flips.tsv"
            flips_tsv.write_text(
                _survey_row("f1", "1", 10, 10, 3, "src/parser.c:10:1 parse_expr: a < b")
                + _survey_row("f3", "3", 10, 10, 2, "src/lower.c:50:1 lower_stmt: e == f")
                + _survey_row("f4", "4", 50, 50, 0, "src/lower.c:90:1 lower_stmt: g != h"),
                encoding="utf-8",
            )

            old_cwd = os.getcwd()
            try:
                os.chdir(base)
                res_base = ct.run_campaign(
                    targets_tsv=Path("targets.tsv"),
                    binary="./mock_tf_kill",
                    out_dir=Path("out_base"),
                    total_budget_secs=8.0,
                    mode="baseline",
                    seed_dir=Path("seeds"),
                    survey_tsv=Path("survey.tsv"),
                    flips_tsv=Path("flips.tsv"),
                )
                res_adapt = ct.run_campaign(
                    targets_tsv=Path("targets.tsv"),
                    binary="./mock_tf_kill",
                    out_dir=Path("out_adapt"),
                    total_budget_secs=8.0,
                    mode="adaptive",
                    seed_dir=Path("seeds"),
                    survey_tsv=Path("survey.tsv"),
                    flips_tsv=Path("flips.tsv"),
                    probe_secs=1,
                    exploit_slice_secs=1,
                )
            finally:
                os.chdir(old_cwd)

            self.assertEqual(res_base["killed_count"], 1)
            self.assertEqual(res_base["oracle_or_equiv_candidates"], [])
            self.assertEqual(res_adapt["killed_count"], 3)
            self.assertEqual(set(res_adapt["killed_ids"]), {"m1", "m2", "m3"})
            self.assertIn("m4", res_adapt["oracle_or_equiv_candidates"])
            self.assertEqual(res_adapt["engine_errors"], 0)
            for mid in ("m1", "m2", "m3"):
                self.assertTrue((base / "out_adapt" / "regressions" / f"{mid}.input").is_file())

    def test_security_rejects_escaped_artifact_symlink_and_oversize(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mock_bin = _write_mock(base)
            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text("m1\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n", encoding="utf-8")

            old_env = os.environ.get("MOCK_BEHAVIOR")
            try:
                os.environ["MOCK_BEHAVIOR"] = "bad_artifact"
                res = ct.run_campaign(
                    targets_tsv=targets_tsv,
                    binary=str(mock_bin),
                    out_dir=base / "out_bad_art",
                    total_budget_secs=3.0,
                    mode="adaptive",
                    probe_secs=1,
                )
                self.assertEqual(res["killed_count"], 0)
                self.assertIn("artifact_rejected", res["per_target"][0]["notes"])

                os.environ["MOCK_BEHAVIOR"] = "poison_corpus"
                res2 = ct.run_campaign(
                    targets_tsv=targets_tsv,
                    binary=str(mock_bin),
                    out_dir=base / "out_poison",
                    total_budget_secs=3.0,
                    mode="adaptive",
                    probe_secs=1,
                    max_len=1024,
                )
                self.assertEqual(res2["killed_count"], 0)
                # Shared pool must contain ONLY GOOD_SMALL, neither SECRET nor 5000-byte file
                shared_files = [p for p in (base / "out_poison" / "shared").rglob("*") if p.is_file()]
                self.assertGreaterEqual(len(shared_files), 1)
                for sf in shared_files:
                    self.assertEqual(sf.read_bytes(), b"GOOD_SMALL")
            finally:
                if old_env is None:
                    os.environ.pop("MOCK_BEHAVIOR", None)
                else:
                    os.environ["MOCK_BEHAVIOR"] = old_env

    def test_strict_deadline_on_hanging_explore_and_repro(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mock_bin = _write_mock(base)
            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text("m1\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n", encoding="utf-8")

            old_env = os.environ.get("MOCK_BEHAVIOR")
            try:
                for beh in ("hang_explore", "hang_repro_orig", "hang_repro_mut"):
                    os.environ["MOCK_BEHAVIOR"] = beh
                    out_d = base / f"out_{beh}"
                    t0 = time.monotonic()
                    res = ct.run_campaign(
                        targets_tsv=targets_tsv,
                        binary=str(mock_bin),
                        out_dir=out_d,
                        total_budget_secs=1.5,
                        mode="adaptive",
                        probe_secs=1,
                    )
                    dt = time.monotonic() - t0
                    self.assertLess(dt, 3.0, f"{beh} exceeded strict deadline: {dt:.2f}s")
                    self.assertTrue((out_d / "summary.json").is_file())
                    self.assertEqual(res["killed_count"], 0)
            finally:
                if old_env is None:
                    os.environ.pop("MOCK_BEHAVIOR", None)
                else:
                    os.environ["MOCK_BEHAVIOR"] = old_env

    def test_non_finite_budget_and_excluded_seed_and_fifo(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mock_bin = _write_mock(base)
            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text("m2\t2\t1\t2\t0\tgood_seed\tsrc/a.c:1:1 f: x < y\n", encoding="utf-8")
            seed_dir = base / "seeds"
            seed_dir.mkdir()
            (seed_dir / "good_seed").write_bytes(b"REACH_FN_PAYLOAD")
            (seed_dir / "other_seed").write_bytes(b"PLAIN")

            for bad_budget in (float("inf"), float("nan"), -1.0, 0.0):
                with self.assertRaises(ValueError):
                    ct.run_campaign(
                        targets_tsv=targets_tsv,
                        binary=str(mock_bin),
                        out_dir=base / "out_bad",
                        total_budget_secs=bad_budget,
                    )

            # good_seed is excluded in row[5], so site 2 must NOT see REACH_FN_PAYLOAD and must NOT kill
            res = ct.run_campaign(
                targets_tsv=targets_tsv,
                binary=str(mock_bin),
                out_dir=base / "out_excl",
                total_budget_secs=2.0,
                mode="baseline",
                seed_dir=seed_dir,
            )
            self.assertEqual(res["killed_count"], 0)

            # Verify _prepare_seed_dir copies kept seeds as REGULAR files (not symlinks!)
            # so O_NOFOLLOW in libtf_fuzzer loads them, while excluding excluded seeds.
            work_check = base / "work_check"
            work_check.mkdir()
            filtered = ct._prepare_seed_dir(seed_dir, {"good_seed"}, work_check, max_len=4096)
            self.assertIsNotNone(filtered)
            self.assertFalse((filtered / "good_seed").exists())
            kept = filtered / "other_seed"
            self.assertTrue(kept.is_file())
            self.assertFalse(kept.is_symlink())
            self.assertEqual(kept.read_bytes(), b"PLAIN")

            # Also verify kept seed actually triggers site 2 when a DIFFERENT seed is excluded
            targets_kept = base / "targets_kept.tsv"
            targets_kept.write_text("m2\t2\t1\t2\t0\tother_seed\tsrc/a.c:1:1 f: x < y\n", encoding="utf-8")
            res_kept = ct.run_campaign(
                targets_tsv=targets_kept,
                binary=str(mock_bin),
                out_dir=base / "out_kept",
                total_budget_secs=2.0,
                mode="baseline",
                seed_dir=seed_dir,
            )
            self.assertEqual(res_kept["killed_count"], 1)

            # FIFO inside a directory FD must be rejected without blocking
            fifo_dir = base / "fifo_dir"
            fifo_dir.mkdir()
            os.mkfifo(fifo_dir / "pipe")
            dfd = ct._open_dir_fd(fifo_dir)
            try:
                self.assertIsNone(ct._read_bounded_from_dirfd(dfd, "pipe", 1024))
            finally:
                os.close(dfd)


if __name__ == "__main__":
    unittest.main()
