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
from unittest import mock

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

        expected_prios = {
            "infection_limited": 100,
            "pattern_limited": 90,
            "unreached": 70,
            "propagation_limited": 40,
        }
        sample_entries = [(10 + i * 10, f"s_{i:03d}") for i in range(40)]
        for row in rows:
            mc = row["MutantClass"]
            sp = row["SharedPool"]
            po = row["ProbeOutcome"]
            bm = row["BudgetMode"]
            ss = row["SeedScale"]
            env_flags, init_prio = ct.strategy_for_class(mc)
            self.assertIn("TF_FEEDBACK", env_flags)
            self.assertIn("TF_I2S", env_flags)
            self.assertIn("TF_PROP", env_flags)
            self.assertEqual(init_prio, expected_prios[mc])
            if mc in ("pattern_limited", "propagation_limited"):
                self.assertEqual(env_flags["TF_PROP"], "1")
            self.assertIn(bm, ("normal", "tight"))

            probe_flags, probe_prio = ct.strategy_for_class(mc, stage="probe")
            self.assertEqual(probe_flags["TF_PROP"], "0")
            self.assertEqual(probe_prio, init_prio)

            t = ct.MutantTarget(
                id="m1", site="1", rule="1", op="2", param="0",
                label="a.c:10:1 foo: x < y", file_path="a.c", func_name="foo",
                mutant_class=mc,
                killed=(po == "killed_in_probe"),
                reached=10 if po in ("reached_only", "infected_div") else 0,
                infected=1 if po == "infected_div" else 0,
                best_level=64 if po == "infected_div" else (40 if po == "reached_only" else -1),
                prop_div=3 if po == "infected_div" else 0,
            )
            exp_flags = ct.exploit_env_for_target(t)
            if t.infected > 0 and not t.killed:
                self.assertEqual(exp_flags["TF_PROP"], "1")
            else:
                self.assertEqual(exp_flags["TF_PROP"], "0")

            if ss == "small":
                chosen = ct.select_probe_seed_names(sample_entries[:8], set(), limit=16)
                self.assertEqual(len(chosen), 8)
            elif ss == "large_no_excl":
                chosen = ct.select_probe_seed_names(sample_entries, set(), limit=16)
                self.assertEqual(len(chosen), 16)
                self.assertEqual(len(set(chosen)), 16)
            else:
                excl = {f"s_{i:03d}" for i in range(10)}
                chosen = ct.select_probe_seed_names(sample_entries, excl, limit=16)
                self.assertEqual(len(chosen), 16)
                self.assertTrue(excl.isdisjoint(chosen))

            if bm == "tight":
                with mock.patch.object(ct.subprocess, "run", side_effect=AssertionError("must not launch")):
                    ran = ct._run_target_slice(
                        t=t,
                        binary="/bin/true",
                        seed_dir=None,
                        shared_dirs=[],
                        env_flags=probe_flags,
                        secs=1,
                        runs=10,
                        max_len=64,
                        regressions_dir=Path("/tmp"),
                        share_dests=[],
                        seed_num=1,
                        deadline=time.monotonic() + 0.5,
                    )
                self.assertFalse(ran)

            p = ct.exploit_priority(t, has_shared_func=(sp == "same_func"), has_shared_file=(sp == "same_file"))
            if po == "killed_in_probe":
                self.assertEqual(p, -1)
            elif po == "infected_div":
                self.assertGreater(p, 150)

        # Boundary checks for select_probe_seed_names: limit=0, limit=1, len==limit, len==limit+1
        self.assertEqual(len(ct.select_probe_seed_names(sample_entries, set(), limit=0)), len(sample_entries))
        self.assertEqual(ct.select_probe_seed_names(sample_entries, set(), limit=1), ["s_000"])
        self.assertEqual(len(ct.select_probe_seed_names(sample_entries[:16], set(), limit=16)), 16)
        self.assertEqual(len(ct.select_probe_seed_names(sample_entries[:17], set(), limit=16)), 16)

        with self.assertRaises(ValueError):
            ct.strategy_for_class("infection_limited", stage="unknown")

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
                self.assertEqual(res["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)
                self.assertEqual(res["inconclusive_count"], 1)
                self.assertEqual(res["campaign_status"], "INCOMPLETE")
                self.assertEqual(ct.campaign_exit_code(res), ct.EXIT_INCOMPLETE)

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
                self.assertEqual(res2["per_target"][0]["status"], ct.STATUS_NOT_KILLED_WITHIN_BUDGET)
                self.assertEqual(res2["campaign_status"], "COMPLETE")
                self.assertEqual(ct.campaign_exit_code(res2), ct.EXIT_OK)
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
                    self.assertEqual(res["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)
                    self.assertEqual(res["inconclusive_count"], 1)
                    self.assertEqual(ct.campaign_exit_code(res), ct.EXIT_INCOMPLETE)
                    if beh == "hang_explore":
                        self.assertIn("parent_timeout", res["per_target"][0]["notes"])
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

    def test_probe_fast_path_and_exploit_prop_gating_and_seed_subset(self):
        recorder_script = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

site = os.environ.get("TF_SITE", "0")
orig_only = os.environ.get("TF_ORIG_ONLY", "0") == "1"
prop = os.environ.get("TF_PROP", "0")
log_path = Path(os.environ["RECORDER_LOG"])

art_prefix = "./"
summary_path = None
seed_num = 0
positionals = []
for a in sys.argv[1:]:
    if a.startswith("-artifact_prefix="):
        art_prefix = a.split("=", 1)[1]
    elif a.startswith("-tf_summary="):
        summary_path = Path(a.split("=", 1)[1])
    elif a.startswith("-seed="):
        seed_num = int(a.split("=", 1)[1])
    elif not a.startswith("-"):
        positionals.append(a)

# Single-file replay for kill verification
if len(positionals) == 1 and Path(positionals[0]).is_file():
    if orig_only:
        if summary_path:
            summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 1, "elapsed_ns": 1000, "artifact_path": ""}))
        raise SystemExit(0)
    if summary_path:
        summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 1, "elapsed_ns": 1000, "artifact_path": ""}))
    raise SystemExit(77)

seed_counts = []
seed_names = []
for p in positionals[1:]:
    d = Path(p)
    if d.is_dir():
        try:
            files = sorted(f.name for f in d.iterdir() if not f.is_symlink() and f.is_file())
        except OSError:
            continue
        seed_counts.append(len(files))
        seed_names.extend(files)
        # Adversarial target in Probe tries to delete/corrupt seeds inside the isolated probe_seeds dir
        if seed_num < 1000 and site == "10" and d.name == "probe_seeds" and files:
            try:
                (d / files[0]).unlink()
                (d / "tampered_by_site10").write_bytes(b"EVIL")
            except OSError:
                pass

with log_path.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps({
        "site": site,
        "seed_num": seed_num,
        "prop": prop,
        "seed_counts": seed_counts,
        "seed_names": seed_names,
    }) + "\\n")

# Stage 2 Exploit (seed_num >= 1000): kill each target immediately on its first Exploit slice
# so all 3 targets (10, 11, 12) deterministically reach Exploit without timing flake.
if seed_num >= 1000:
    art = Path(f"{art_prefix}crash-s{site}")
    art.write_bytes(b"KILL")
    sys.stderr.write("TF: runs=5 reached=5 infected=1 best=64 i2s_hits=0 i2s_pct=10 prop_div=1 prop_trunc=0 prop_checked=1\\n")
    if summary_path:
        summary_path.write_text(json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "elapsed_ns": 1000, "artifact_path": str(art)}))
    raise SystemExit(77)

# Stage 1 Probe:
# site 10: pattern_limited that observes infection in Probe -> Exploit must enable TF_PROP=1
# site 11: pattern_limited that observes NO infection in Probe -> Exploit must keep TF_PROP=0
# site 12: propagation_limited that observes infection in Probe -> Exploit must enable TF_PROP=1
if site in ("10", "12"):
    sys.stderr.write("TF: runs=50 reached=20 infected=5 best=64 i2s_hits=0 i2s_pct=10 prop_div=0 prop_trunc=0 prop_checked=%d\\n" % (5 if prop == "1" else 0))
else:
    sys.stderr.write("TF: runs=50 reached=20 infected=0 best=32 i2s_hits=0 i2s_pct=10 prop_div=0 prop_trunc=0 prop_checked=0\\n")

if summary_path:
    summary_path.write_text(json.dumps({"status": "ok", "exit_code": 0, "execs": 50, "elapsed_ns": 1000, "artifact_path": ""}))
raise SystemExit(0)
"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rec_bin = base / "rec_bin"
            rec_bin.write_text(recorder_script, encoding="utf-8")
            rec_bin.chmod(rec_bin.stat().st_mode | stat.S_IXUSR)
            log_file = base / "calls.jsonl"

            seed_dir = base / "seeds"
            seed_dir.mkdir()
            for i in range(60):
                (seed_dir / f"seed_{i:03d}").write_bytes(b"x" * (10 + i * 10))
            # Add dotfile, symlink, FIFO, and oversize file that must NOT consume Probe slots
            (seed_dir / ".hidden_tiny").write_bytes(b"a")
            secret = base / "outside"
            secret.write_bytes(b"SECRET")
            (seed_dir / "sym_bad").symlink_to(secret)
            os.mkfifo(seed_dir / "fifo_bad")
            (seed_dir / "oversize_bad").write_bytes(b"Z" * 2048)

            excl_list = ",".join(f"seed_{i:03d}" for i in range(15))
            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text(
                f"m10\t10\t1\t2\t0\t-\tsrc/a.c:10:1 fa: a < b\n"
                f"m11\t11\t1\t2\t0\t{excl_list}\tsrc/b.c:20:1 fb: c < d\n"
                f"m12\t12\t1\t2\t0\t-\tsrc/c.c:30:1 fc: e < f\n",
                encoding="utf-8",
            )
            survey_tsv = base / "survey.tsv"
            survey_tsv.write_text(
                _survey_row("m10", "10", 20, 5, 0, "src/a.c:10:1 fa: a < b")
                + _survey_row("m11", "11", 20, 5, 0, "src/b.c:20:1 fb: c < d")
                + _survey_row("m12", "12", 20, 5, 0, "src/c.c:30:1 fc: e < f"),
                encoding="utf-8",
            )
            flips_tsv = base / "flips.tsv"
            flips_tsv.write_text(
                _survey_row("f12", "12", 20, 20, 0, "src/c.c:30:1 fc: e < f"),
                encoding="utf-8",
            )

            # Validation checks for invalid parameters
            for bad_kwargs in (
                {"probe_seed_limit": -1},
                {"probe_secs": 0},
                {"exploit_slice_secs": 0},
            ):
                with self.assertRaises(ValueError):
                    ct.run_campaign(
                        targets_tsv=targets_tsv,
                        binary=str(rec_bin),
                        out_dir=base / f"out_bad_{next(iter(bad_kwargs))}",
                        total_budget_secs=2.0,
                        **bad_kwargs,
                    )

            old_log = os.environ.get("RECORDER_LOG")
            try:
                os.environ["RECORDER_LOG"] = str(log_file)
                res = ct.run_campaign(
                    targets_tsv=targets_tsv,
                    binary=str(rec_bin),
                    out_dir=base / "out_adapt",
                    total_budget_secs=10.0,
                    mode="adaptive",
                    seed_dir=seed_dir,
                    survey_tsv=survey_tsv,
                    flips_tsv=flips_tsv,
                    probe_secs=1,
                    exploit_slice_secs=1,
                    max_len=1024,
                    probe_seed_limit=12,
                )
            finally:
                if old_log is None:
                    os.environ.pop("RECORDER_LOG", None)
                else:
                    os.environ["RECORDER_LOG"] = old_log

            self.assertEqual(res["killed_count"], 3)
            calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 6)
            probe_calls = calls[:3]
            exploit_calls = calls[3:]

            for pc in probe_calls:
                self.assertEqual(pc["prop"], "0", f"Probe must use TF_PROP=0: {pc}")
                self.assertEqual(pc["seed_counts"][-1], 12, f"Probe must use subset of 12 seeds: {pc}")
                self.assertNotIn(".hidden_tiny", pc["seed_names"])
                self.assertNotIn("sym_bad", pc["seed_names"])
                self.assertNotIn("fifo_bad", pc["seed_names"])
                self.assertNotIn("oversize_bad", pc["seed_names"])
                # Subsequent probes must NOT see tampering performed by site 10
                self.assertNotIn("tampered_by_site10", pc["seed_names"])

            # site 12 ran after site 10 deleted seed_000 in its own isolated dir -> site 12 still sees seed_000
            m12_probe = next(pc for pc in probe_calls if pc["site"] == "12")
            self.assertIn("seed_000", m12_probe["seed_names"])

            # m11 excluded first 15 seeds: probe subset must not contain any of them, yet still have 12 seeds
            m11_probe = next(pc for pc in probe_calls if pc["site"] == "11")
            for i in range(15):
                self.assertNotIn(f"seed_{i:03d}", m11_probe["seed_names"])

            # m10 probe subset must include both smallest and larger seeds (stratified diversity)
            m10_probe = next(pc for pc in probe_calls if pc["site"] == "10")
            self.assertIn("seed_000", m10_probe["seed_names"])
            self.assertTrue(any(int(n.split("_")[1]) >= 40 for n in m10_probe["seed_names"]))

            # Stage 2 Exploit: all 3 sites must have run deterministically
            by_site_exp = {ec["site"]: ec for ec in exploit_calls}
            self.assertEqual(set(by_site_exp.keys()), {"10", "11", "12"})
            self.assertEqual(by_site_exp["10"]["prop"], "1")
            self.assertEqual(by_site_exp["12"]["prop"], "1")
            self.assertEqual(by_site_exp["11"]["prop"], "0")
            self.assertGreaterEqual(by_site_exp["10"]["seed_counts"][-1], 60)
            self.assertGreaterEqual(by_site_exp["12"]["seed_counts"][-1], 60)
            self.assertEqual(by_site_exp["11"]["seed_counts"][-1], 45)

            # Small valid set (<= limit) mixed with many oversize files must STILL materialize isolated
            # subset so oversize files cannot slip past probe_seed_limit
            mixed_dir = base / "mixed_seeds"
            mixed_dir.mkdir()
            for i in range(4):
                (mixed_dir / f"ok_{i}").write_bytes(b"ok")
            for i in range(20):
                (mixed_dir / f"big_{i}").write_bytes(b"B" * 2048)
            work_mixed = base / "work_mixed"
            work_mixed.mkdir()
            prep = ct._prepare_seed_dir(mixed_dir, set(), work_mixed, max_len=1024, seed_limit=12)
            self.assertIsNotNone(prep)
            self.assertNotEqual(prep, mixed_dir)
            self.assertEqual(sorted(p.name for p in prep.iterdir()), ["ok_0", "ok_1", "ok_2", "ok_3"])

            # probe_seed_limit=0 with no excluded seeds must NOT scan seed_dir at all
            targets_no_excl = base / "targets_no_excl.tsv"
            targets_no_excl.write_text("m10\t10\t1\t2\t0\t-\tsrc/a.c:10:1 fa: a < b\n", encoding="utf-8")
            log_file_unlim = base / "calls_unlim.jsonl"
            old_log = os.environ.get("RECORDER_LOG")
            try:
                os.environ["RECORDER_LOG"] = str(log_file_unlim)
                with mock.patch.object(ct, "_scan_seed_entries", side_effect=AssertionError("should not scan")):
                    ct.run_campaign(
                        targets_tsv=targets_no_excl,
                        binary=str(rec_bin),
                        out_dir=base / "out_unlim",
                        total_budget_secs=5.0,
                        mode="adaptive",
                        seed_dir=seed_dir,
                        survey_tsv=survey_tsv,
                        flips_tsv=flips_tsv,
                        probe_secs=1,
                        exploit_slice_secs=1,
                        max_len=1024,
                        probe_seed_limit=0,
                    )
            finally:
                if old_log is None:
                    os.environ.pop("RECORDER_LOG", None)
                else:
                    os.environ["RECORDER_LOG"] = old_log

            unlim_calls = [json.loads(line) for line in log_file_unlim.read_text(encoding="utf-8").splitlines()]
            self.assertGreaterEqual(len(unlim_calls), 1)
            self.assertGreaterEqual(unlim_calls[0]["seed_counts"][-1], 60)

            # Exact max_len boundary: st_size == max_len is included, st_size == max_len + 1 is excluded
            bound_dir = base / "bound_seeds"
            bound_dir.mkdir()
            (bound_dir / "exact_ok").write_bytes(b"A" * 1024)
            (bound_dir / "plus1_over").write_bytes(b"B" * 1025)
            scanned = ct._scan_seed_entries(bound_dir, max_len=1024)
            self.assertEqual(scanned, [(1024, "exact_ok")])

            # probe_seed_limit=1 boundary check (distinguishes >0 vs >1)
            work_lim1 = base / "work_lim1"
            work_lim1.mkdir()
            prep1 = ct._prepare_seed_dir(seed_dir, set(), work_lim1, max_len=1024, seed_limit=1)
            self.assertIsNotNone(prep1)
            self.assertEqual(sorted(p.name for p in prep1.iterdir()), ["seed_000"])

            log_file_lim1 = base / "calls_lim1.jsonl"
            old_log = os.environ.get("RECORDER_LOG")
            try:
                os.environ["RECORDER_LOG"] = str(log_file_lim1)
                ct.run_campaign(
                    targets_tsv=targets_no_excl,
                    binary=str(rec_bin),
                    out_dir=base / "out_lim1",
                    total_budget_secs=5.0,
                    mode="adaptive",
                    seed_dir=seed_dir,
                    survey_tsv=survey_tsv,
                    flips_tsv=flips_tsv,
                    probe_secs=1,
                    exploit_slice_secs=1,
                    max_len=1024,
                    probe_seed_limit=1,
                )
            finally:
                if old_log is None:
                    os.environ.pop("RECORDER_LOG", None)
                else:
                    os.environ["RECORDER_LOG"] = old_log
            lim1_calls = [json.loads(line) for line in log_file_lim1.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(lim1_calls[0]["seed_counts"][-1], 1)

            # Missing seed_dir and regular-file seed_dir must NOT raise under default probe_seed_limit=64
            not_a_dir = base / "regular_file_as_seed"
            not_a_dir.write_bytes(b"hello")
            for bad_sd, tag in ((base / "does_not_exist", "missing"), (not_a_dir, "regfile")):
                log_f = base / f"calls_{tag}.jsonl"
                old_log = os.environ.get("RECORDER_LOG")
                try:
                    os.environ["RECORDER_LOG"] = str(log_f)
                    res_ns = ct.run_campaign(
                        targets_tsv=targets_no_excl,
                        binary=str(rec_bin),
                        out_dir=base / f"out_{tag}",
                        total_budget_secs=5.0,
                        mode="adaptive",
                        seed_dir=bad_sd,
                        survey_tsv=survey_tsv,
                        flips_tsv=flips_tsv,
                        probe_secs=1,
                        exploit_slice_secs=1,
                        max_len=1024,
                    )
                finally:
                    if old_log is None:
                        os.environ.pop("RECORDER_LOG", None)
                    else:
                        os.environ["RECORDER_LOG"] = old_log
                self.assertEqual(res_ns["killed_count"], 1)

            # All targets having excluded_seeds must skip building the unexcluded prebuilt cache
            targets_all_excl = base / "targets_all_excl.tsv"
            targets_all_excl.write_text(f"m11\t11\t1\t2\t0\t{excl_list}\tsrc/b.c:20:1 fb: c < d\n", encoding="utf-8")
            log_all_excl = base / "calls_all_excl.jsonl"
            old_log = os.environ.get("RECORDER_LOG")
            try:
                os.environ["RECORDER_LOG"] = str(log_all_excl)
                with mock.patch.object(ct, "_load_seed_bytes", side_effect=AssertionError("cache unused")):
                    ct.run_campaign(
                        targets_tsv=targets_all_excl,
                        binary=str(rec_bin),
                        out_dir=base / "out_all_excl",
                        total_budget_secs=5.0,
                        mode="adaptive",
                        seed_dir=seed_dir,
                        survey_tsv=survey_tsv,
                        flips_tsv=flips_tsv,
                        probe_secs=1,
                        exploit_slice_secs=1,
                        max_len=1024,
                        probe_seed_limit=12,
                    )
            finally:
                if old_log is None:
                    os.environ.pop("RECORDER_LOG", None)
                else:
                    os.environ["RECORDER_LOG"] = old_log

            # _scan_seed_entries must abort immediately when deadline is already reached,
            # and stop calling next(it) once clock reaches deadline
            self.assertEqual(
                ct._scan_seed_entries(seed_dir, max_len=1024, deadline=time.monotonic() - 1.0),
                [],
            )

            # Backslash in filename must be filtered during scan so it never consumes a Probe slot
            bs_dir = base / "bs_seeds"
            bs_dir.mkdir()
            (bs_dir / "a\\b").write_bytes(b"1")
            (bs_dir / "valid_seed").write_bytes(b"12345")
            work_bs = base / "work_bs"
            work_bs.mkdir()
            prep_bs = ct._prepare_seed_dir(bs_dir, set(), work_bs, max_len=1024, seed_limit=1)
            self.assertIsNotNone(prep_bs)
            self.assertEqual(sorted(p.name for p in prep_bs.iterdir()), ["valid_seed"])

            # Unreadable seed_dir (or deleted after scan) must not crash adaptive campaign
            unreadable_dir = base / "unreadable_seeds"
            unreadable_dir.mkdir()
            (unreadable_dir / "s1").write_bytes(b"x")
            unreadable_dir.chmod(0o000)
            try:
                log_unr = base / "calls_unr.jsonl"
                old_log = os.environ.get("RECORDER_LOG")
                try:
                    os.environ["RECORDER_LOG"] = str(log_unr)
                    res_unr = ct.run_campaign(
                        targets_tsv=targets_no_excl,
                        binary=str(rec_bin),
                        out_dir=base / "out_unr",
                        total_budget_secs=5.0,
                        mode="adaptive",
                        seed_dir=unreadable_dir,
                        survey_tsv=survey_tsv,
                        flips_tsv=flips_tsv,
                        probe_secs=1,
                        exploit_slice_secs=1,
                        max_len=1024,
                    )
                finally:
                    if old_log is None:
                        os.environ.pop("RECORDER_LOG", None)
                    else:
                        os.environ["RECORDER_LOG"] = old_log
                self.assertEqual(res_unr["killed_count"], 1)
            finally:
                unreadable_dir.chmod(0o700)

            # Fake scandir iterator verifies next() is NOT called again once deadline is hit
            pulled = 0

            class _FakeEntry:
                def __init__(self, name: str):
                    self.name = name

                def stat(self, follow_symlinks: bool = False):
                    return os.stat(seed_dir / "seed_000")

            class _FakeScanDir:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def __iter__(self):
                    return self

                def __next__(self):
                    nonlocal pulled
                    pulled += 1
                    if pulled > 5:
                        raise StopIteration
                    return _FakeEntry(f"seed_{pulled:03d}")

            # 1st call (entry guard): 100.0 < 101.0; 2nd call (iter 1): 100.0; 3rd call (iter 2): 105.0 >= 101.0
            fake_times = iter([100.0, 100.0, 105.0])
            with mock.patch.object(ct.os, "scandir", return_value=_FakeScanDir()), mock.patch.object(
                ct.time, "monotonic", side_effect=lambda: next(fake_times, 105.0)
            ):
                partial = ct._scan_seed_entries(seed_dir, max_len=1024, deadline=101.0)
            self.assertEqual(pulled, 1)
            self.assertEqual(len(partial), 1)

            # Short total budget (1.5s): prep_deadline reserves >=1.0s so first Probe still launches
            launched = []
            clock = [100.0]

            def _slow_scan(*args, **kwargs):
                # Advance clock up to prep_deadline (100.5)
                clock[0] = kwargs.get("deadline", 100.5)
                return []

            def _fake_slice(**kwargs):
                launched.append(kwargs["t"].id)
                kwargs["t"].killed = True
                kwargs["t"].status = ct.STATUS_KILLED_VERIFIED
                return True

            with mock.patch.object(ct.time, "monotonic", side_effect=lambda: clock[0]), mock.patch.object(
                ct, "_scan_seed_entries", side_effect=_slow_scan
            ), mock.patch.object(ct, "_run_target_slice", side_effect=_fake_slice):
                ct.run_campaign(
                    targets_tsv=targets_no_excl,
                    binary=str(rec_bin),
                    out_dir=base / "out_short_budget",
                    total_budget_secs=1.5,
                    mode="adaptive",
                    seed_dir=seed_dir,
                    survey_tsv=survey_tsv,
                    flips_tsv=flips_tsv,
                    probe_secs=1,
                    exploit_slice_secs=1,
                    max_len=1024,
                    probe_seed_limit=64,
                )
            self.assertEqual(launched, ["m10"])

    def test_pict_campaign_status_and_input_validation(self):
        pict_path = ROOT / "test" / "campaign_status.tsv"
        with pict_path.open("r", encoding="utf-8") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        self.assertGreaterEqual(len(rows), 16)

        outcome_map = {
            "not_run": ct.STATUS_NOT_RUN,
            "ok_valid": ct.STATUS_NOT_KILLED_WITHIN_BUDGET,
            "ok_missing_summary": ct.STATUS_INCONCLUSIVE,
            "ok_bad_status": ct.STATUS_INCONCLUSIVE,
            "parent_timeout": ct.STATUS_INCONCLUSIVE,
            "crash_verified": ct.STATUS_KILLED_VERIFIED,
            "crash_repro_fail": ct.STATUS_INCONCLUSIVE,
            "engine_err": ct.STATUS_ENGINE_ERROR,
        }
        # Independent oracle (does NOT call ct._merge_target_status)
        rank = {
            ct.STATUS_NOT_RUN: 0,
            ct.STATUS_NOT_KILLED_WITHIN_BUDGET: 1,
            ct.STATUS_INCONCLUSIVE: 2,
            ct.STATUS_ENGINE_ERROR: 3,
            ct.STATUS_KILLED_VERIFIED: 4,
        }

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            dummy_bin = base / "dummy_bin"
            dummy_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            dummy_bin.chmod(0o755)

            for idx, row in enumerate(rows):
                iv = row["InputValidity"]
                s1 = row["Slice1"]
                s2 = row["Slice2"]

                if iv != "valid":
                    bad_tsv = base / f"bad_{idx}.tsv"
                    if iv == "dup_id":
                        bad_tsv.write_text(
                            "a01\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"
                            "a01\t2\t1\t2\t0\t-\tsrc/a.c:2:1 f: x > y\n",
                            encoding="utf-8",
                        )
                    elif iv == "filename_collision":
                        bad_tsv.write_text(
                            "a/1\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"
                            "a:1\t2\t1\t2\t0\t-\tsrc/a.c:2:1 f: x > y\n",
                            encoding="utf-8",
                        )
                    elif iv == "malformed_row":
                        bad_tsv.write_text(
                            "a01\t1\t1\t2\n",
                            encoding="utf-8",
                        )
                    elif iv == "bad_id":
                        bad_tsv.write_text(
                            "..\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n",
                            encoding="utf-8",
                        )
                    with self.assertRaises(ValueError):
                        ct.load_targets(bad_tsv, None, None)
                    out_err = base / f"out_err_{idx}"
                    rc = ct.main(
                        [
                            "--targets", str(bad_tsv),
                            "--binary", str(dummy_bin),
                            "--out", str(out_err),
                            "--total-budget-secs", "2",
                        ]
                    )
                    self.assertEqual(rc, ct.EXIT_INPUT_ERROR)
                    self.assertFalse(out_err.exists())
                    continue

                t = ct.MutantTarget(
                    id=f"m_{idx}",
                    site="1",
                    rule="1",
                    op="2",
                    param="0",
                    label="a.c:1:1 f: x < y",
                    file_path="a.c",
                    func_name="f",
                )
                expected = ct.STATUS_NOT_RUN
                for sl in (s1, s2):
                    if sl in ("none", "not_run"):
                        continue
                    nxt = outcome_map[sl]
                    if rank[nxt] > rank[expected]:
                        expected = nxt

                # Simulate slice transitions via _run_target_slice with mocked subprocess.run
                reg_dir = base / f"reg_{idx}"
                for sl_idx, sl in enumerate((s1, s2)):
                    if sl == "none":
                        continue
                    if sl == "not_run":
                        with mock.patch.object(ct.subprocess, "run", side_effect=AssertionError("must not run")):
                            ct._run_target_slice(
                                t=t,
                                binary=str(dummy_bin),
                                seed_dir=None,
                                shared_dirs=[],
                                env_flags={},
                                secs=1,
                                runs=10,
                                max_len=64,
                                regressions_dir=reg_dir,
                                share_dests=[],
                                seed_num=sl_idx + 1,
                                deadline=time.monotonic() + 0.5,
                            )
                        continue

                    def _make_fake_run(kind: str):
                        def _fake_run(cmd, cwd, env, stdout, stderr, timeout):
                            summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                            art_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-artifact_prefix="))
                            is_repro = Path(cmd[-1]).is_file()
                            if kind == "parent_timeout":
                                raise ct.subprocess.TimeoutExpired(cmd=cmd, timeout=timeout, stderr=b"")
                            if kind == "engine_err":
                                return ct.subprocess.CompletedProcess(cmd, 2, b"", b"bad flag\n")
                            if kind == "ok_valid":
                                Path(summary_arg).write_text(
                                    json.dumps({"status": "ok", "exit_code": 0, "execs": 10}),
                                    encoding="utf-8",
                                )
                                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                            if kind == "ok_missing_summary":
                                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                            if kind == "ok_bad_status":
                                Path(summary_arg).write_text(
                                    json.dumps({"status": "interrupted", "exit_code": 130, "execs": 10}),
                                    encoding="utf-8",
                                )
                                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                            if kind == "crash_verified":
                                if is_repro:
                                    if env.get("TF_ORIG_ONLY") == "1":
                                        Path(summary_arg).write_text(
                                            json.dumps({"status": "ok", "exit_code": 0, "execs": 1}),
                                            encoding="utf-8",
                                        )
                                        return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                                    Path(summary_arg).write_text(
                                        json.dumps({"status": "crash", "exit_code": 77, "execs": 1}),
                                        encoding="utf-8",
                                    )
                                    return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                                art_file = Path(f"{art_arg}crash-1")
                                art_file.write_bytes(b"BOOM")
                                Path(summary_arg).write_text(
                                    json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "artifact_path": str(art_file)}),
                                    encoding="utf-8",
                                )
                                return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                            if kind == "crash_repro_fail":
                                if is_repro:
                                    # Original fails -> repro_orig_failed
                                    Path(summary_arg).write_text(
                                        json.dumps({"status": "crash", "exit_code": 77, "execs": 1}),
                                        encoding="utf-8",
                                    )
                                    return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                                art_file = Path(f"{art_arg}crash-1")
                                art_file.write_bytes(b"BOOM")
                                Path(summary_arg).write_text(
                                    json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "artifact_path": str(art_file)}),
                                    encoding="utf-8",
                                )
                                return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                            raise AssertionError(f"unexpected kind: {kind}")
                        return _fake_run

                    with mock.patch.object(ct.subprocess, "run", side_effect=_make_fake_run(sl)):
                        ct._run_target_slice(
                            t=t,
                            binary=str(dummy_bin),
                            seed_dir=None,
                            shared_dirs=[],
                            env_flags={},
                            secs=1,
                            runs=10,
                            max_len=64,
                            regressions_dir=reg_dir,
                            share_dests=[],
                            seed_num=sl_idx + 1,
                            deadline=time.monotonic() + 5.0,
                        )

                self.assertEqual(t.status, expected, f"row {idx}: {row} -> {t.status} != {expected}")
                self.assertEqual(t.killed, expected == ct.STATUS_KILLED_VERIFIED)

    def test_cli_exit_codes_and_witness_no_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            dummy_bin = base / "dummy_bin"
            dummy_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            dummy_bin.chmod(0o755)
            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text(
                "# comment line\n\n"
                "a01\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n",
                encoding="utf-8",
            )

            # 1. Budget 0.5s -> NOT_RUN, attempts=0, CLI exit 3
            out_not_run = base / "out_not_run"
            rc = ct.main(
                [
                    "--targets", str(targets_tsv),
                    "--binary", str(dummy_bin),
                    "--out", str(out_not_run),
                    "--total-budget-secs", "0.5",
                    "--mode", "baseline",
                ]
            )
            self.assertEqual(rc, ct.EXIT_INCOMPLETE)
            s_nr = json.loads((out_not_run / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(s_nr["campaign_status"], "INCOMPLETE")
            self.assertEqual(s_nr["not_run_count"], 1)
            self.assertEqual(s_nr["per_target"][0]["status"], ct.STATUS_NOT_RUN)
            self.assertEqual(s_nr["per_target"][0]["attempts"], 0)

            # 2. rc=0 with missing summary -> INCONCLUSIVE, CLI exit 3
            out_missing = base / "out_missing"
            rc = ct.main(
                [
                    "--targets", str(targets_tsv),
                    "--binary", str(dummy_bin),
                    "--out", str(out_missing),
                    "--total-budget-secs", "2",
                    "--mode", "baseline",
                ]
            )
            self.assertEqual(rc, ct.EXIT_INCOMPLETE)
            s_ms = json.loads((out_missing / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(s_ms["inconclusive_count"], 1)
            self.assertEqual(s_ms["not_killed_count"], 0)
            self.assertEqual(s_ms["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)
            self.assertIn("missing_or_invalid_explore_summary", s_ms["per_target"][0]["notes"])

            # 3. Engine error (rc=2) -> ENGINE_ERROR, CLI exit 1
            err_bin = base / "err_bin"
            err_bin.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
            err_bin.chmod(0o755)
            out_eng = base / "out_eng"
            rc = ct.main(
                [
                    "--targets", str(targets_tsv),
                    "--binary", str(err_bin),
                    "--out", str(out_eng),
                    "--total-budget-secs", "2",
                    "--mode", "baseline",
                ]
            )
            self.assertEqual(rc, ct.EXIT_ENGINE_ERROR)
            s_ee = json.loads((out_eng / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(s_ee["campaign_status"], "ENGINE_ERROR")
            self.assertEqual(s_ee["engine_errors"], 1)
            self.assertEqual(s_ee["per_target"][0]["status"], ct.STATUS_ENGINE_ERROR)

            # 4. Mixed ENGINE_ERROR + NOT_RUN -> CLI exit 1 takes precedence
            targets_two = base / "targets_two.tsv"
            targets_two.write_text(
                "a01\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"
                "a02\t2\t1\t2\t0\t-\tsrc/a.c:2:1 f: x > y\n",
                encoding="utf-8",
            )
            calls_mixed = [0]

            def _mixed_run(cmd, cwd, env, stdout, stderr, timeout):
                calls_mixed[0] += 1
                return ct.subprocess.CompletedProcess(cmd, 2, b"", b"")

            out_mixed = base / "out_mixed"
            with mock.patch.object(ct.subprocess, "run", side_effect=_mixed_run):
                # Use baseline with budget=2s and force second target to see <1s remaining
                real_mono = time.monotonic
                base_t = real_mono()
                ticks = iter([base_t, base_t, base_t, base_t, base_t, base_t + 1.5, base_t + 1.5])
                with mock.patch.object(ct.time, "monotonic", side_effect=lambda: next(ticks, base_t + 1.5)):
                    rc = ct.main(
                        [
                            "--targets", str(targets_two),
                            "--binary", str(err_bin),
                            "--out", str(out_mixed),
                            "--total-budget-secs", "2",
                            "--mode", "baseline",
                        ]
                    )
            self.assertEqual(rc, ct.EXIT_ENGINE_ERROR)
            s_mx = json.loads((out_mixed / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(s_mx["status_counts"][ct.STATUS_ENGINE_ERROR], 1)
            self.assertEqual(s_mx["status_counts"][ct.STATUS_NOT_RUN], 1)

            # 5. Witness exclusive creation (xb): pre-existing file must NOT be overwritten
            reg_dir = base / "preexisting_reg"
            reg_dir.mkdir()
            existing = reg_dir / "a01.input"
            existing.write_bytes(b"ORIGINAL_WITNESS")
            t_dup = ct.MutantTarget(
                id="a01", site="1", rule="1", op="2", param="0",
                label="src/a.c:1:1 f: x < y", file_path="src/a.c", func_name="f",
            )
            mock_bin = _write_mock(base)
            ran = ct._run_target_slice(
                t=t_dup,
                binary=str(mock_bin),
                seed_dir=None,
                shared_dirs=[],
                env_flags={},
                secs=1,
                runs=10,
                max_len=64,
                regressions_dir=reg_dir,
                share_dests=[],
                seed_num=1,
                deadline=time.monotonic() + 5.0,
            )
            self.assertFalse(ran)
            self.assertFalse(t_dup.killed)
            self.assertEqual(t_dup.status, ct.STATUS_INCONCLUSIVE)
            self.assertIn("witness_exists", t_dup.notes)
            self.assertEqual(existing.read_bytes(), b"ORIGINAL_WITNESS")

            # 6. Empty required field, leading-dot ID, invalid/out-of-range numeric fields, and case-insensitive collision
            for name, content in (
                ("empty_field.tsv", "a01\t\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"),
                ("dot_id.tsv", ".hidden\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"),
                ("trailing_site.tsv", "a01\t1oops\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"),
                ("neg_rule.tsv", "a01\t1\t-1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"),
                ("overflow_op.tsv", "a01\t1\t1\t4294967296\t0\t-\tsrc/a.c:1:1 f: x < y\n"),
                ("bad_hex_param.tsv", "a01\t1\t1\t2\t0xZZ\t-\tsrc/a.c:1:1 f: x < y\n"),
                ("overflow_param.tsv", "a01\t1\t1\t2\t10000000000000000\t-\tsrc/a.c:1:1 f: x < y\n"),
                (
                    "case_collision.tsv",
                    "A01\t1\t1\t2\t0\t-\tsrc/a.c:1:1 f: x < y\n"
                    "a01\t2\t1\t2\t0\t-\tsrc/a.c:2:1 f: x > y\n",
                ),
            ):
                p = base / name
                p.write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError) as cm:
                    ct.load_targets(p, None, None)
                self.assertRegex(str(cm.exception), r":[12]:")

            # Valid hex param (e.g., deadbeef) must be accepted
            hex_ok = base / "hex_ok.tsv"
            hex_ok.write_text("h01\t1\t1\t2\tdeadbeef\t-\tsrc/a.c:1:1 f: x < y\n", encoding="utf-8")
            self.assertEqual(len(ct.load_targets(hex_ok, None, None)), 1)

            # 7. Non-executable binary rejected with CLI exit 2 before creating --out
            non_exec = base / "non_exec_bin"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            non_exec.chmod(0o644)
            out_non_exec = base / "out_non_exec"
            rc = ct.main(
                [
                    "--targets", str(targets_tsv),
                    "--binary", str(non_exec),
                    "--out", str(out_non_exec),
                    "--total-budget-secs", "2",
                ]
            )
            self.assertEqual(rc, ct.EXIT_INPUT_ERROR)
            self.assertFalse(out_non_exec.exists())

            # 8. Subprocess OSError during explore, repro_orig, and repro_mut -> ENGINE_ERROR with summary preserved
            for stage in ("explore", "repro_orig", "repro_mut"):
                out_os = base / f"out_oserr_{stage}"

                def _make_oserr_run(fail_stage: str):
                    def _run(cmd, cwd, env, stdout, stderr, timeout):
                        summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                        art_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-artifact_prefix="))
                        is_repro = Path(cmd[-1]).is_file()
                        if not is_repro:
                            if fail_stage == "explore":
                                raise PermissionError(13, "Permission denied")
                            art_file = Path(f"{art_arg}crash-1")
                            art_file.write_bytes(b"BOOM")
                            Path(summary_arg).write_text(
                                json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "artifact_path": str(art_file)}),
                                encoding="utf-8",
                            )
                            return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                        if env.get("TF_ORIG_ONLY") == "1":
                            if fail_stage == "repro_orig":
                                raise FileNotFoundError(2, "No such file")
                            Path(summary_arg).write_text(
                                json.dumps({"status": "ok", "exit_code": 0, "execs": 1}),
                                encoding="utf-8",
                            )
                            return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                        if fail_stage == "repro_mut":
                            raise FileNotFoundError(2, "No such file")
                        raise AssertionError("unreachable")
                    return _run

                with mock.patch.object(ct.subprocess, "run", side_effect=_make_oserr_run(stage)):
                    rc = ct.main(
                        [
                            "--targets", str(targets_tsv),
                            "--binary", str(dummy_bin),
                            "--out", str(out_os),
                            "--total-budget-secs", "2",
                            "--mode", "baseline",
                        ]
                    )
                self.assertEqual(rc, ct.EXIT_ENGINE_ERROR, f"stage={stage}")
                s_os = json.loads((out_os / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(s_os["engine_errors"], 1)
                self.assertEqual(s_os["per_target"][0]["status"], ct.STATUS_ENGINE_ERROR)

            # 9. Boolean exit_code (false == 0 in Python) must be rejected as INCONCLUSIVE even with valid execs
            def _bool_exit_run(cmd, cwd, env, stdout, stderr, timeout):
                summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                Path(summary_arg).write_text(
                    json.dumps({"status": "ok", "exit_code": False, "execs": 1}),
                    encoding="utf-8",
                )
                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")

            out_bool = base / "out_bool_exit"
            with mock.patch.object(ct.subprocess, "run", side_effect=_bool_exit_run):
                rc = ct.main(
                    [
                        "--targets", str(targets_tsv),
                        "--binary", str(dummy_bin),
                        "--out", str(out_bool),
                        "--total-budget-secs", "2",
                        "--mode", "baseline",
                    ]
                )
            self.assertEqual(rc, ct.EXIT_INCOMPLETE)
            s_bl = json.loads((out_bool / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(s_bl["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)

            # 10. Witness write failure leaves no partial final file or temp file
            fail_reg = base / "fail_reg"
            fail_reg.mkdir()
            t_wfail = ct.MutantTarget(
                id="w01", site="1", rule="1", op="2", param="0",
                label="src/a.c:1:1 f: x < y", file_path="src/a.c", func_name="f",
            )
            with mock.patch.object(ct.os, "link", side_effect=OSError(28, "No space left")):
                ran = ct._run_target_slice(
                    t=t_wfail,
                    binary=str(mock_bin),
                    seed_dir=None,
                    shared_dirs=[],
                    env_flags={},
                    secs=1,
                    runs=10,
                    max_len=64,
                    regressions_dir=fail_reg,
                    share_dests=[],
                    seed_num=1,
                    deadline=time.monotonic() + 5.0,
                )
            self.assertFalse(ran)
            self.assertEqual(t_wfail.status, ct.STATUS_INCONCLUSIVE)
            self.assertEqual(list(fail_reg.iterdir()), [])

            # 11. Deeply nested JSON summary must NOT raise RecursionError; classified as INCONCLUSIVE (exit 3)
            deep_json = "[" * 2000 + "]" * 2000
            for stage in ("explore", "repro_orig", "repro_mut"):
                out_deep = base / f"out_deep_{stage}"

                def _make_deep_run(bad_stage: str):
                    def _run(cmd, cwd, env, stdout, stderr, timeout):
                        summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                        art_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-artifact_prefix="))
                        is_repro = Path(cmd[-1]).is_file()
                        if not is_repro:
                            if bad_stage == "explore":
                                Path(summary_arg).write_text(deep_json, encoding="utf-8")
                                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                            art_file = Path(f"{art_arg}crash-1")
                            art_file.write_bytes(b"BOOM")
                            Path(summary_arg).write_text(
                                json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "artifact_path": str(art_file)}),
                                encoding="utf-8",
                            )
                            return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                        if env.get("TF_ORIG_ONLY") == "1":
                            if bad_stage == "repro_orig":
                                Path(summary_arg).write_text(deep_json, encoding="utf-8")
                                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                            Path(summary_arg).write_text(
                                json.dumps({"status": "ok", "exit_code": 0, "execs": 1}),
                                encoding="utf-8",
                            )
                            return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                        Path(summary_arg).write_text(deep_json, encoding="utf-8")
                        return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                    return _run

                with mock.patch.object(ct.subprocess, "run", side_effect=_make_deep_run(stage)):
                    rc = ct.main(
                        [
                            "--targets", str(targets_tsv),
                            "--binary", str(dummy_bin),
                            "--out", str(out_deep),
                            "--total-budget-secs", "2",
                            "--mode", "baseline",
                        ]
                    )
                self.assertEqual(rc, ct.EXIT_INCOMPLETE, f"deep json stage={stage}")
                s_dp = json.loads((out_deep / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(s_dp["engine_errors"], 0)
                self.assertEqual(s_dp["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)

            # 12. Untrusted child status string containing '_oserror:' must NOT misclassify as ENGINE_ERROR
            def _spoof_status_run(cmd, cwd, env, stdout, stderr, timeout):
                summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                Path(summary_arg).write_text(
                    json.dumps({"status": "foo_oserror:1", "exit_code": 0, "execs": 1}),
                    encoding="utf-8",
                )
                return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")

            out_spoof = base / "out_spoof"
            with mock.patch.object(ct.subprocess, "run", side_effect=_spoof_status_run):
                rc = ct.main(
                    [
                        "--targets", str(targets_tsv),
                        "--binary", str(dummy_bin),
                        "--out", str(out_spoof),
                        "--total-budget-secs", "2",
                        "--mode", "baseline",
                    ]
                )
            self.assertEqual(rc, ct.EXIT_INCOMPLETE)
            s_sp = json.loads((out_spoof / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(s_sp["engine_errors"], 0)
            self.assertEqual(s_sp["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)

            # 13. Invalid --runs / --max-len (below lower bound and above engine upper bound) rejected with CLI exit 2
            for flag, val in (
                ("--runs", "0"),
                ("--runs", "-2"),
                ("--runs", str(ct.MAX_ENGINE_RUNS + 1)),
                ("--max-len", "0"),
                ("--max-len", str(ct.MAX_ENGINE_LEN + 1)),
            ):
                out_inv = base / f"out_inv_{flag.lstrip('-')}_{val}"
                rc = ct.main(
                    [
                        "--targets", str(targets_tsv),
                        "--binary", str(dummy_bin),
                        "--out", str(out_inv),
                        "--total-budget-secs", "2",
                        flag, val,
                    ]
                )
                self.assertEqual(rc, ct.EXIT_INPUT_ERROR)
                self.assertFalse(out_inv.exists())

            # 13b. CSV field size overflow rejected as input error (CLI exit 2) without traceback
            oversize_tsv = base / "oversize_field.tsv"
            oversize_tsv.write_text(
                "a01\t1\t1\t2\t0\t-\t" + ("x" * (csv.field_size_limit() + 16)) + "\n",
                encoding="utf-8",
            )
            out_csv_err = base / "out_csv_err"
            rc = ct.main(
                [
                    "--targets", str(oversize_tsv),
                    "--binary", str(dummy_bin),
                    "--out", str(out_csv_err),
                    "--total-budget-secs", "2",
                ]
            )
            self.assertEqual(rc, ct.EXIT_INPUT_ERROR)
            self.assertFalse(out_csv_err.exists())

            # 13c. Repro engine config error (rc=2) in repro_orig and repro_mut -> ENGINE_ERROR (CLI exit 1)
            for stage in ("repro_orig", "repro_mut"):
                out_repro_rc = base / f"out_repro_rc2_{stage}"

                def _make_repro_rc2_run(bad_stage: str):
                    def _run(cmd, cwd, env, stdout, stderr, timeout):
                        summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                        art_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-artifact_prefix="))
                        is_repro = Path(cmd[-1]).is_file()
                        if not is_repro:
                            art_file = Path(f"{art_arg}crash-1")
                            art_file.write_bytes(b"BOOM")
                            Path(summary_arg).write_text(
                                json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "artifact_path": str(art_file)}),
                                encoding="utf-8",
                            )
                            return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                        if env.get("TF_ORIG_ONLY") == "1":
                            if bad_stage == "repro_orig":
                                return ct.subprocess.CompletedProcess(cmd, 2, b"", b"bad flag\n")
                            Path(summary_arg).write_text(
                                json.dumps({"status": "ok", "exit_code": 0, "execs": 1}),
                                encoding="utf-8",
                            )
                            return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                        return ct.subprocess.CompletedProcess(cmd, 2, b"", b"bad flag\n")
                    return _run

                with mock.patch.object(ct.subprocess, "run", side_effect=_make_repro_rc2_run(stage)):
                    rc = ct.main(
                        [
                            "--targets", str(targets_tsv),
                            "--binary", str(dummy_bin),
                            "--out", str(out_repro_rc),
                            "--total-budget-secs", "2",
                            "--mode", "baseline",
                        ]
                    )
                self.assertEqual(rc, ct.EXIT_ENGINE_ERROR, f"repro rc=2 stage={stage}")
                s_rr = json.loads((out_repro_rc / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(s_rr["engine_errors"], 1)
                self.assertEqual(s_rr["per_target"][0]["status"], ct.STATUS_ENGINE_ERROR)

            # 14. Parent TF_ORIG_ONLY=1 must be overridden to 0 for explore and repro_mut, and 1 only for repro_orig
            seen_orig_only = []

            def _orig_env_run(cmd, cwd, env, stdout, stderr, timeout):
                summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                art_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-artifact_prefix="))
                is_repro = Path(cmd[-1]).is_file()
                seen_orig_only.append((is_repro, env.get("TF_ORIG_ONLY")))
                if not is_repro:
                    art_file = Path(f"{art_arg}crash-1")
                    art_file.write_bytes(b"BOOM")
                    Path(summary_arg).write_text(
                        json.dumps({"status": "crash", "exit_code": 77, "execs": 5, "artifact_path": str(art_file)}),
                        encoding="utf-8",
                    )
                    return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")
                if env.get("TF_ORIG_ONLY") == "1":
                    Path(summary_arg).write_text(
                        json.dumps({"status": "ok", "exit_code": 0, "execs": 1}),
                        encoding="utf-8",
                    )
                    return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                Path(summary_arg).write_text(
                    json.dumps({"status": "crash", "exit_code": 77, "execs": 1}),
                    encoding="utf-8",
                )
                return ct.subprocess.CompletedProcess(cmd, 77, b"", b"")

            old_orig = os.environ.get("TF_ORIG_ONLY")
            try:
                os.environ["TF_ORIG_ONLY"] = "1"
                out_env = base / "out_env_override"
                with mock.patch.object(ct.subprocess, "run", side_effect=_orig_env_run):
                    rc = ct.main(
                        [
                            "--targets", str(targets_tsv),
                            "--binary", str(dummy_bin),
                            "--out", str(out_env),
                            "--total-budget-secs", "2",
                            "--mode", "baseline",
                        ]
                    )
                self.assertEqual(rc, ct.EXIT_OK)
                self.assertEqual(seen_orig_only, [(False, "0"), (True, "1"), (True, "0")])
            finally:
                if old_orig is None:
                    os.environ.pop("TF_ORIG_ONLY", None)
                else:
                    os.environ["TF_ORIG_ONLY"] = old_orig

            # 15. Zero/missing/bool execs in explore or repro must be INCONCLUSIVE (and never save witness)
            for tag, bad_execs in (("zero", 0), ("bool", True), ("missing", None)):
                out_ex = base / f"out_execs_{tag}"

                def _make_execs_run(val):
                    def _run(cmd, cwd, env, stdout, stderr, timeout):
                        summary_arg = next(a.split("=", 1)[1] for a in cmd if a.startswith("-tf_summary="))
                        payload = {"status": "ok", "exit_code": 0}
                        if val is not None:
                            payload["execs"] = val
                        Path(summary_arg).write_text(json.dumps(payload), encoding="utf-8")
                        return ct.subprocess.CompletedProcess(cmd, 0, b"", b"")
                    return _run

                with mock.patch.object(ct.subprocess, "run", side_effect=_make_execs_run(bad_execs)):
                    rc = ct.main(
                        [
                            "--targets", str(targets_tsv),
                            "--binary", str(dummy_bin),
                            "--out", str(out_ex),
                            "--total-budget-secs", "2",
                            "--mode", "baseline",
                        ]
                    )
                self.assertEqual(rc, ct.EXIT_INCOMPLETE, f"execs={tag}")
                s_ex = json.loads((out_ex / "summary.json").read_text(encoding="utf-8"))
                self.assertEqual(s_ex["per_target"][0]["status"], ct.STATUS_INCONCLUSIVE)

    def test_stack_overflow_mutant_killed_verified_with_real_engine(self) -> None:
        """M1: Infinite recursion mutant compiled with libtf_fuzzer must be KILLED_VERIFIED, not ENGINE_ERROR."""
        tf_cc = ROOT / "bin" / "tf-cc"
        if not tf_cc.is_file():
            self.skipTest("bin/tf-cc not found")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "so_mutant.c"
            bin_path = base / "so_mutant"
            src.write_text(
                """
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile uint8_t g_sink;

__attribute__((noinline))
static uint8_t recurse_forever(const uint8_t *data, size_t size, unsigned depth) {
  volatile uint8_t buf[1024];
  buf[depth & 1023u] = size ? data[0] : (uint8_t)depth;
  g_sink ^= buf[depth & 1023u];
  uint8_t sub = recurse_forever(data, size, depth + 1u);
  g_sink ^= buf[0];
  return (uint8_t)(sub ^ buf[depth & 1023u]);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *orig = getenv("TF_ORIG_ONLY");
  if (orig && strcmp(orig, "1") == 0) {
    return 0;
  }
  g_sink ^= recurse_forever(data, size, 0);
  return 0;
}
""",
                encoding="utf-8",
            )
            cp = ct.subprocess.run(
                [str(tf_cc), "-std=c11", "-O1", "-g", "-fsanitize=fuzzer", str(src), "-o", str(bin_path)],
                stdout=ct.subprocess.PIPE,
                stderr=ct.subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)

            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text("m_so\t1\t0\t0\t0\tso_fn\t0\n", encoding="utf-8")
            out_dir = base / "out_so"
            rc = ct.main(
                [
                    "--targets", str(targets_tsv),
                    "--binary", str(bin_path),
                    "--out", str(out_dir),
                    "--total-budget-secs", "10",
                    "--mode", "baseline",
                ]
            )
            self.assertEqual(rc, ct.EXIT_OK)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["campaign_status"], "COMPLETE")
            self.assertEqual(summary["engine_errors"], 0)
            self.assertEqual(summary["killed_count"], 1)
            self.assertEqual(summary["per_target"][0]["status"], ct.STATUS_KILLED_VERIFIED)
            self.assertTrue((out_dir / "regressions" / "m_so.input").is_file())

    def test_real_engine_infinite_loop_mutant_killed_by_timeout(self) -> None:
        tf_cc = Path(__file__).resolve().parents[1] / "bin" / "tf-cc"
        if not tf_cc.is_file():
            self.skipTest("bin/tf-cc not found")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "hang_target.c"
            bin_path = base / "hang_target"
            src.write_text(
                """#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile uint64_t g_spin;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  (void)data;
  (void)size;
  const char *orig = getenv("TF_ORIG_ONLY");
  if (orig && strcmp(orig, "1") == 0) {
    return 0;
  }
  for (;;) {
    g_spin++;
  }
  return 0;
}
""",
                encoding="utf-8",
            )
            cp = ct.subprocess.run(
                [str(tf_cc), "-std=c11", "-O1", "-g", "-fsanitize=fuzzer", str(src), "-o", str(bin_path)],
                stdout=ct.subprocess.PIPE,
                stderr=ct.subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)

            targets_tsv = base / "targets.tsv"
            targets_tsv.write_text("m_hang\t1\t0\t0\t0\thang_fn\t0\n", encoding="utf-8")
            out_dir = base / "out_hang"
            rc = ct.main(
                [
                    "--targets", str(targets_tsv),
                    "--binary", str(bin_path),
                    "--out", str(out_dir),
                    "--total-budget-secs", "15",
                    "--mode", "baseline",
                ]
            )
            self.assertEqual(rc, ct.EXIT_OK)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["campaign_status"], "COMPLETE")
            self.assertEqual(summary["engine_errors"], 0)
            self.assertEqual(summary["killed_count"], 1)
            self.assertEqual(summary["per_target"][0]["status"], ct.STATUS_KILLED_VERIFIED)
            self.assertTrue(summary["per_target"][0]["killed"])
            self.assertTrue((out_dir / "regressions" / "m_hang.input").is_file())


if __name__ == "__main__":
    unittest.main()
