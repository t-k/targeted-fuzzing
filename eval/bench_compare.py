#!/usr/bin/env python3
"""libFuzzer vs libtf_fuzzer のスループットと検出性能を同条件で実測比較する。"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    "t1_nested_magic",
    "t2_memcmp_proto",
    "t3_tlv_parser",
    "t4_checksum_gate",
    "t5_switch_state",
]
EXECS_RE = re.compile(r"^stat::number_of_executed_units:\s*([0-9]+)\s*$", re.MULTILINE)


def build_pair(work: Path) -> tuple[Path, Path]:
    cc = os.environ.get("CC", "clang")
    base_flags = ["-std=c11", "-O2", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    lf_bin = work / "bench_lf"
    tf_bin = work / "bench_tf"
    tf_obj = work / "tf_fuzzer.o"
    tgt_obj = work / "bench_targets.o"

    subprocess.run(
        [cc, *base_flags, "-fsanitize=fuzzer", str(ROOT / "eval" / "bench_targets.c"), "-o", str(lf_bin)],
        check=True,
    )
    subprocess.run(
        [cc, "-std=c11", "-O2", "-g", "-pthread", f"-I{ROOT / 'engine'}", "-c", str(ROOT / "engine" / "tf_fuzzer.c"), "-o", str(tf_obj)],
        check=True,
    )
    subprocess.run(
        [cc, *base_flags, "-fsanitize=fuzzer-no-link", "-c", str(ROOT / "eval" / "bench_targets.c"), "-o", str(tgt_obj)],
        check=True,
    )
    subprocess.run(
        [cc, *base_flags, "-pthread", str(tf_obj), str(tgt_obj), "-o", str(tf_bin)],
        check=True,
    )
    return lf_bin, tf_bin


def run_one(binary: Path, is_tf: bool, target: str, seed: int, secs: int, runs: int, work: Path) -> tuple[bool, float, int]:
    d = work / f"run-{target}-{'tf' if is_tf else 'lf'}-{seed}"
    corp = d / "corpus"
    art = d / "art"
    corp.mkdir(parents=True, exist_ok=True)
    art.mkdir(parents=True, exist_ok=True)
    summary = d / "summary.json"
    cmd = [
        str(binary),
        f"-seed={seed}",
        f"-runs={runs}",
        f"-max_total_time={secs}",
        "-max_len=64",
        "-timeout=5",
        "-use_value_profile=1",
        "-print_final_stats=1",
        f"-artifact_prefix={art}/",
    ]
    if is_tf:
        cmd.append(f"-tf_summary={summary}")
    cmd.append(str(corp))

    env = os.environ.copy()
    env["TF_BENCH_TARGET"] = target
    env["ASAN_OPTIONS"] = "detect_leaks=0:allocator_may_return_null=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1"

    t0 = time.monotonic_ns()
    proc = subprocess.run(cmd, cwd=str(d), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=secs + 15)
    dt = (time.monotonic_ns() - t0) / 1e9
    stderr = proc.stderr.decode("utf-8", errors="replace")

    execs = 0
    found = False
    if is_tf:
        if not summary.is_file():
            raise RuntimeError(f"TF summary missing (rc={proc.returncode}): {stderr[-300:]}")
        sd = json.loads(summary.read_text(encoding="utf-8"))
        status = sd.get("status", "")
        execs = int(sd.get("execs", 0))
        art_path = sd.get("artifact_path", "")
        if status == "crash" and proc.returncode == 77 and art_path and Path(art_path).is_file():
            found = True
        elif status == "ok" and proc.returncode == 0 and not art_path:
            found = False
        else:
            raise RuntimeError(f"TF abnormal outcome: status={status} rc={proc.returncode} art={art_path}")
    else:
        m = list(EXECS_RE.finditer(stderr))
        if m:
            execs = int(m[-1].group(1))
        arts = [p for p in art.iterdir() if p.is_file() and p.name.startswith("crash-")]
        if proc.returncode == 0 and not arts:
            found = False
        elif proc.returncode != 0 and arts:
            found = True
        else:
            raise RuntimeError(f"LF abnormal outcome: rc={proc.returncode} arts={len(arts)} stderr={stderr[-300:]}")
    return found, dt, execs


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--secs", type=int, default=3)
    parser.add_argument("--runs", type=int, default=500000)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="tf-bench-") as td:
        work = Path(td)
        lf_bin, tf_bin = build_pair(work)

        # 1. Throughput benchmark (t6_throughput, 2s)
        _, lf_dt, lf_ex = run_one(lf_bin, False, "t6_throughput", 1, 2, 20000000, work)
        _, tf_dt, tf_ex = run_one(tf_bin, True, "t6_throughput", 1, 2, 20000000, work)
        print(f"THROUGHPUT (t6): libFuzzer={lf_ex/lf_dt:,.0f} exec/s ({lf_ex} in {lf_dt:.3f}s) | libtf_fuzzer={tf_ex/tf_dt:,.0f} exec/s ({tf_ex} in {tf_dt:.3f}s)")
        print()
        print(f"{'Target':<20} {'LF finds':>10} {'LF med(s)':>10} {'TF finds':>10} {'TF med(s)':>10}")
        print("-" * 66)

        lf_total = tf_total = 0
        for tgt in TARGETS:
            lf_times = []
            tf_times = []
            lf_hits = tf_hits = 0
            for s in range(1, args.trials + 1):
                ok, dt, _ = run_one(lf_bin, False, tgt, s, args.secs, args.runs, work)
                if ok:
                    lf_hits += 1
                    lf_times.append(dt)
                ok, dt, _ = run_one(tf_bin, True, tgt, s, args.secs, args.runs, work)
                if ok:
                    tf_hits += 1
                    tf_times.append(dt)
            lf_total += lf_hits
            tf_total += tf_hits
            lf_med = f"{statistics.median(lf_times):.4f}" if lf_times else "miss"
            tf_med = f"{statistics.median(tf_times):.4f}" if tf_times else "miss"
            print(f"{tgt:<20} {lf_hits:>4}/{args.trials:<5} {lf_med:>10} {tf_hits:>4}/{args.trials:<5} {tf_med:>10}")
        print("-" * 66)
        total_possible = len(TARGETS) * args.trials
        print(f"{'TOTAL':<20} {lf_total:>4}/{total_possible:<5} {'':>10} {tf_total:>4}/{total_possible:<5}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
