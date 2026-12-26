#!/usr/bin/env python3
"""docs/compatibility.mdとdocs/reliability.mdの全項目を実測検証し、証跡JSONを出力する。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import signal
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_cmd(cmd: list[str], env: dict[str, str], cwd: Path, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def build_binaries(work: Path) -> tuple[Path, Path, Path, str]:
    cc = os.environ.get("CC", "clang")
    ver = subprocess.check_output([cc, "--version"], text=True).splitlines()[0]
    base = ["-std=c11", "-O2", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]

    lf_bin = work / "target_lf"
    tf_bin = work / "target_tf"
    tf_custom = work / "custom_tf"
    tf_obj = work / "tf_fuzzer.o"
    tgt_obj = work / "target.o"
    cust_obj = work / "custom.o"

    subprocess.run([cc, *base, "-fsanitize=fuzzer", str(ROOT / "test" / "fuzzer_target.c"), "-o", str(lf_bin)], check=True)
    subprocess.run(
        [cc, "-std=c11", "-O2", "-g", "-pthread", f"-I{ROOT / 'engine'}", "-c", str(ROOT / "engine" / "tf_fuzzer.c"), "-o", str(tf_obj)],
        check=True,
    )
    subprocess.run([cc, *base, "-fsanitize=fuzzer-no-link", "-c", str(ROOT / "test" / "fuzzer_target.c"), "-o", str(tgt_obj)], check=True)
    subprocess.run([cc, *base, "-pthread", str(tf_obj), str(tgt_obj), "-o", str(tf_bin)], check=True)

    subprocess.run([cc, *base, "-fsanitize=fuzzer-no-link", "-c", str(ROOT / "test" / "fuzzer_custom_target.c"), "-o", str(cust_obj)], check=True)
    subprocess.run([cc, *base, "-pthread", str(tf_obj), str(cust_obj), "-o", str(tf_custom)], check=True)
    return lf_bin, tf_bin, tf_custom, ver


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--soak-secs", type=int, default=60)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    base_env = os.environ.copy()
    base_env["ASAN_OPTIONS"] = "detect_leaks=0:allocator_may_return_null=1"
    base_env["UBSAN_OPTIONS"] = "halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="tf-verify-") as td:
        work = Path(td)
        lf_bin, tf_bin, tf_custom, compiler_ver = build_binaries(work)

        compat: dict[str, dict] = {}
        reliab: dict[str, dict] = {}

        # 1. Public API & Link: standard + custom mutator + LLVMFuzzerInitialize
        p_cust = run_cmd(
            [str(tf_custom), "-seed=7", "-runs=100", f"-artifact_prefix={work}/cust_", f"-tf_summary={work}/cust.json"],
            base_env,
            work,
        )
        cust_sd = json.loads((work / "cust.json").read_text(encoding="utf-8"))
        compat["public_api_and_link"] = {
            "passed": p_cust.returncode == 77 and cust_sd["status"] == "crash" and Path(cust_sd["artifact_path"]).is_file(),
            "custom_mutator_rc": p_cust.returncode,
        }

        # 2. CLI compatibility & strict unknown option rejection
        p_unk = run_cmd([str(tf_bin), "-nonexistent_option_xyz=1"], base_env, work)
        p_help = run_cmd([str(tf_bin), "-help=1"], base_env, work)
        env_ok = dict(base_env, TF_TEST_MODE="ok")
        p_init_flag = run_cmd([str(tf_bin), "--custom-target-flag", "-seed=1", "-runs=5", f"-tf_summary={work}/cli.json"], env_ok, work)
        compat["cli"] = {
            "passed": p_unk.returncode == 2 and p_help.returncode == 0 and p_init_flag.returncode == 0,
            "unknown_flag_rc": p_unk.returncode,
            "help_rc": p_help.returncode,
            "custom_init_flag_rc": p_init_flag.returncode,
        }

        # 3. Saved data integrity (seed untouched, existing artifact/summary untouched)
        seed_dir = work / "orig_seeds"
        seed_dir.mkdir()
        seed_file = seed_dir / "seed0"
        seed_file.write_bytes(b"original-seed-bytes\n")
        orig_sha = sha256_file(seed_file)
        out_dir = work / "new_corpus"
        out_dir.mkdir()
        p_data = run_cmd([str(tf_bin), "-seed=1", "-runs=500", f"-tf_summary={work}/data.json", str(out_dir), str(seed_dir)], env_ok, work)
        after_sha = sha256_file(seed_file)
        ex_sum = work / "existing_sum.json"
        ex_sum.write_text("KEEP", encoding="utf-8")
        p_sum_excl = run_cmd([str(tf_bin), "-seed=1", "-runs=1", f"-tf_summary={ex_sum}"], env_ok, work)
        compat["saved_data"] = {
            "passed": p_data.returncode == 0 and orig_sha == after_sha and p_sum_excl.returncode == 2 and ex_sum.read_text() == "KEEP",
            "seed_sha_preserved": orig_sha == after_sha,
            "summary_excl_rc": p_sum_excl.returncode,
        }

        # 4. Exit status separation: ok(0), config(2), crash(77), timeout(77), interrupt(130)
        env_cov = dict(base_env, TF_TEST_MODE="crash_cov")
        p_crash = run_cmd([str(tf_bin), "-seed=42", "-max_len=64", "-runs=100000", f"-artifact_prefix={work}/c_", f"-tf_summary={work}/c.json"], env_cov, work)
        c_sd = json.loads((work / "c.json").read_text(encoding="utf-8"))
        env_to = dict(base_env, TF_TEST_MODE="timeout")
        p_to = run_cmd([str(tf_bin), "-seed=1", "-timeout=1", "-runs=5", f"-artifact_prefix={work}/t_", f"-tf_summary={work}/t.json"], env_to, work)
        t_sd = json.loads((work / "t.json").read_text(encoding="utf-8"))

        # Interrupt (SIGTERM)
        proc_int = subprocess.Popen(
            [str(tf_bin), "-seed=1", "-runs=50000000", "-max_total_time=30", f"-tf_summary={work}/int.json"],
            env=env_ok,
            cwd=str(work),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        time.sleep(0.25)
        t_int0 = time.monotonic_ns()
        proc_int.send_signal(signal.SIGTERM)
        proc_int.wait(timeout=10)
        int_recover_ns = time.monotonic_ns() - t_int0
        int_sd = json.loads((work / "int.json").read_text(encoding="utf-8"))

        compat["exit_status"] = {
            "passed": (
                p_data.returncode == 0
                and p_unk.returncode == 2
                and p_crash.returncode == 77
                and c_sd["status"] == "crash"
                and p_to.returncode == 77
                and t_sd["status"] == "timeout"
                and proc_int.returncode == 130
                and int_sd["status"] == "interrupted"
            ),
            "codes": {"ok": p_data.returncode, "config": p_unk.returncode, "crash": p_crash.returncode, "timeout": p_to.returncode, "interrupt": proc_int.returncode},
        }

        # 5. Output compatibility (stats lines + artifact path)
        p_stat = run_cmd([str(tf_bin), "-seed=1", "-runs=50", "-print_final_stats=1", f"-tf_summary={work}/stat.json"], env_ok, work)
        stat_err = p_stat.stderr.decode("utf-8", errors="replace")
        has_stats = (
            "stat::number_of_executed_units:" in stat_err
            and "stat::average_exec_per_sec:" in stat_err
            and "stat::peak_rss_mb:" in stat_err
        )
        compat["output"] = {
            "passed": p_stat.returncode == 0 and has_stats and Path(c_sd["artifact_path"]).is_file(),
            "has_libfuzzer_stats": has_stats,
        }

        # 6. Rollback to libFuzzer: libFuzzer reads libtf_fuzzer corpus & reproduces libtf_fuzzer crash artifact
        rb_t0 = time.monotonic_ns()
        crash_art = Path(c_sd["artifact_path"])
        p_rb_crash = run_cmd([str(lf_bin), str(crash_art)], env_cov, work)
        p_rb_corpus = run_cmd([str(lf_bin), "-runs=0", str(out_dir), str(seed_dir)], env_ok, work)
        rb_ns = time.monotonic_ns() - rb_t0
        compat["rollback"] = {
            "passed": p_rb_crash.returncode != 0 and p_rb_corpus.returncode == 0 and sha256_file(seed_file) == orig_sha,
            "libfuzzer_repro_rc": p_rb_crash.returncode,
            "libfuzzer_corpus_load_rc": p_rb_corpus.returncode,
            "rollback_verify_ms": round(rb_ns / 1e6, 3),
        }

        # Reliability 1: Startup / shutdown latency (20 launches, -runs=0)
        lat_ns = []
        abnormal = 0
        unknown = 0
        total_launches = 20
        for i in range(total_launches):
            sp = work / f"lat_{i}.json"
            t0 = time.monotonic_ns()
            p = run_cmd([str(tf_bin), "-seed=1", "-runs=0", f"-tf_summary={sp}", str(seed_dir)], env_ok, work)
            dt = time.monotonic_ns() - t0
            lat_ns.append(dt)
            if not sp.is_file():
                unknown += 1
            elif p.returncode != 0:
                abnormal += 1
        lat_sorted = sorted(lat_ns)
        p95_idx = max(0, min(len(lat_sorted) - 1, (len(lat_sorted) * 95 + 99) // 100 - 1))
        reliab["startup_shutdown_ms"] = {
            "launches": total_launches,
            "median_ms": round(statistics.median(lat_sorted) / 1e6, 3),
            "p95_ms": round(lat_sorted[p95_idx] / 1e6, 3),
            "max_ms": round(lat_sorted[-1] / 1e6, 3),
        }
        reliab["abnormal_exit_rate"] = {
            "abnormal": abnormal,
            "unknown": unknown,
            "total": total_launches,
        }

        # Reliability 2: Soak test (continuous run for --soak-secs)
        soak_corp = work / "soak_corpus"
        soak_corp.mkdir()
        soak_sum = work / "soak_summary.json"
        soak_t0 = time.monotonic_ns()
        p_soak = run_cmd(
            [str(tf_bin), "-seed=12345", f"-max_total_time={args.soak_secs}", "-max_len=256", "-rss_limit_mb=1024", "-print_final_stats=1", f"-tf_summary={soak_sum}", str(soak_corp)],
            env_ok,
            work,
            timeout=args.soak_secs + 30,
        )
        soak_dt = (time.monotonic_ns() - soak_t0) / 1e9
        soak_sd = json.loads(soak_sum.read_text(encoding="utf-8"))
        disk_bytes = sum(f.stat().st_size for f in soak_corp.iterdir() if f.is_file())
        reliab["soak"] = {
            "passed": p_soak.returncode == 0 and soak_sd["status"] == "ok",
            "duration_s": round(soak_dt, 3),
            "execs": soak_sd["execs"],
            "execs_per_sec": round(soak_sd["execs"] / soak_dt, 1) if soak_dt > 0 else 0,
            "max_rss_kb": soak_sd["max_rss_kb"],
            "corpus_files": len(list(soak_corp.iterdir())),
            "disk_bytes": disk_bytes,
        }
        reliab["recovery_interrupt"] = {
            "passed": proc_int.returncode == 130 and int_sd["status"] == "interrupted",
            "recovery_ms": round(int_recover_ns / 1e6, 3),
        }

        report = {
            "date": time.strftime("%Y-%m-%d"),
            "environment": {
                "os": platform.system(),
                "release": platform.release(),
                "arch": platform.machine(),
                "compiler": compiler_ver,
            },
            "compatibility": compat,
            "reliability": reliab,
            "all_passed": all(v["passed"] for v in compat.values())
            and reliab["soak"]["passed"]
            and reliab["recovery_interrupt"]["passed"]
            and abnormal == 0
            and unknown == 0,
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
