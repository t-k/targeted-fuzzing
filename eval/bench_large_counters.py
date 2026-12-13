#!/usr/bin/env python3
"""大規模バイナリ（マルチTU 120ファイル / counters >= 1M）での libtf_fuzzer vs libFuzzer スループット回帰ベンチマーク。"""

from __future__ import annotations

import os
import sys

# Avoid eval/select.py shadowing stdlib select when invoked as `python3 eval/bench_large_counters.py`.
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path = [p for p in sys.path if os.path.abspath(p or ".") != _HERE]

import argparse
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXECS_PER_SEC_RE = re.compile(r"^stat::average_exec_per_sec:\s*([0-9]+)\s*$", re.MULTILINE)
TF_COUNTERS_RE = re.compile(r"counters=([0-9]+)")
LF_COUNTERS_RE = re.compile(r"Loaded\s+[0-9]+\s+modules\s+\(([0-9]+)\s+inline\s+8-bit\s+counters\)")


def find_libfuzzer_cc() -> str:
    env_cc = os.environ.get("LF_CC")
    if env_cc:
        return env_cc
    for cand in (
        "/opt/homebrew/opt/llvm/bin/clang",
        "/opt/homebrew/opt/llvm@22/bin/clang",
        "/opt/homebrew/opt/llvm@21/bin/clang",
        "/usr/local/opt/llvm/bin/clang",
        "clang",
    ):
        if shutil.which(cand):
            return cand
    return "clang"


def extra_sdk_flags(cc: str) -> list[str]:
    if platform.system() != "Darwin" or cc == "/usr/bin/clang":
        return []
    sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True)
    if sdk.returncode == 0 and sdk.stdout.strip():
        return ["-isysroot", sdk.stdout.strip()]
    return []


def run_bench(binary: Path, secs: int, seed: int, work: Path) -> tuple[int, str]:
    corp = work / f"corp-{binary.name}-{seed}"
    corp.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(binary),
        f"-seed={seed}",
        f"-max_total_time={secs}",
        "-max_len=64",
        "-timeout=10",
        "-print_final_stats=1",
        str(corp),
    ]
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0"
    proc = subprocess.run(cmd, cwd=str(work), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=secs + 30)
    stderr = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"{binary.name} exited {proc.returncode}:\n{stderr[-500:]}")
    m = list(EXECS_PER_SEC_RE.finditer(stderr))
    if not m:
        raise RuntimeError(f"average_exec_per_sec not found for {binary.name}:\n{stderr[-500:]}")
    return int(m[-1].group(1)), stderr


def build_fresh_tf_engine(work: Path, cc: str) -> Path:
    tf_obj = work / "tf_fuzzer.o"
    subprocess.run(
        [
            cc,
            *extra_sdk_flags(cc),
            "-std=c11",
            "-O3",
            "-g",
            "-pthread",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{ROOT / 'engine'}",
            "-c",
            str(ROOT / "engine" / "tf_fuzzer.c"),
            "-o",
            str(tf_obj),
        ],
        check=True,
    )
    return tf_obj


def bench_multi_tu(work: Path, tf_cc: str, lf_cc: str, tf_obj: Path, num_tus: int, secs: int, seed: int) -> dict[str, int | float]:
    src_dir = work / "multi_tu"
    src_dir.mkdir(parents=True, exist_ok=True)
    srcs: list[str] = []
    for i in range(num_tus):
        tu = src_dir / f"tu_{i:03d}.c"
        tu.write_text(
            f"int tu_fn_{i}(int x) {{\n"
            f"  int r = x;\n"
            f"  if (x & 1) r += {i + 1};\n"
            f"  if (x & 2) r ^= {i + 3};\n"
            f"  if (x & 4) r -= {i + 5};\n"
            f"  if (x & 8) r += (x >> 2);\n"
            f"  return r;\n"
            f"}}\n",
            encoding="utf-8",
        )
        srcs.append(str(tu))

    main_c = src_dir / "main.c"
    main_c.write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "int tu_fn_0(int);\n"
        "int tu_fn_1(int);\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 4) return 0;\n"
        "  int v = tu_fn_0((int)data[0]) ^ tu_fn_1((int)data[1]);\n"
        "  if (v == 0x7fffffff && data[2] == 'Z' && data[3] == '!') return 0;\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    srcs.append(str(main_c))

    tf_bin = work / "multi_tu_tf"
    lf_bin = work / "multi_tu_lf"
    common = ["-std=c11", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    subprocess.run(
        [tf_cc, *extra_sdk_flags(tf_cc), *common, "-fsanitize=fuzzer-no-link", *srcs, str(tf_obj), "-pthread", "-o", str(tf_bin)],
        check=True,
    )
    subprocess.run([lf_cc, *extra_sdk_flags(lf_cc), *common, "-fsanitize=fuzzer", *srcs, "-o", str(lf_bin)], check=True)

    tf_eps, tf_err = run_bench(tf_bin, secs, seed, work)
    lf_eps, lf_err = run_bench(lf_bin, secs, seed, work)
    m = TF_COUNTERS_RE.search(tf_err)
    if not m:
        raise RuntimeError(f"counters= not found in tf stderr:\n{tf_err[-500:]}")
    tf_counters = int(m.group(1))
    lm = LF_COUNTERS_RE.search(lf_err)
    if not lm:
        raise RuntimeError(f"inline 8-bit counters not found in libFuzzer stderr:\n{lf_err[-500:]}")
    lf_counters = int(lm.group(1))
    if tf_counters != lf_counters:
        raise RuntimeError(f"multi_tu counter mismatch: tf={tf_counters} vs lf={lf_counters}")
    if tf_counters < num_tus or tf_counters >= num_tus * 50:
        raise RuntimeError(f"multi_tu dedup invariant violated: tf_counters={tf_counters} for {num_tus} TUs")
    ratio = (tf_eps / lf_eps) if lf_eps > 0 else 0.0
    return {
        "tf_exec_per_sec": tf_eps,
        "lf_exec_per_sec": lf_eps,
        "ratio": ratio,
        "tf_counters": tf_counters,
    }


def bench_unique_large(work: Path, tf_cc: str, lf_cc: str, tf_obj: Path, counter_bytes: int, secs: int, seed: int) -> dict[str, int | float]:
    src = work / "large_unique.c"
    src.write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        f"#define LARGE_COUNTERS {counter_bytes}u\n"
        "extern void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop);\n"
        "extern void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end);\n"
        "static uint8_t g_extra_counters[LARGE_COUNTERS];\n"
        "static uintptr_t g_extra_pcs[LARGE_COUNTERS * 2u];\n"
        "__attribute__((constructor)) static void register_large_counters(void) {\n"
        "  for (size_t i = 0; i < LARGE_COUNTERS; ++i) {\n"
        "    g_extra_pcs[i * 2u] = (uintptr_t)&g_extra_counters[i];\n"
        "    g_extra_pcs[i * 2u + 1u] = 0;\n"
        "  }\n"
        "  __sanitizer_cov_8bit_counters_init(g_extra_counters, g_extra_counters + LARGE_COUNTERS);\n"
        "  __sanitizer_cov_pcs_init(g_extra_pcs, g_extra_pcs + LARGE_COUNTERS * 2u);\n"
        "}\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size >= 4) {\n"
        "    size_t idx = ((size_t)data[0] << 8) | (size_t)data[1];\n"
        "    if (idx < LARGE_COUNTERS) g_extra_counters[idx] += 1;\n"
        "    if (data[2] == 'T' && data[3] == 'F') g_extra_counters[LARGE_COUNTERS - 1u] += 1;\n"
        "  }\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    tf_bin = work / "large_unique_tf"
    lf_bin = work / "large_unique_lf"
    common = ["-std=c11", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    subprocess.run(
        [tf_cc, *extra_sdk_flags(tf_cc), *common, "-fsanitize=fuzzer-no-link", str(src), str(tf_obj), "-pthread", "-o", str(tf_bin)],
        check=True,
    )
    subprocess.run([lf_cc, *extra_sdk_flags(lf_cc), *common, "-fsanitize=fuzzer", str(src), "-o", str(lf_bin)], check=True)

    tf_eps, tf_err = run_bench(tf_bin, secs, seed, work)
    lf_eps, lf_err = run_bench(lf_bin, secs, seed, work)
    m = TF_COUNTERS_RE.search(tf_err)
    if not m:
        raise RuntimeError(f"counters= not found in tf stderr:\n{tf_err[-500:]}")
    tf_counters = int(m.group(1))
    lm = LF_COUNTERS_RE.search(lf_err)
    if not lm:
        raise RuntimeError(f"inline 8-bit counters not found in libFuzzer stderr:\n{lf_err[-500:]}")
    lf_counters = int(lm.group(1))
    if tf_counters != lf_counters:
        raise RuntimeError(f"unique_large counter mismatch: tf={tf_counters} vs lf={lf_counters}")
    if not (counter_bytes < tf_counters < counter_bytes + 4096):
        raise RuntimeError(
            f"expected tf_counters in ({counter_bytes}, {counter_bytes + 4096}), got {tf_counters}"
        )
    ratio = (tf_eps / lf_eps) if lf_eps > 0 else 0.0
    return {
        "tf_exec_per_sec": tf_eps,
        "lf_exec_per_sec": lf_eps,
        "ratio": ratio,
        "tf_counters": tf_counters,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--secs", type=int, default=3)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--tus", type=int, default=120)
    parser.add_argument("--counters", type=int, default=1_048_576)
    parser.add_argument("--min-ratio", type=float, default=1.0)
    parser.add_argument("--tf-cc", type=str, default="")
    args = parser.parse_args()

    lf_cc = find_libfuzzer_cc()
    tf_cc = args.tf_cc or lf_cc
    with tempfile.TemporaryDirectory(prefix="tf-bench-large-") as tmp:
        work = Path(tmp)
        tf_obj = build_fresh_tf_engine(work, tf_cc)
        res_tu = bench_multi_tu(work, tf_cc, lf_cc, tf_obj, args.tus, args.secs, args.seed)
        print(
            f"[multi_tu_{args.tus}] tf_counters={res_tu['tf_counters']} "
            f"tf={res_tu['tf_exec_per_sec']} exec/s  lf={res_tu['lf_exec_per_sec']} exec/s  "
            f"ratio={res_tu['ratio']:.2f}x"
        )
        res_lg = bench_unique_large(work, tf_cc, lf_cc, tf_obj, args.counters, args.secs, args.seed)
        print(
            f"[unique_{args.counters}] tf_counters={res_lg['tf_counters']} "
            f"tf={res_lg['tf_exec_per_sec']} exec/s  lf={res_lg['lf_exec_per_sec']} exec/s  "
            f"ratio={res_lg['ratio']:.2f}x"
        )
        if res_tu["ratio"] < args.min_ratio or res_lg["ratio"] < args.min_ratio:
            print(f"FAIL: throughput ratio below {args.min_ratio:.2f}x")
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
