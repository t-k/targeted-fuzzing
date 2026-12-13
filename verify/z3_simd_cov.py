#!/usr/bin/env python3
"""Z3 SMT (QF_BV) による NEON/AVX2 SIMD カバレッジ走査と C ソース実 LUT の等価証明。"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_z3(smt: str, name: str) -> None:
    proc = subprocess.run(["z3", "-in"], input=smt, text=True, capture_output=True, check=True)
    out = proc.stdout.strip()
    if out != "unsat":
        raise AssertionError(f"Z3 proof failed for {name}: expected unsat, got:\n{out}\n{proc.stderr}")
    print(f"z3-proof: {name} -> unsat (verified)")


def parse_c_bucket_lut() -> list[int]:
    src = (ROOT / "engine" / "tf_simd_cov.h").read_text(encoding="utf-8")
    m = re.search(r"static\s+const\s+uint8_t\s+lut\[256\]\s*=\s*\{([^}]+)\}", src, re.DOTALL)
    if not m:
        raise AssertionError("Could not find lut[256] in engine/tf_simd_cov.h")
    vals = [int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(1))]
    if len(vals) != 256:
        raise AssertionError(f"Expected 256 LUT entries in engine/tf_simd_cov.h, got {len(vals)}")
    return vals


def prove_bucket_lut() -> None:
    lut = parse_c_bucket_lut()
    lines = [
        "(set-logic QF_BV)",
        "(declare-const c (_ BitVec 8))",
        "(define-fun spec ((x (_ BitVec 8))) (_ BitVec 8)",
        "  (ite (= x #x00) #x00",
        "  (ite (= x #x01) #x01",
        "  (ite (= x #x02) #x02",
        "  (ite (= x #x03) #x04",
        "  (ite (bvult x #x08) #x08",
        "  (ite (bvult x #x10) #x10",
        "  (ite (bvult x #x20) #x20",
        "  (ite (bvult x #x80) #x40 #x80)))))))))",
    ]
    expr = f"#x{lut[255]:02x}"
    for i in range(254, -1, -1):
        expr = f"(ite (= x #x{i:02x}) #x{lut[i]:02x} {expr})"
    lines.append(f"(define-fun lut ((x (_ BitVec 8))) (_ BitVec 8) {expr})")
    lines.append("(assert (not (= (spec c) (lut c))))")
    lines.append("(check-sat)")
    run_z3("\n".join(lines), "bucket_lut_256_from_c_source")


def prove_simd_64byte_zero_skip() -> None:
    lines = ["(set-logic QF_BV)"]
    for i in range(64):
        lines.append(f"(declare-const b{i} (_ BitVec 8))")

    neon_lanes = [f"(bvor (bvor b{k} b{k+16}) (bvor b{k+32} b{k+48}))" for k in range(16)]
    neon_all_zero = "(and " + " ".join(f"(= {lane} #x00)" for lane in neon_lanes) + ")"

    avx_lanes = [f"(bvor b{k} b{k+32})" for k in range(32)]
    avx_all_zero = "(and " + " ".join(f"(= {lane} #x00)" for lane in avx_lanes) + ")"

    scalar_all_zero = "(and " + " ".join(f"(= b{i} #x00)" for i in range(64)) + ")"

    lines.append(f"(assert (or (not (= {neon_all_zero} {scalar_all_zero})) (not (= {avx_all_zero} {scalar_all_zero}))))")
    lines.append("(check-sat)")
    run_z3("\n".join(lines), "simd_64byte_zero_skip_neon_avx2_scalar")


def prove_simd_256byte_zero_skip() -> None:
    # Scope: proves equivalence of the 256-byte hierarchical OR all-zero predicate across
    # NEON (16x16B), AVX2 (8x32B), and scalar models. C load/store addresses, boundary tails,
    # and counter clearing are verified at runtime in test/test_cov_regions.c.
    lines = ["(set-logic QF_BV)"]
    for i in range(256):
        lines.append(f"(declare-const b{i} (_ BitVec 8))")

    # 4 x 64B NEON groups: a_g[k] = (b[64g+k] | b[64g+k+16]) | (b[64g+k+32] | b[64g+k+48])
    neon_group_lanes = []
    for g in range(4):
        base = g * 64
        neon_group_lanes.append(
            [f"(bvor (bvor b{base+k} b{base+k+16}) (bvor b{base+k+32} b{base+k+48}))" for k in range(16)]
        )
    neon_top = [
        f"(bvor (bvor {neon_group_lanes[0][k]} {neon_group_lanes[1][k]}) "
        f"(bvor {neon_group_lanes[2][k]} {neon_group_lanes[3][k]}))"
        for k in range(16)
    ]
    neon_all_zero = "(and " + " ".join(f"(= {lane} #x00)" for lane in neon_top) + ")"

    # 4 x 64B AVX2 groups: a_g[k] = b[64g+k] | b[64g+k+32]
    avx_group_lanes = []
    for g in range(4):
        base = g * 64
        avx_group_lanes.append([f"(bvor b{base+k} b{base+k+32})" for k in range(32)])
    avx_top = [
        f"(bvor (bvor {avx_group_lanes[0][k]} {avx_group_lanes[1][k]}) "
        f"(bvor {avx_group_lanes[2][k]} {avx_group_lanes[3][k]}))"
        for k in range(32)
    ]
    avx_all_zero = "(and " + " ".join(f"(= {lane} #x00)" for lane in avx_top) + ")"

    scalar_all_zero = "(and " + " ".join(f"(= b{i} #x00)" for i in range(256)) + ")"

    lines.append(f"(assert (or (not (= {neon_all_zero} {scalar_all_zero})) (not (= {avx_all_zero} {scalar_all_zero}))))")
    lines.append("(check-sat)")
    run_z3("\n".join(lines), "simd_256byte_zero_skip_neon_avx2_scalar")


if __name__ == "__main__":
    prove_bucket_lut()
    prove_simd_64byte_zero_skip()
    prove_simd_256byte_zero_skip()
