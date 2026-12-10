#!/usr/bin/env python3
"""seed_h.py <seed file> <skip> [symbolic positions...] > seed.h

Writes TF_N, tf_seed[] and tf_sym[] for triage_fast_strip.c: the seed without its first <skip>
bytes (the fuzz harness's flag byte), with the listed positions (after skipping) symbolic."""
import sys

data = open(sys.argv[1], "rb").read()[int(sys.argv[2]):]
sym = {int(a) for a in sys.argv[3:]}
print(f"#define TF_N {len(data)}")
print("static const uint8_t tf_seed[TF_N] = {" + ",".join(str(b) for b in data) + "};")
print("static const _Bool tf_sym[TF_N] = {" + ",".join("1" if i in sym else "0" for i in range(len(data))) + "};")
