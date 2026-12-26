# targeted-fuzzing

A fast, standalone, drop-in **libFuzzer-compatible fuzzing engine (`libtf_fuzzer`)** and **TMT-C surviving-mutant campaign orchestrator** for C and C++.

- **Drop-in libFuzzer replacement**: Link existing `LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize` / `LLVMFuzzerCustomMutator` / `LLVMFuzzerMutate` harnesses unchanged via `bin/tf-cc` and `bin/tf-cxx` (works with system Apple Clang on macOS as well as Linux Clang).
- **Faster & higher detection than libFuzzer**: SIMD (AArch64 NEON / x86_64 AVX2) 256-byte + 64-byte Zero-on-Scan coverage merging with multi-TU counter deduplication, lock-free watchdog thread, dynamic Entropic corpus scheduling, CMP/Mem-TORC AutoDict I2S, and auto-token / balanced-span structure-aware mutation.
- **Turn surviving mutants into regression tests**: `eval/campaign_targeted.py` classifies surviving TMT-C mutants from `survey` + `flip` data, shares corpora across neighboring targets in the same function/file, guides propagation with downstream divergence feedback (`TF_PROP=1`), and exports verified regression witnesses (`regressions/<id>.input`) within a strict total wall-clock budget.

## Quick Start

### 1. Install (Prebuilt Binary)

Prebuilt archives (`linux-x86_64`, `darwin-arm64`) with SHA-256 checksums are published on [GitHub Releases](https://github.com/t-k/targeted-fuzzing/releases/latest):

```sh
curl -fsSL https://raw.githubusercontent.com/t-k/targeted-fuzzing/main/scripts/install.sh | sh
```

By default this verifies `SHA256SUMS.txt` and installs `tf-cc`, `tf-cxx`, `libtf_fuzzer.a`, and `tf_fuzzer.h` into `~/.local` (override with `PREFIX=/usr/local` or pin a release with `VERSION=v0.4.0`). Make sure `~/.local/bin` is in your `PATH`.

Or download and extract a release tarball manually from [GitHub Releases](https://github.com/t-k/targeted-fuzzing/releases).

### 2. Build Any libFuzzer Harness (Drop-In)

Replace `clang` / `clang++` with `tf-cc` / `tf-cxx`. The wrapper automatically rewrites `-fsanitize=...fuzzer...` to `fuzzer-no-link` and links `libtf_fuzzer.a`:

```sh
# C harness
tf-cc -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  my_fuzz_target.c -o my_fuzz_target

# C++ harness
tf-cxx -std=c++17 -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  my_fuzz_target.cpp -o my_fuzz_target

# OSS-Fuzz / GNU Make projects (pass -fsanitize=fuzzer-no-link in CFLAGS/CXXFLAGS so library objects are instrumented)
make CC=tf-cc CXX=tf-cxx \
  CFLAGS="-O1 -g -fsanitize=fuzzer-no-link,address,undefined" \
  CXXFLAGS="-O1 -g -fsanitize=fuzzer-no-link,address,undefined" \
  LIB_FUZZING_ENGINE=-fsanitize=fuzzer

# CMake projects with standalone main option (e.g., fmt)
CXX=tf-cxx cmake -DFMT_FUZZ=ON -DFMT_FUZZ_LINKMAIN=Off -DFMT_FUZZ_LDFLAGS=-fsanitize=fuzzer ..

# With Proof-Guided Sanitizer (pgs-cc): elide ASan/UBSan in PAL-verified kernels while retaining standard ASan+UBSan in unverified code
tf-cc --pgs-cert=build/pgs.cert.json --pgs-strict -O3 -std=c11 \
  -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  verified_kernels.c my_fuzz_target.c -o my_fuzz_target
```

### 3. Run Fuzzing & Operational Workflows

```sh
# Standard fuzzing
./my_fuzz_target -max_total_time=60 -max_len=4096 -artifact_prefix=./art/ corpus_dir/

# Multi-core parallel fuzzing with mmap-shared coverage
./my_fuzz_target -fork=4 -ignore_crashes=1 -max_total_time=300 corpus_dir/

# Merge corpora without overwriting existing files
./my_fuzz_target -merge=1 dst_corpus/ src_corpus/

# Minimize and cleanse a crashing input
./my_fuzz_target -minimize_crash=1 -runs=10000 -exact_artifact_path=min.bin art/crash-*
./my_fuzz_target -cleanse_crash=1 -runs=1000 -exact_artifact_path=clean.bin min.bin
```

### Supported CLI Options

| Option | Description |
|---|---|
| `-runs=N` | Max total executions including initial seeds (`-1` unlimited, `0` seeds only; per-worker budget in `-fork` across respawns) |
| `-max_total_time=N` | Max wall-clock seconds (`0` unlimited) |
| `-max_len=N` | Max input length in bytes (`1..1048576`, default auto `>= 4096` matching largest seed up to `1 MiB`) |
| `-seed=N` | Deterministic PRNG seed (ASLR-independent relative PC hashing; run under `setarch -R` if the target itself hashes raw pointers) |
| `-timeout=N` | Per-input timeout in seconds (default `1200`) |
| `-reload=N` | Reload shared corpus directory every `N` seconds (`0` disable, default `1`) |
| `-rss_limit_mb=N` | RSS memory limit in MiB (default `2048`) |
| `-malloc_limit_mb=N` | Single-allocation limit in MiB (`0` disable, default matches `-rss_limit_mb`) |
| `-create_missing_dirs=0\|1` | Automatically create missing corpus directories (`0` disable, `1` enable) |
| `-artifact_prefix=PATH` | Output prefix for crash/timeout/leak/oom artifacts (default `./`; explicit path preflight-checked; single/multi-file replay does not write artifacts unless `-artifact_prefix` or `-exact_artifact_path` is explicitly set) |
| `-exact_artifact_path=PATH` | Exact output path for crash/timeout/leak/oom artifact (never overwrites existing files; warns and falls back to `<prefix><kind>-<hash>`) |
| `-only_ascii=0\|1` | Restrict generated inputs to printable ASCII |
| `-use_value_profile=0\|1` | Enable Value Profile feedback (default adaptive: starts off for fast edge exploration and auto-enables after 1024 stalled runs; CMP/Mem-TORC AutoDict I2S is always active) |
| `-strict_flags=0\|1` | Reject known harmless libFuzzer tuning flags (`-len_control`, `-reduce_inputs`, `-entropic`, `-close_fd_mask`, `-verbosity`, etc.) and uninstrumented `counters=0` builds with exit code `2` instead of warning |
| `-detect_leaks=0\|1` | Enable per-input LeakSanitizer checks when LSan is linked (default `1`) |
| `-dict=PATH` | Load a libFuzzer-format dictionary file (strict line-numbered validation, dynamic capacity) |
| `-merge=0\|1` | Merge source corpora into the first directory (recursively walks subdirectories without following symlinks) |
| `-minimize_crash=0\|1` | Minimize a crashing or leaking input using isolated child runs (reads up to `64 MiB` by default, or explicit `-max_len`; saves partial verified progress on `SIGINT`) |
| `-cleanse_crash=0\|1` | Neutralize irrelevant bytes in a crashing or leaking input (saves partial verified progress on `SIGINT`) |
| `-fork=N` | Run `N` parallel workers sharing edge and Value Profile coverage via `mmap` |
| `-ignore_crashes=0\|1` | Continue fuzzing after crashes (skips crashing seeds across restarts; env `TF_MAX_RESPAWNS` default `1000`, `TF_MAX_ARTIFACTS` default `100` / `0` unlimited; in CI, inspect `crashes` in `-tf_summary` JSON since exit code is `0`) |
| `-print_final_stats=0\|1` | Print aggregated final `stat::` lines on exit (including crash/timeout/OOM/leak and `-fork` modes) |
| `-tf_summary=PATH` | Write structured JSON run summary (`O_EXCL`, preflight-checked at startup, or env `TF_SUMMARY_PATH`; includes `cov`, `average_exec_per_sec`, `new_units_added`, and string `seed_str`) |
| `-version=1` / `--version` | Print `libtf_fuzzer` version and exit |
| `-help=1` / `-h` | Show supported options and exit |

Exit codes: `0` normal completion, `2` configuration/preflight/dictionary error, `77` crash/timeout/OOM/leak/respawn-limit (unified across ASan/UBSan/LSan/signals), `130` `SIGINT`/`SIGTERM` interrupt. Known harmless libFuzzer tuning flags are ignored with a warning (or rejected with `-strict_flags=1`), while unknown options are rejected strictly with exit code `2` (with hints for common aliases such as `-jobs` / `-workers` → `-fork=N`).

For CMake projects with standalone binaries that define `main()`, build libraries with `-fsanitize=fuzzer-no-link` and pass `-fsanitize=fuzzer` only when linking the fuzz target.

## Surviving-Mutant Campaign Orchestrator

Given a list of surviving TMT-C mutants (and optional `survey` / `flip` TSVs), `eval/campaign_targeted.py` classifies each target (`unreached`, `infection_limited`, `pattern_limited`, `propagation_limited`), shares newly discovered inputs across targets in the same function/file, runs Stage 1 Probe on the fast path (`TF_PROP=0`) with a deterministic stratified lightweight seed subset (`--probe-seed-limit`, default `64`, `0` for unlimited), enables downstream propagation divergence feedback (`TF_PROP=1`) with the full seed corpus in Stage 2 Exploit only for targets confirmed as infected yet unkilled, and allocates a fixed total wall-clock budget across both phases:

```sh
python3 eval/campaign_targeted.py \
  --targets targets.tsv \
  --binary ./tf_kill_engine_target \
  --seeds seeds/ \
  --survey survey.tsv \
  --flips flip.tsv \
  --total-budget-secs 180 \
  --mode adaptive \
  --out out_campaign/
```

Outputs & Exit Codes:
- `out_campaign/regressions/<sanitized_id>.input`: verified regression inputs (named from the sanitized mutant ID; original exits `0` with summary status `ok`, mutant reproduces the same failure class — `crash` or `timeout` — published atomically without overwriting existing files; duplicate mutant IDs, case-insensitive filename collisions, and malformed/out-of-range target rows are rejected up front).
- `out_campaign/summary.json`: `campaign_status` (`COMPLETE` / `INCOMPLETE` / `ENGINE_ERROR`), `status_counts`, per-target `status` (`KILLED_VERIFIED`, `NOT_KILLED_WITHIN_BUDGET`, `NOT_RUN`, `INCONCLUSIVE`, `ENGINE_ERROR`), per-target metrics (`reached`, `infected`, `prop_div`, `prop_checked`, `attempts`, `elapsed_secs`, `notes`), and `oracle_or_equiv_candidates`.
- CLI exit codes: `0` when all targets finish as `KILLED_VERIFIED` or `NOT_KILLED_WITHIN_BUDGET` with `0` engine errors; `1` when any target hits `ENGINE_ERROR` (takes precedence over `3`); `2` on invalid arguments, non-executable binary, or malformed/duplicate input TSV; `3` when `engine_errors == 0` and any target is `INCONCLUSIVE` (e.g., parent timeout, missing/invalid summary, failed replay) or `NOT_RUN` (insufficient budget).

## Benchmarks & Evidence

All comparisons below were measured under identical hardware and compiler flags (Linux arm64, Clang + ASan + UBSan) with zero engine errors:

### 1. Official B1 + B2 Replacement Evaluation (`eval/replacement.py` PASS)

- **Throughput & Stability (60s soak)**: **7.71M exec/s** (462.8M executions, peak RSS 708 MiB, 0 errors) — [docs/evidence/2026-12-13-linux-arm64.json](docs/evidence/2026-12-13-linux-arm64.json).
- **Synthetic Benchmark (`eval/bench_compare.py`)**: **1,368,755 vs 639,860 exec/s (2.14×)**, **20/25 vs 13/25** finds.
- **B1 Real-Project Archive (`pulsec` compiler, 10 targets × 10 trials × 15s / 500k runs cap)**:
  - `lf_plain` (libFuzzer): `25/100` (`5/10` targets)
  - `tf_plain` (`libtf_fuzzer`): **`36/100`** (`5/10` targets: `+1` newly detected, `-1` missed; `worse: 0` indicates zero statistically significant regressions at `p < 0.05`)
  - `tf_dist_i2s` (adaptive bandit): **`39/100`** (`better: 4`, `worse: 0` at `p < 0.05`)
  - Archive: [docs/evidence/archives/2026-12-13-b1-pulsec](docs/evidence/archives/2026-12-13-b1-pulsec)
- **B2 Synthetic Bug-Finding Archive (5 synthetic targets in `eval/bench_targets.c`: magic, memcmp, TLV, checksum, state machine; 10 trials × up to 3s / 500k runs cap each)**:
  - `lf_plain` (libFuzzer): `30/50` (`4/5` targets)
  - `tf_plain` (`libtf_fuzzer`): **`41/50`** (`5/5` targets, mean Vargha-Delaney A12 = `0.894`, `worse: 0`; note: all 29 undetected trials reached the 500k-run cap before 3s)
  - Archive: [docs/evidence/archives/2026-12-13-b2-suite](docs/evidence/archives/2026-12-13-b2-suite)
- **Supplementary `pulsetok` Run (`vocab`, 10 targets × 10 trials × 20s / 500k runs cap, unarchived)**: `lf_plain` `2/100` (`1/10` targets) vs `tf_plain` **`9/100`** (`1/10` targets; on the single detected target `ptok_hf_json.c:336`: `lf_plain` `2/10` vs `tf_plain` `9/10`, `tf_plain` 10-trial median `10.03s`, per-target Mann-Whitney `A12 = 0.89`, `p = 0.002`; 10-target mean `A12 = 0.539` with the other 9 targets tied at `0/10`, `worse: 0`).

> Note: The B1 and B2 archives above were captured at commit `1d02ba2` (an ancestor of `v0.1.0`, before `v0.1.2` unified `eval/trial.sh` to parent-process monotonic timing for all variants; even subtracting `0.999s` from every `lf_plain` detection time in the B1 archive still passes `eval/replacement.py`).

Reproduce the official replacement verdict locally:

```sh
python3 -B -m eval.replacement --baseline lf_plain --candidate tf_plain \
  --b1 docs/evidence/archives/2026-12-13-b1-pulsec \
  --b2 docs/evidence/archives/2026-12-13-b2-suite
```

### 2. Surviving-Mutant Total-Budget A/B Campaigns

On previously unkilled surviving mutants (including all classification, sharing, and replay verification overhead inside the same total wall-clock budget):

- **`pulsec` compiler (16 `infection` targets, 90s total budget, with `flip` TSV)**: `baseline` `0/16` (81.1s) vs `adaptive` **`2/16`** (89.8s, 0 errors).
- **`pulsec` compiler (32 `infection` targets, 180s total budget, with `flip` TSV + structure mutator)**: `baseline` `2/32` (157.7s) vs `adaptive` `2/32` (179.7s, 0 errors).
- **`pulsetok` vocab (24 surviving targets, 120s total budget, without `flip` TSV + structure mutator, measured on v0.1.0)**: `baseline` `4/24` (106.1s) vs `adaptive` `3/24` (119.8s, 0 errors). *(v0.1.6 keeps Stage 1 Probe on the fast path `TF_PROP=0` with `--probe-seed-limit` and defers `TF_PROP=1` to Stage 2 Exploit for confirmed infected survivors.)*

## Verification

- **PulseEquiv LLVM-IR equivalence proofs** (`verify/pequiv.json`, `make verify-pequiv`, requires `pulse-equiv >= v0.4.0`):
  - Compiles `engine/tf_simd_cov.h` directly to LLVM IR and runs `16/16` checks across **AArch64 NEON, x86_64 AVX2, and scalar** (`11` `Equal (checked)` F\*-verified LRAT proofs + `5` `NotEqual (replayed)` F\* concrete-semantics mutant checks):
    - `tf_cov_has_nonzero_64` and `tf_cov_nonzero_mask_256` (NEON = scalar, AVX2 = scalar, NEON = AVX2 on 16-byte-aligned 64B/256B input buffers).
    - `tf_cov_clear_block64` (NEON = scalar, AVX2 = scalar, NEON = AVX2 against the scalar zero-fill loop on 16-byte-aligned, poison-initialized 64B output buffers with all 64 bytes written).
    - `tf_cov_bucket_bit` (256-entry constant LUT vs. branch specification on arm64 and x86_64).
    - 5 non-vacuity mutant checks (`NotEqual (replayed)`).
  - Unaligned tail boundaries remain covered by `test/test_cov_regions.c`.
- **Z3 SMT checks** (`verify/z3_simd_cov.py`, `make verify-z3`):
  - Parses the 256-entry coverage bucket LUT directly from `engine/tf_simd_cov.h` and proves bit-for-bit equivalence against the bucket specification.
  - Proves algebraic equivalence of the AArch64 NEON, x86_64 AVX2, and scalar 256-byte and 64-byte all-zero check expressions.
- **Proof-Guided Sanitizer integration** (`test/test_pgs_integration.sh`, `make test-pgs`, requires `proof-guided-sanitizer >= v0.3.0`):
  - Verifies `bin/tf-cc` + `pgs-cc` (`--pgs-*` auto-routing, `TF_REAL_CC=pgs-cc`, and `-x c` compile+link regression), asserts `asan_elided_functions >= 1` and `ubsan_checks_removed >= 1` on a PAL-verified kernel, verifies an unverified heap-buffer-overflow triggers ASan (`exit 77` + crash artifact), and compares 2s throughput on identical seed corpora and LLVM@22 clang (observed on macOS arm64: `540,964` vs `3,614 exec/s`, `~150×` on a tight PAL XOR-copy harness).
- **F\* proofs**:
  - `fstar/TfInfect.fst`: formally verified infection-set distance geometry, extracted directly via KaRaMeL to `runtime/generated/TfInfect.{h,c}`.
  - `fstar/TfBandit.fst`: formally verified mathematical bounds for the integer adaptive bandit (`harness/tf_bandit.c` is tested against PICT cases in `test/test_bandit.c`).
- **TLA+ models** (`tla/*.tla`): model-checks `TfFuzzer`, `TfMinimize`, `TfFork`, `TfCampaign`, `TfCampaignStatus`, `TfBoundary`, and `Archive`.
- **PICT combinatorial suites & CI**: 12 pairwise/3-way PICT models (`test/*.pict`) and GitHub Actions CI across `ubuntu-latest` (x86_64) and `macos-15` (arm64).

## Build from Source

If you are on another platform or developing on `targeted-fuzzing` itself (requires `clang`, `make`, and Python 3.9+):

```sh
git clone https://github.com/t-k/targeted-fuzzing.git
cd targeted-fuzzing
make engine
make install PREFIX=~/.local
```

## Documentation

- [Vision](docs/vision.md) and [Design](docs/design.md)
- [Compatibility Matrix](docs/compatibility.md) and [Migration Guide](docs/migration.md)
- [Reliability](docs/reliability.md), [Evaluation](docs/evaluation.md), and [Release Criteria](docs/release-criteria.md)
- [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE).
