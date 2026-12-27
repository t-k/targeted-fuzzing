# Changelog

All notable changes to `targeted-fuzzing` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-27

### Added
- **Shared corpus `-reload=N` and local-new corpus accumulation in `-fork=N`** (`engine/tf_fuzzer.c`): workers now add locally new coverage inputs to their in-memory corpus while publishing only globally new units to disk, and periodically reload newly discovered files from the shared corpus directory every `N` seconds (default `1`, `0` disables) using non-blocking `O_NONBLOCK|O_NOFOLLOW` regular-file checks.
- **Single-allocation OOM detection via `-malloc_limit_mb=N`** (`engine/tf_fuzzer.c`): implements `-malloc_limit_mb` (defaulting to `-rss_limit_mb`, `0` disables) via sanitizer malloc hooks even when LSan is disabled, catching untouched oversized allocations with `oom-*` artifacts and exit code `77` (warns if explicitly requested on builds without sanitizer malloc hooks).
- **`-create_missing_dirs=0|1` and MSan `__msan_unpoison` support** (`engine/tf_fuzzer.c`): creates missing corpus directories recursively when `-create_missing_dirs=1`, dynamically resolves `__msan_unpoison` to unpoison engine-allocated input buffers before target calls, and warns when multiple threads are detected after `LLVMFuzzerInitialize` before fork-based modes.
- **Corpus save-error diagnostics and `TF_MAX_CORPUS` eviction** (`engine/tf_fuzzer.c`): warns when the output corpus directory is unwritable or a unit save fails, tracks `"corpus_save_errors"` in `-tf_summary` JSON (aggregated across `-fork` workers), and evicts low-weight entries with a one-shot warning when `TF_MAX_CORPUS` (65,536) is reached.
- **Formal verification & CI gates** (`tla/check-mutants.sh`, `tla/TfFuzzerEmpty.cfg`, `scripts/check-proved-c.py`, `.github/workflows/ci.yml`, `test/mock_tmt_rt/`): expands TLA+ negative mutant checks to all 7 models (23 mutants including empty-corpus fallback), adds `scripts/check-proved-c.py` exact PAL-token and unproved-C lint, runs TLA+ and self-contained survey watchdog/timeout-cap tests in CI, and executes all 62 rows of `test/fuzzer_reliability.tsv` with strict status assertions.

### Changed
- **libFuzzer CLI compatibility adjustments** (`engine/tf_fuzzer.c`): `-seed=0` now selects a random seed (matching libFuzzer), `LLVMFuzzerInitialize` returning non-zero warns and continues per libFuzzer contract, dictionaries accept whitespace around `=` (`kw = "x"`) and skip entries > 128 bytes with a warning instead of failing, and timed-out `-merge=1` reports `MERGE-INCOMPLETE` with `"status": "incomplete"`, `"merge_complete": false`, and `"merge_unprocessed"` in summary JSON.
- **Renamed `eval/select.py` to `eval/select_targets.py`** (`eval/select_targets.py`, `eval/campaign.sh`, `eval/README.md`, `eval/trial.sh`): avoids shadowing Python's stdlib `select` module when invoking `python3 eval/campaign_targeted.py` or `python3 eval/b2.py` directly. *Migration*: update scripts calling `eval/select.py` to `eval/select_targets.py`.

### Fixed
- **`-fork` lifecycle, crash attribution, and budget accuracy** (`engine/tf_fuzzer.c`): distinguishes deadline stops from external interrupts so workers run exit-time LSan checks under `-fork -max_total_time`; adds parent-death guards (`PR_SET_PDEATHSIG` on Linux and `getppid()` watchdog monitoring on macOS); tracks `worker_in_target`, `worker_handled_crash`, and `sigterm_sent`/`sigkill_sent` separately to prevent duplicate artifacts, misclassified Ctrl+C interrupts, and `>64 KiB` `_exit(2)` config errors; blocks `SIGINT`/`SIGTERM` across `fork()` until slot setup completes; enforces per-worker `-runs` budgets across respawns; and restores already-executed healthy seeds from a 65,536-entry acquire/release shared hash table without re-spending budget.
- **Minimize/cleanse, merge, signal, and thread safety** (`engine/tf_fuzzer.c`): supports reproducing `oom-*` and `exit(0)` crashes in `-minimize_crash`/`-cleanse_crash` with parent-enforced per-input timeouts (even if `SIGALRM` is blocked) and LSan-delay separation; sanitizes merge log filenames, uses hidden `.tf.tmp.*` temp files, falls back from `link()` on hardlink-less filesystems, and propagates merge child interrupts/signals accurately; allows `SIGINT`/deadline interruption during hung custom mutators; clears counters after `LLVMFuzzerCustomCrossOver`; prevents concurrent non-ASan thread crashes from truncating artifacts; and restricts comparison-trace ring writes to the main thread.
- **`bin/tf-cc` wrapper robustness** (`bin/tf-cc`, `Makefile`): resolves symlinked `ROOT`, rewrites quoted/unquoted `-fsanitize=...fuzzer...` inside `@rspfile` (including across consecutive response files and `-Xlinker` argument boundaries) using a safe per-invocation temp directory, serializes auto-builds with timed `fcntl.flock` + FD inheritance + explicit unlock, and publishes `libtf_fuzzer.a` atomically via temp archive + `mv`.
- **Campaign, B2, survey, and runtime fixes** (`eval/campaign_targeted.py`, `harness/tf_kill.c`, `harness/tf_survey.c`, `eval/b2.py`, `eval/trial.sh`, `eval/verify_product.py`, `runtime/tf_rt.c`): aligns campaign slice `-timeout` with parent timeout and verifies timeout kills standalone via `TF_MUT_ONLY=1` with identical per-input budgets; preserves OOM/crash/timeout kind and `-rss_limit_mb` in B2 reproduction with absolute path normalization; detects `lf_*`/`afl*` launch failures in `trial.sh`; fixes p95 indexing in `verify_product.py`; adds `pass_done` completion check in `tf_survey.c`; and guards 32-bit `g_run_gen` wraparound in `runtime/tf_rt.c`.

## [0.4.0] - 2026-12-26

### Added
- **libFuzzer compatibility tuning flags & `-strict_flags=0|1`** (`engine/tf_fuzzer.c`): accepts 14 known harmless libFuzzer tuning flags (`-len_control`, `-reduce_inputs`, `-reload`, `-verbosity`, `-entropic`, `-close_fd_mask`, `-shuffle`, `-print_pcs`, `-print_coverage`, `-report_slow_units`, `-create_missing_dirs`, `-malloc_limit_mb`, etc.) with a coalesced single-line warning; pass `-strict_flags=1` (order-independent) to reject them and uninstrumented `counters=0` builds with exit code `2`.
- **Adaptive Value Profile & sampled slow-unit energy penalty** (`engine/tf_fuzzer.c`): when `-use_value_profile` is unset, starts with VP off for fast edge exploration and auto-enables after 1,024 stalled runs (shared across `-fork` respawns); sampled 1/64 slow-unit timing penalizes inputs >= 5 ms up to 64x (disabled when `-seed=N` is pinned for determinism).
- **Crash input hex & Base64 dump and `-fork` `SIGKILL` shm input recovery** (`engine/tf_fuzzer.c`): prints an async-signal-safe hex + Base64 dump for crashing inputs <= 256 B across signal, ASan, OOM, `exit()`, and LSan paths, and recovers the exact crashing input (<= 64 KiB) from seqlock-protected per-slot shared memory when a `-fork` worker is killed by `SIGKILL`/OOM killer.
- **Crash artifact cap in `-ignore_crashes=1` (`TF_MAX_ARTIFACTS`)** (`engine/tf_fuzzer.c`): caps newly created distinct artifacts (default `100`, `0` unlimited; deduplicated repeats and failed writes never consume slots) with an atomic-once warning.
- **Uninstrumented build diagnostics & one-shot nondeterminism warning** (`engine/tf_fuzzer.c`, `bin/tf-cc`): warns at link time in `tf-cc` and at startup when `counters=0` (and rejects under `-strict_flags=1`), and emits a one-shot diagnostic warning when `-seed=N` is pinned on a nondeterministic target.
- **Structured crash minimization, LSan leak minimize/cleanse, and `SIGINT` partial save** (`engine/tf_fuzzer.c`, `tla/TfMinimize.tla`): adds bracket/quote/sliding-window structural reduction, supports LSan leaks in `-minimize_crash=1` and `-cleanse_crash=1` via non-blocking pipe tags, speeds up minimize/cleanse by 36x–53x via pre-init `symbolize=0` re-exec, and persists partial verified reductions on `SIGINT`.
- **Richer `-tf_summary` JSON & log DX** (`engine/tf_fuzzer.c`): adds `"cov"`, `"average_exec_per_sec"`, `"new_units_added"`, and `"seed_str"` to summary JSON; prints `stat::new_units_added`, `stat::slowest_unit_time_sec`, and `stat::average_exec_per_sec` on all exit paths; adds `artifact=` to `FORK-DONE`, `REPLAY-OK`/`REPLAY-STOPPED` and `(replay)`/`(merge)` `max_len` tags, `seeds=`/`bytes=` to `INITED`, pre-banner `-merge=1` argument checks, `(interrupted)` on interrupted `MERGE-OUTER`, and sanitized per-reason corpus skip breakdowns.

### Changed
- **`-runs=N` counts initial seeds & replay suppresses default CWD artifacts** (`engine/tf_fuzzer.c`): `-runs=N` now counts total executions including initial seeds (and enforces total budget across `-fork -ignore_crashes=1` respawns), and single/multi-file replay no longer writes `./crash-*` into CWD unless `-artifact_prefix` or `-exact_artifact_path` is explicitly set. *Migration*: scripts relying on replay writing `./crash-*` into CWD should pass `-artifact_prefix=./`.
- **Empty path flags rejected with exit code `2`** (`engine/tf_fuzzer.c`): `-tf_summary=`, `-exact_artifact_path=`, and `-dict=` now fail fast with exit code `2` instead of being silently ignored.
- **Recursive TOCTOU-free corpus loading & dotfile skip warnings** (`engine/tf_fuzzer.c`): corpus loading, `-merge=1`, and auto-`max_len` scans traverse subdirectories via `openat(O_DIRECTORY|O_NOFOLLOW)` + `fdopendir` (depth cap 32) and report skipped hidden/symlink/non-regular/unreadable/too-deep entries (ignoring `.`, `..`, `.tf.tmp.*`, `.tf-tmp-*`).

### Fixed
- **ASLR `-seed=N` determinism without refresh-budget exhaustion** (`engine/tf_fuzzer.c`): filters ASLR pointers from 64-bit CMP/VP/I2S hooks using O(1) single-page OS virtual memory probes (`mincore`+`process_vm_readv` on Linux, `mach_vm_region` on macOS), 512-slot page caches, and an ASan shadow exclusion table.
- **Reliable LSan leak attribution under watchdog & backoff** (`engine/tf_fuzzer.c`): isolates the watchdog thread from global malloc/free hooks via zero-TLS `pthread_equal` + startup synchronization, adds exponential LSan backoff (`TF_LSAN_BACKOFF_MAX=16`) with a 16-entry fallback candidate ring and clean-heap `execve` isolation (`TF_LSAN_IN_PROBE=1`), and fixes `MERGE-OUTER` delta `new features added` + `new_units_added`.
- **`SIGPIPE` handling & `-fork` signal diagnostics** (`engine/tf_fuzzer.c`): catches `SIGPIPE` only when previously `SIG_DFL` and inside main-thread target execution (`g_in_user_call`), writes `status: "interrupted"` (`exit_code: 141`, `signal: 13`) for non-target `SIGPIPE` (e.g. piped to `head`), and atomically couples `last_artifact_sig` with `last_artifact` in `-fork` summaries.
- **Atomic artifact publishing & static archive harness linking** (`engine/tf_fuzzer.c`, `bin/tf-cc`): publishes artifacts atomically via temp file + `link()` + `unlink()` (eliminating `errno=17` races in `-fork`), wraps Linux links in `-Wl,--start-group ... -Wl,--end-group` (and orders `$LIB` before `$@` on macOS) for static-archive `LLVMFuzzerTestOneInput` harnesses, and makes OOM log writes and `-exact_artifact_path` fallback warnings single-write async-signal-safe.

## [0.3.0] - 2026-12-23

### Added
- **Per-input LeakSanitizer integration & `-detect_leaks=0|1`** (`engine/tf_fuzzer.c`): dynamically resolves `__lsan_do_recoverable_leak_check`, `__lsan_disable`, and `__sanitizer_install_malloc_and_free_hooks` via `dlsym`, detects leaking inputs during fuzzing/replay (with one-time lazy-cache confirmation re-run under full timeout/SIGINT supervision and a per-input check cap), saves `leak-<hash>` artifacts, and ensures `summary.json` (`status: "leak"`, `exit_code: 77`) always agrees with process exit code `77`.
- **Startup preflight validation for output paths** (`engine/tf_fuzzer.c`): validates `-tf_summary` (existing file, symlink, directory, parent directory), explicit `-artifact_prefix`, `-exact_artifact_path`, and same-target collisions between `-tf_summary` and `-exact_artifact_path` before running any target inputs (failing fast with exit code `2` and explicit reason while preserving `O_EXCL|O_NOFOLLOW` and read-only cwd compatibility when `-artifact_prefix` is not explicitly set).
- **Post-link user `main()` override detection in `tf-cc` / `tf-cxx`** (`bin/tf-cc`, `engine/tf_fuzzer.c`): detects when a linked binary defines `LLVMFuzzerTestOneInput` without linking `libtf_fuzzer` (e.g., forgetting `LIB_FUZZING_ENGINE=-fsanitize=fuzzer` or `-DFMT_FUZZ_LINKMAIN=Off`), removes newly created misleading outputs, and prints remediation guidance (opt-out via `TF_ALLOW_USER_MAIN=1`; safely skips dry-run flags such as `-###`, `-fsyntax-only`, `-r`, `-bundle`, and `@rsp`).
- **Observability & CLI ergonomics** (`engine/tf_fuzzer.c`): periodic `PULSE` progress lines driven by watchdog without hot-loop syscalls, `INITED` summary + all-seed-zero-coverage warning, single-file `Executed <file> in <N> ms` logs, separated `cov:` (edges) and `ft:` (features), `-version=1` / `--version` / `-h`, unknown-option hints (`-jobs` / `-workers` → `-fork=N`), and `abort()` / synchronous crash stack traces via guarded `__sanitizer_print_stack_trace()`.
- **PAL proofs & TLA+ verification extensions** (`engine/tf_policy.h`, `verify/pal_policy_entry.c`, `verify/verify-pal.sh`, `tla/TfFork.tla`, `tla/check-mutants.sh`): proved `tf_corpus_auto_max_len` and `tf_minimize_read_limit` in F*/Pulse, and extended `TfFork.tla` with shared bad-seed resolution (`BadSeedResolved`), `stalledRespawns`, and `MaxTotalRespawns` plus single-mutation negative checks.

### Changed
- **Auto-expand corpus `max_len` & unify `minimize`/`cleanse` read limits** (`engine/tf_fuzzer.c`, `engine/tf_policy.h`): when `-max_len` is omitted, corpus loading automatically expands `max_len` up to `1 MiB` to match the largest seed (emitting a warning whenever seeds are clamped or skipped), and `-minimize_crash=1` / `-cleanse_crash=1` accept inputs up to `64 MiB` by default (still honoring explicit `-max_len`) with dynamically grown buffers and matching non-ASan guard pages.
- **Decouple CMP/Mem-TORC I2S from `-use_value_profile`, make VP ASLR-independent, and share VP across `-fork`** (`engine/tf_fuzzer.c`): `-use_value_profile=0` keeps CMP/Mem-TORC AutoDict I2S active, `vp_mark` normalizes PCs via a 4 KiB page-cached `dladdr` module-base lookup for deterministic `-seed` runs under ASLR, and `-fork=N` shares the Value Profile bitmap via `mmap` atomic OR to prevent `N`-way corpus bloat.
- **Strict dictionary parser with dynamic capacity** (`engine/tf_fuzzer.c`): removed the silent `1024`-entry cap, added line-numbered rejection of malformed syntax, embedded NULs, empty/whitespace keys, invalid `\xHH` escapes, and I/O errors (`ferror`), reported loaded entry counts, and enabled dictionary insertion from empty inputs. *Migration*: dictionaries with malformed lines or empty files now exit `2` instead of being silently skipped.
- **Respect process `umask` for artifact/corpus/minimize permissions** (`engine/tf_fuzzer.c`): `save_file_excl` and `corpus_save_new_file` now apply `0666 & ~umask` instead of hardcoding `0644`.

### Fixed
- **Crashing-seed infinite respawn loop & parent stat aggregation in `-fork -ignore_crashes=1`** (`engine/tf_fuzzer.c`): workers record active seed hashes in shared memory before execution so crashing seeds (including empty/synthetic seeds) are skipped across respawns; timed runs reset `stalled_respawns` on coverage progress (up to `100,000` total respawns, or explicit `TF_MAX_RESPAWNS`); supervisor now reports accurate `corpus_size`, worker-inclusive `max_rss_kb`, deduplicated `cov`/`ft`, and aggregated `stat::` lines.
- **Artifact save failure reporting, `-exact_artifact_path` fallback, `cleanse` early-stop warning, `-runs=N` exact count, and async OOM wording** (`engine/tf_fuzzer.c`): `save_artifact_safe_ex` reports `errno` and failed paths, treats identical existing content-addressed `crash-*` files as success, falls back to `<prefix><kind>-<hash>` when `-exact_artifact_path` already exists, warns when `-cleanse_crash` stops early at run/time limits, removes the `+1` off-by-one on empty-corpus `-runs=N`, and reports `rss_kb`/`limit_mb` with `signal=0` on async OOM.

## [0.2.1] - 2026-12-22

### Fixed
- **Alternate signal stack (`sigaltstack` + `SA_ONSTACK`) for stack overflow capture** (`engine/tf_fuzzer.c`): infinite recursion stack overflows no longer kill the signal handler with exit code `139` and empty output; `libtf_fuzzer` now reliably saves a crash artifact, writes the JSON summary, and exits with `77` (so `eval/campaign_targeted.py` classifies stack-overflow mutants as `KILLED_VERIFIED` rather than `ENGINE_ERROR`).
- **Preserve sanitizer signal handlers (ASan SEGV / stack-overflow diagnostics)** (`engine/tf_fuzzer.c`): when `__sanitizer_set_death_callback` is available, existing non-default signal handlers for `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGTRAP`/`SIGABRT` are preserved instead of overwritten, restoring full `AddressSanitizer: SEGV` / `stack-overflow` stack traces alongside artifact and summary output.
- **No silent truncation on replay or `-merge=1`** (`engine/tf_fuzzer.c`, `engine/tf_policy.h`): replay mode executes full input files without silently truncating at default `-max_len=4096` (rejecting only inputs above the 64 MiB hard limit with exit code `2`), and `-merge=1` never writes truncated files (preserving full length by default and skipping inputs exceeding an explicit `-max_len`).
- **Non-`ok` exit on `-ignore_crashes=1` respawn exhaustion & signal-crash stats** (`engine/tf_fuzzer.c`, `engine/tf_policy.h`, `tla/TfFork.tla`): exhausting the 1,000-respawn budget now terminates with `status: "crash_limit"` and exit code `77` instead of `status: "ok"` / `0`, `handle_crash_signal` now accumulates `total_execs` and `total_features` into shared stats, and JSON summaries now include `"crashes"`.
- **Crash-isolated `-merge=1`, responsive `SIGINT` on hangs, 16-byte aligned non-ASan inputs, auto temporary shared corpus for `-fork`, responsive RSS/OOM monitoring, and `Makefile` `CC` default** (`engine/tf_fuzzer.c`, `engine/tf_policy.h`, `Makefile`):
  - `-merge=1` isolates target execution in child processes so crashing inputs are skipped and valid inputs still merge with exit code `0`.
  - `SIGINT`/`SIGTERM` while inside a hung target immediately writes the summary and exits `130`.
  - Non-ASan guard-page inputs are 16-byte aligned (`tf_aligned_guard_offset`) so `uint32_t*` / `uint64_t*` harnesses pass under UBSan (note: non-16-byte-multiple inputs have up to 15 zero-padded trailing bytes before the guard page; use ASan for exact 1-byte OOB detection).
  - `-fork` / `-ignore_crashes` without a corpus directory automatically creates and cleans up a temporary shared corpus directory so progress persists across restarts.
  - Watchdog thread monitors RSS every 20 ms and post-execution checks save an `oom-*` artifact with `status: "oom"` and exit code `77`.
  - `Makefile` uses `ifeq ($(origin CC),default)` so `make engine` / `make test` defaults to `clang` instead of GNU Make's built-in `cc`.

### Added
- **C-with-PAL formal proofs for engine policy kernels** (`engine/tf_policy.h`, `verify/pal_policy_entry.c`, `verify/verify-pal.sh`, `verification/unproved-c.tsv`): proved M2 input-length policy, M3 fork respawn/final-status invariants, and S3 16-byte guard alignment in F*/Pulse (`pal --portable --report_assumes error`), plus `test/test_policy.c`, `test/test_fuzzer_reliability.sh`, `test/fuzzer_reliability.pict`, and `TfFork` negative mutants in `tla/check-mutants.sh`.
- **Release workflow test gate & expanded CI** (`.github/workflows/release.yml`, `.github/workflows/ci.yml`): release builds now run `test_policy`, `test_bandit`, `test_cov_regions`, and all standalone fuzzer test suites (including `test_fuzzer_reliability.sh`) before publishing release assets.

### Changed
- Reconciled `docs/compatibility.md`, `docs/release-criteria.md`, and `docs/design.md` with current engine capabilities and B1/B2 evidence, and ignored untracked local experiment dumps under `results/` while keeping tracked bug witnesses under `results/pulsec/bugs/`.

## [0.2.0] - 2026-12-17

### Changed
- **Explicit 5-state target classification and non-zero CI exit codes in `eval/campaign_targeted.py`**: each target now records an explicit `status` (`KILLED_VERIFIED`, `NOT_KILLED_WITHIN_BUDGET`, `NOT_RUN`, `INCONCLUSIVE`, or `ENGINE_ERROR`) aggregated monotonically across slices, and `summary.json` adds `campaign_status` (`COMPLETE` / `INCOMPLETE` / `ENGINE_ERROR`), `status_counts`, `not_killed_count`, `not_run_count`, and `inconclusive_count`. Parent timeouts (`parent_timeout`), `rc == 0` runs with missing/invalid/non-`ok` summaries, failed/incomplete replays, and unrun targets (`attempts == 0`) are no longer masked as normal undetected runs, and the CLI now exits `1` on `ENGINE_ERROR`, `2` on input/argument errors, and `3` on `INCOMPLETE` (`INCONCLUSIVE` or `NOT_RUN`) instead of `0`. *Migration*: CI scripts invoking `eval/campaign_targeted.py` should treat exit code `0` as complete evaluation and handle `1`/`2`/`3` as failures.
- **Strict target TSV validation, launch error handling, and atomic exclusive witness writes in `eval/campaign_targeted.py`**: `load_targets()` now rejects malformed rows (`< 7` columns or empty required fields), non-integer or out-of-range `site`/`rule`/`op` (uint32 decimal) and `param` (uint64 hex), duplicate mutant IDs, invalid regression IDs (`.`, `..`, leading dot), and case-insensitive sanitized regression filename collisions (e.g., `a/1` vs `a:1`, `A01` vs `a01`) with line-numbered `ValueError` (CLI exit `2`) before creating `--out`. Non-executable `--binary` paths and invalid `--runs`/`--max-len` (`< 1`) are rejected up front (CLI exit `2`), exploration and mutant replay explicitly force `TF_ORIG_ONLY=0`, runtime subprocess `OSError` failures are recorded via a structured flag as `ENGINE_ERROR` with `summary.json` preserved, deeply nested summary JSON (`RecursionError`) is safely rejected as `INCONCLUSIVE`, summary validation requires exact non-boolean integer `exit_code` and positive integer `execs` across explore and replay, and regression witnesses are written to a same-directory temporary file and published atomically via `os.link` so existing files are never overwritten and partial files are never left at the final path.
- **Clarified `README.md` benchmark & replay wording**:
  - Corrected the `pulsetok` supplementary run summary to distinguish per-target Mann-Whitney `A12 = 0.89, p = 0.002` on the single detected target (`ptok_hf_json.c:336`, `lf_plain` `2/10` vs `tf_plain` `9/10`, `tf_plain` 10-trial median `10.03s`) from the 10-target mean `A12 = 0.539` and noted that raw `pulsetok` trial logs are unarchived.
  - Narrowed witness replay wording from `exact failure` to `same failure class (crash or timeout)` and noted the sanitized witness filename.
  - Documented B1 per-target counts (`5/10` targets: `+1` newly detected, `-1` missed; `worse: 0` at `p < 0.05`), B2 `500k` runs cap (all 29 undetected trials reached 500k runs before 3s), and the archive capture commit (`1d02ba2`, ancestor of `v0.1.0`).

### Added
- **Formal state-transition verification and combinatorial tests for campaign statuses** (`tla/TfCampaignStatus.tla`, `tla/TfCampaignStatus.cfg`, `test/campaign_status.pict`, `test/campaign_status.seed.tsv`, `test/campaign_status.tsv`, `test/test_campaign_targeted.py`): added TLC model checking for the 5-state status lattice and CLI exit-code invariants, plus 32-row 3-way PICT tests and CLI exit-code/input-validation regression tests.

## [0.1.6] - 2026-12-14

### Performance
- **Fast-path Stage 1 Probe & infection-gated `TF_PROP=1` in `eval/campaign_targeted.py`**: Stage 1 Probe now always runs on the fast path (`TF_PROP=0`) across all mutant classes, and Stage 2 Exploit enables downstream propagation divergence tracking (`TF_PROP=1`) only for targets confirmed as infected yet still unkilled (`infected > 0 && !killed`), eliminating Probe throughput drops when `--flips` TSV is omitted.
- **Stratified lightweight Probe seed subset (`--probe-seed-limit`)** (`eval/campaign_targeted.py`): added `--probe-seed-limit N` (default `64`, `0` for unlimited) to select a deterministic stratified subset (smallest half + evenly spaced size strata) of valid seeds for Stage 1 Probe while running Stage 2 Exploit with the full seed corpus. Seeds are enumerated lazily via `os.scandir` with a bounded preprocessing deadline (reserving at least `1.0s` for initial Probe), filtering dotfiles, symlinks, FIFOs, path-separator names, and `> max_len` files, and materialized into an isolated per-slice directory so targets cannot tamper with subsequent slices.

### Added
- **Expanded PulseEquiv v0.4.0 LLVM-IR suite & PGS v0.3.0 `-x c` regression** (`verify/pequiv.json`, `test/test_pgs_integration.sh`, `README.md`): extended `make verify-pequiv` to `16/16` checks covering AArch64 NEON, x86_64 AVX2, and scalar `has_nonzero_64` / `nonzero_mask_256` / `clear_block64` (all 64B written) plus the 256-entry `bucket_bit` LUT (`11` F\*-verified LRAT proofs + `5` non-vacuity mutant checks), and added a `tf-cc` + `pgs-cc` `-x c` regression test.
- **Expanded campaign PICT suite & unit tests** (`test/prop_campaign.pict`, `test/test_campaign_targeted.py`): added `SeedScale` axis (`56` 3-way rows, `7` required cases) and deterministic tests for Probe `TF_PROP=0`, Exploit infection-gated `TF_PROP=1`, stratified seed subsetting, excluded-seed backfill, slice isolation, unreadable/missing seed directories, and bounded preprocessing deadlines.

## [0.1.5] - 2026-12-13

### Added
- **Direct LLVM-IR equivalence verification via PulseEquiv** (`engine/tf_simd_cov.h`, `verify/pequiv_entries.c`, `verify/pequiv.json`, `Makefile` target `verify-pequiv`): extracted the shipped SIMD coverage scanning and bucket LUT helpers into `engine/tf_simd_cov.h` and added an F\*-verified LRAT proof suite (`6/6` checks: NEON vs. arm64/x86_64 scalar for 16-byte-aligned 64B and 256B zero-skip masks plus non-vacuity mutant checks).
- **Proof-Guided Sanitizer (`pgs-cc` / `pgs-cxx`) integration** (`bin/tf-cc`, `test/test_pgs_integration.sh`, `Makefile` target `test-pgs`): auto-routes `--pgs-*` flags (including space-separated `--pgs-cert <path>` / `--pgs-key-file <path>`) to `pgs-cc` / `pgs-cxx` when `TF_REAL_CC` is unset (with explicit `PGS_DIR` taking precedence over `PATH`), prevents `libtf_fuzzer.a` auto-builds from inheriting PGS sanitizer instrumentation, and validates ASan/UBSan elision counts + unverified heap OOB crash detection (`exit 77` + artifact; observed `540,964` vs `3,614 exec/s`, `~150×`, on a tight PAL XOR-copy harness with identical LLVM@22 clang and seed corpus on macOS arm64).

### Fixed
- **`tf-cc` / `tf-cxx` `-x c` / `-x c++` language leak into `libtf_fuzzer.a`** (`bin/tf-cc`, `test/test_fuzzer_advanced.sh`): insert `-x none` before appending `libtf_fuzzer.a` at link time so stdin compiler probes (`echo ... | tf-cc -x c -fsanitize=fuzzer -`) no longer fail trying to parse the archive as C/C++ source.

## [0.1.4] - 2026-12-13

### Fixed
- **Deduplicate multi-TU 8-bit counter registrations** (`engine/tf_fuzzer.c`): subtract already-registered intervals in `__sanitizer_cov_8bit_counters_init` so repeated per-TU registrations of the merged `__sancov_cntrs` section no longer inflate `g_total_counters` or rescan the same counter memory $N$ times, while keeping existing `g_global_cov`/`g_edge_freq` offsets stable on late registrations and rejecting table overflows all-or-nothing with a one-time warning.
- **Unaligned AVX2 access UB & GCC `-Wstringop-overflow` hygiene** (`engine/tf_fuzzer.c`): replace direct `__m256i *` casts in AVX2 counter loops with `memcpy`-based `tf_avx2_loadu`/`tf_avx2_storeu` helpers and clamp `encode_le`/`encode_be` widths to 8 bytes.

### Performance
- **256-byte hierarchical SIMD zero-skip & Zero-on-Scan `clear_counters`** (`engine/tf_fuzzer.c`, `verify/z3_simd_cov.py`): scan counters in 256-byte (4×64B) NEON/AVX2 blocks before falling back to 64B/8B/1B tails, and clear only non-zero blocks in `clear_counters` to avoid dirtying untouched BSS pages.
- **Measured macOS arm64 throughput gains**:
  - `fireemu-fstar` (`FEMU_FUZZ_TARGET_JSON`, 120 TUs): `counters=15,149,948 → 131,543`, `2,974 → 320,680 exec/s` (**107.8×**, **21.3×** vs. LLVM@22 `libFuzzer` 15,058 exec/s).
  - `eval/bench_large_counters.py` (same compiler, LLVM@22): 120-TU link `3.71M vs 1.41M exec/s` (**2.63×**); 1M unique counters (`1,048,592`) `37,510 vs 3,372 exec/s` (**11.12×**).

### Added
- PICT-driven unit test suite for counter region normalization and unaligned/boundary SIMD scanning (`test/cov_regions.pict`, `test/test_cov_regions.c`, CI Linux AVX2 + macOS NEON).
- Large-binary counter throughput regression benchmark (`eval/bench_large_counters.py`).

## [0.1.3] - 2026-12-13

### Performance
- **Zero-`snprintf` ASCII I2S + deferred target formatting** (`engine/tf_fuzzer.c`): replaced `snprintf` (`vfprintf`/`localeconv_l`) in `try_cmp_i2s_ascii` with a fast inline integer formatter (`fmt_u64_fast`) and `memchr` scan, formatting replacement values only on match.
- **Zero-PLT-`memcmp` inline register I2S scans** (`engine/tf_fuzzer.c`): replaced per-offset libc `memcmp` loops in `try_cmp_i2s_width` and `try_mem_i2s` with register-width integer comparisons (`uint16_t`/`uint32_t`/`uint64_t`) and `memchr` pre-filtering.
- **Zero-malloc splice & single-copy execution** (`engine/tf_fuzzer.c`): reused a preallocated `g_splice_buf` in crossover/splice mutations and eliminated the duplicate per-execution `memcpy(g_cur_input, ...)` while preserving signal-safe crash artifact capture.
- **Integer cached Entropic tournament & division-free `rng_bound`** (`engine/tf_fuzzer.c`, `Makefile`): replaced per-iteration `double` divisions in 4-way Entropic selection with cached integer rarity + 128-bit cross-multiplication, switched `rng_bound` to multiply-high (`umulh`), and built `libtf_fuzzer.a` with `-O3`.
- **Measured macOS arm64 throughput gains**: `null_target` (no-ASan, `corp=7`) `4.17M → 8.19M exec/s` (**1.96×**), `null_target` (ASan, `corp=7`) `1.80M → 4.39M exec/s` (**2.43×**).

## [0.1.2] - 2026-12-13

### Fixed
- **Target `exit()` handling in single-process and `-fork` modes** (`engine/tf_fuzzer.c`): catch unexpected `exit(N)` / `exit(0)` calls inside `LLVMFuzzerTestOneInput` via `atexit` and per-worker clean-exit tracking in shared memory, saving a crash artifact and exiting with `77` instead of silently reporting `0`.
- **Supervisor-initiated `-fork` stop classification** (`engine/tf_fuzzer.c`): track supervisor-requested worker stops so deadline expiry (`-max_total_time`) and parent `SIGINT`/`SIGTERM` never miscount killed workers as crashes (`0` on deadline, `130` on interrupt, `crashes=0`).
- **Filtered seed retention in `eval/campaign_targeted.py`**: copy kept seeds as regular files rather than symlinks in `_prepare_seed_dir()` so `libtf_fuzzer`'s `O_NOFOLLOW` loader actually executes kept seeds when any seed is excluded.
- **Uniform wall-clock timing in `eval/trial.sh`**: measure all variants (libFuzzer, `libtf_fuzzer`, AFL++, boundary) using the same parent-process monotonic clock instead of mixing external integer seconds with internal `elapsed_ns`.

### Changed
- Clarified `README.md` B2 benchmark wording (`5 synthetic targets` in `eval/bench_targets.c`) and explicit formal verification scope (C-source-linked vs. model-level proofs).

## [0.1.1] - 2026-12-13

### Added
- Automated GitHub Releases workflow (`.github/workflows/release.yml`) publishing prebuilt `linux-x86_64` and `darwin-arm64` archives with `SHA256SUMS.txt`.
- One-line checksum-verified installer script (`scripts/install.sh`).

### Changed
- Updated `README.md` Quick Start to lead with prebuilt release installation instead of building from source.

## [0.1.0] - 2026-12-13

### Added
- **Standalone libFuzzer-compatible engine (`libtf_fuzzer.a`)** (`engine/tf_fuzzer.{h,c}`):
  - Drop-in compatibility with `LLVMFuzzerTestOneInput`, `LLVMFuzzerInitialize`, `LLVMFuzzerCustomMutator`, `LLVMFuzzerCustomCrossOver`, and `LLVMFuzzerMutate`.
  - Drop-in compiler wrappers (`bin/tf-cc`, `bin/tf-cxx`) that rewrite `-fsanitize=...fuzzer...` to `fuzzer-no-link` and link `libtf_fuzzer.a` automatically, including on macOS Apple Clang.
  - SIMD (AArch64 NEON / x86_64 AVX2) 64-byte Zero-on-Scan coverage merging with Z3 equivalence proof (`verify/z3_simd_cov.py`).
  - Lock-free watchdog thread, `PROT_NONE` end-guard zero-malloc input buffer (non-ASan builds), dynamic Entropic corpus scheduling, CMP/Mem-TORC AutoDict I2S, and auto-token / balanced-span structure-aware mutator.
  - Full operational CLI: `-runs`, `-max_total_time`, `-max_len`, `-seed`, `-timeout`, `-rss_limit_mb`, `-artifact_prefix`, `-exact_artifact_path`, `-only_ascii`, `-use_value_profile`, `-dict`, `-merge=1`, `-minimize_crash=1`, `-cleanse_crash=1`, `-fork=N`, `-ignore_crashes=1`, `-tf_summary=PATH`.
- **Targeted Mutation Fuzzing & Surviving-Mutant Campaign Orchestrator**:
  - 2-arm integer adaptive bandit (`harness/tf_bandit.{h,c}`) with F* proof (`fstar/TfBandit.fst`) for dynamically balancing generic vs. target-operand I2S mutation.
  - Downstream propagation divergence feedback (`runtime/tf_rt.{h,c}`, `TF_PROP=1`) covering integer, float, pointer, and logical sites with bounded resynchronization and truncation detection.
  - Adaptive surviving-mutant campaign orchestrator (`eval/campaign_targeted.py`) with 4-class classification from `survey` + `flip`, function/file corpus sharing, Probe→Exploit budget allocation, strict wall-clock deadline enforcement, verified regression witness export (`regressions/*.input`), and oracle-gap/equivalent candidate reporting.
- **Verification & Evaluation Infrastructure**:
  - Official B1+B2 replacement criteria evaluator (`eval/replacement.py`) and archived evidence (`docs/evidence/`).
  - TLA+ models (`tla/*.tla`), PICT combinatorial suites (`test/*.pict`), F* proofs (`fstar/*.fst`), Z3 proofs (`verify/z3_simd_cov.py`), and GitHub Actions CI (Linux x86_64 + macOS arm64).
- **Distribution**:
  - MIT License (`LICENSE`) and `make install PREFIX=...` target.
