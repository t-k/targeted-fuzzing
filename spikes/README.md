# Feasibility spikes

Three checks made before writing any F\*/Pulse code. Each one could change the design if it failed.

| Spike | Question | Script |
|---|---|---|
| S1 | Can a source be compiled with TMT-C probes (`tmt-cc`) and `-fsanitize=fuzzer,address,undefined` together, and does the result run under libFuzzer? | `pulsec/build.sh`, `pulsec/check1.sh` |
| S2 | Does libFuzzer on macOS treat counters that a probe runtime registers at start-up as coverage, so that branch distance can guide it? | `s2-counters/run.sh` |
| S3 | Can a harness switch one mutant on and off inside one process and compare the output of the original and the mutant on the same input? | `pulsec/build.sh`, `pulsec/check3.sh` |

`rt/spike_rt.c` is a probe runtime for the TMT-C probe ABI v1 (`tmt_c_rt.h`). Objects compiled by `tmt-cc -c` are linked with it instead of TMT-C's runtime archive. It has three modes, set between runs: off (every site evaluates the original comparison inline), observe (every site calls the runtime; target sites write their branch distance into counters registered with libFuzzer), and mutant (one site evaluates its mutant).

## Requirements

- clang with the libFuzzer runtime (`SPIKE_CC`, default Homebrew `llvm@22`)
- `tmt-cc` from targeted-mutation-c on `PATH`; its runtime directory is copied once to `build/tmt-rt-snapshot` so later reinstalls do not change a run
- Node.js (pulsec spikes only) and a pulsec checkout (`PULSEC_DIR`, read through `git archive HEAD`)

## Running

```sh
sh spikes/s2-counters/run.sh 5 3000000 120 4   # trials, max runs, max seconds, parallel jobs
sh spikes/pulsec/build.sh
sh spikes/pulsec/check1.sh 30000               # executions per variant
sh spikes/pulsec/check3.sh 1 4                 # every nth site, parallel jobs
```

Outputs go to `build/spikes/`.

## Notes

- libFuzzer reads `-seed_inputs=@file` as one comma-separated line. A newline-separated list loads nothing and libFuzzer does not complain.
- Corpus directories are avoided: on a loaded macOS host each corpus file write took about 45 ms, which made the distance-fed S2 variant look seven times slower than it was.
- Homebrew clang may pin an SDK that is not installed; `common.sh` passes `-isysroot $(xcrun --show-sdk-path)`.
- The S3 switch harness reads the whole mutant list before its first `fork`. Reading it line by line while forking broke the first run: a child that died through a path flushing stdio sought the shared descriptor back, and the parent read mutants again or read spliced lines.

## Results (2026-12-09, macOS arm64, Homebrew clang 22.1.8, targeted-mutation-c 0.4.0, pulsec a4c1fd6)

- S1: `lowering.c` with 1346 probe sites linked into pulsec's fuzz target with `-fsanitize=fuzzer,address,undefined`. From 3055 seeds, 30,000 executions each without probes, with TMT-C's runtime (control and `TMT_C_MUTANT` replay) and with the spike runtime: no crash, no libFuzzer error. Probes add about 17% inline 8-bit counters (the inline gate's branches) and about 8 to 10% CPU time with every mutant off.
- S2: libFuzzer loaded the runtime's 2080 counters as a second module. Two chained 64-bit equalities were found in 5 of 5 trials with distance written to the counters (1.04M to 1.81M executions) and in 0 of 5 without (3M each). Plain libFuzzer with its comparison tracing and `-use_value_profile=1` found it in 15k to 337k executions, because it writes compared constants into the input; distance alone does not beat it.
- S3: 1289 comparison mutants of `lowering.c` over 3056 seeds, one forked child per mutant, switched on and then off inside that child. Originals were deterministic and matched after switching back in every child. 345 mutants were unreached, 245 reached but never changed their comparison, 150 changed it without changing the output, 493 changed the output, 47 stopped in ASan or UBSan and 9 ran past 60 s.
- S4 (`pulsec/kill.c`, `pulsec/s4.sh`): kill search for five mutants that only one or two seeds killed in S3, with those seeds left out; 5 trials of up to 300 s or 2M executions per variant. `byte < 32` (L710): plain 2/5, distance 2/5, distance with input-to-state 5/5 at 8k to 12k executions. `digit >= base` (L332): 3/5 for every variant. `at - whole > 16` (L695): plain 3/5, distance 1/5, distance with input-to-state 0/5. L331 and L2097: no variant killed them; L331 had its comparison changed hundreds of times without the output changing. Input-to-state helps where the input byte is compared directly; distance alone did not help, the site was reached in about 0.1% of executions, and an infection often did not reach the output.

## S5: CBMC equivalence triage of one function (2026-12-10)

`spikes/cbmc-triage/`: `triage_write_bytes.c` includes the tmt-cc instrumented `lowering.c` with a CBMC model of the probe runtime (`tf_cbmc_rt.h`), runs `write_bytes` twice from the same symbolic writer state (capacity at most 4, at most 4 bytes written), first with the mutant off and then on, and asserts that the two writers agree.

| Mutant | Result | Reading |
|---|---|---|
| site 1 `size > limit - length` to `>=` | differs | fails exactly at the limit |
| site 2 `end > capacity` to `>=` | differs in `capacity` only | same bytes; only the internal capacity grows earlier |
| site 3 `capacity > limit` to `>=` | equivalent | at equality both set `capacity = limit` |
| site 4 `capacity < end` to `<=` | equivalent | at equality both set `capacity = end`; S4 had already suspected it |

Each run takes about 1 s.

Lessons:

- The environment must be the same in both runs. CBMC's `realloc` fails nondeterministically and independently per call, so the first attempt reported spurious differences (one run's `realloc` failed, the other's did not). The model makes allocation always succeed, as in the fuzzer's runs.
- What counts as observable decides the verdict. Site 2 differs only in internal state that the output never shows. Triage needs, per target, a projection of the state to compare (the analogue of `tf_target_observe`), or a harness over a longer call sequence that ends in the output.
- Name nondeterministic functions `nondet_*`; other bodyless functions are reported as `no body` failures.

## S6: CBMC triage with the real probe runtime, one function, every survivor (2026-12-10)

`spikes/cbmc-triage/triage_utf8_step.c` and `run_utf8_step.sh`: every pulsec survivor (reached, never killed by the 3055 seeds) in `tmt_dts_utf8_step` (`native/compiler/dts.c`), 64 mutants. Unlike S5, the harness links the fuzzer's own runtime (`runtime/tf_rt.c`, `TfInfect.c`, TMT-C's `tmt_c_rt_core.c`): the original run has the runtime off, and the mutant run sets the mutant with `tf_rt_set_mutant`, so the mutant semantics are the fuzzer's by construction for all four rules (S5's model covered only operator replacement). The precondition is the function's own PAL contract (`text._length == size && at < size`); the text is at most 8 symbolic bytes. Host and campaign builds number sites differently, so mutants are matched by line and column. Results: `spikes/cbmc-triage/results/s6-utf8-step.tsv`.

| Survey class | Locally differs | Mutant reads out of bounds | Equivalent |
|---|---|---|---|
| Infected, not killed (36) | 33 | 3 | 0 |
| Reached, not infected (28) | 24 | 3 | 1 |

- 63 of 64 survivors are locally distinguishable, so for this function the fuzzer's failures are reach and propagation, not equivalence. Example: `lead < 0x80` to `lead >= 0x80` changes the comparison on 94 seeds and never changes the output.
- The one equivalent mutant, `lead >= 0xf0` to `lead >= 239`, is masked by the earlier `(lead & 0xf0) == 0xe0` branch, which already returns for 0xef.
- The six out-of-bounds mutants weaken a `size - at < n` guard; CBMC reports the read past `size`, a local kill by a memory error.
- Time: median about 25 s per mutant on a loaded host (load average 15 to 30), 27 minutes in all, run one after another.

Lessons:

- CBMC runs `__attribute__((constructor))` functions during initialization. The runtime's counter registration loop (2080 iterations) cut at `--unwind 9` blocked every path, and every check passed vacuously: the first run called `lead < 0x80` to `<=` equivalent. The loop must be unwound fully (`--unwindset tf_rt_register_counters.0:2081`), the hooks it calls need bodies, and a reachability check (`TF_REACH`, an `assert(0)` that must fail) runs first.
- Check setup calls with `assert`, not `__CPROVER_assume`: the harness first assumed `tf_rt_set_mutant(...) == 0`, but success returns 1.
- A verdict counts only when the equality assertion is the sole failure; any other failure is classified separately.

## S7: entry-point triage does not scale (2026-12-10)

`spikes/cbmc-triage/triage_fast_strip.c` runs pulsec's `tmt_fast_strip_module` (the instrumented `fast-strip.c`, 1255 sites) twice, runtime off and mutant on, and compares the result kind, length, edited flag and bytes, so that a counterexample would be a whole input. `seed_h.py` turns a seed into a header with chosen bytes left symbolic.

| Source | Result |
|---|---|
| 3 symbolic bytes | formula not built in 10 minutes (`--dimacs`, `--unwind 6`; `fast_strip_body` recurses) |
| 39-byte seed, all concrete | 25 s, end reached |
| same seed, 2 symbolic bytes | not finished in 15 minutes |
| same seed, 4 symbolic bytes | not finished in 15 minutes |

Once a byte is symbolic, every later step of the tokenizer and every loop up to the unwinding bound becomes symbolic as well. Triage stays local to one function (S6), and a counterexample there is a function-entry state, not an input.
