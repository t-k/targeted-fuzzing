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
