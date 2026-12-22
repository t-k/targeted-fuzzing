# Targeted Fuzzing: design

Status: draft, 2026-12-09. This document describes the complete system. Components are built in the order given in "Build order", and each one is admitted only after the evaluation in "Evaluation" shows that it helps.

## 1. Goal

Given a C program with a libFuzzer harness and the mutants that Targeted Mutation Testing for C (TMT-C) reports as surviving, find inputs that kill those mutants, or give evidence that a mutant is equivalent. Then turn the killing inputs into regression tests.

The measure is time to exposure: wall-clock time and executions until a mutant is killed or a reintroduced real bug is found. Executions per second are not a goal.

Intended targets: `~/work/pulsec` (native compiler), `~/work/pulsetok` (tokenizer), `~/work/fireemu-fstar` (emulator services: JSON, CEL, RE2, HTTP/1, HTTP/2 and gRPC, functions), and `~/work/targeted-mutation-c` (its own C code).

### Non-goals

> **Note (2026-12-22)**: This design document was drafted on 2026-12-09 for the initial TMT-C campaign prototype. Since v0.1.0, the project also ships a standalone drop-in libFuzzer-compatible engine (`libtf_fuzzer` in `engine/tf_fuzzer.c`); see `README.md` and `docs/compatibility.md` for its current scope and guarantees.

- (Initial 2026-12-09 scope) Replacing libFuzzer or AFL++ as general coverage fuzzers. The original prototype kept the driver loop in libFuzzer (section 4.10); the standalone `libtf_fuzzer` engine was added later for drop-in macOS/Linux operation.
- Languages other than C/C++. Mutants come from TMT-C only.
- Applying `tmt:ignore` or editing the target's tests automatically. The tool proposes, and a person or agent applies.

## 2. Evidence so far

The feasibility spikes (`spikes/README.md`) established the following on pulsec `native/compiler/lowering.c` (1346 sites):

- TMT-C probes, libFuzzer, ASan and UBSan build and run together. Probes add about 17% inline counters and 8–10% CPU time with mutants off.
- Counters registered by our own runtime are used by macOS libFuzzer as coverage.
- A mutant can be switched on and off inside one process, and the original output is reproduced after switching back (1289 mutants, no difference).
- The mutants split as: 345 never reached, 245 reached but the comparison never changed (not infected), 150 infected but the output never changed, 493 killed by output, 56 stopped by a sanitizer or timeout.
- Kill search on five mutants whose killing seeds were removed:
  - Writing observed comparison operands into the input (input-to-state) killed `byte < 32` in 5 of 5 trials at about 10k executions. Plain libFuzzer killed it in 2 of 5.
  - Branch distance alone gave no improvement, and on a derived comparison (`at - whole > 16`) it made results worse.
  - Two mutants were killed by no variant. One of them was infected hundreds of times without the output changing.
- The target site was reached in about 0.1% of executions.
- The two mutants chosen first were very likely equivalent.

Each of the last three points maps to a component below: reach (4.4), propagation (4.6), and equivalence triage (4.2).

## 3. Terms

- **Site**: one comparison instrumented by TMT-C, identified by `(build, site)`.
- **Mutant**: `(site, rule, op, param)` using the TMT-C ABI v1 encoding (rules: boundary, negation, threshold, margin).
- **Reached**: the site executed in a run.
- **Infected**: at the site, the mutant's comparison result differs from the original's.
- **Propagated**: after infection, some later observable state differs between the original run and the mutant run.
- **Killed**: the oracle (section 4.7) distinguishes the mutant run from the original run.
- **Equivalent (bounded)**: CBMC found no state, within the stated bounds, in which the function's observable effect differs. This is evidence, not proof, unless the bounds are complete.
- **Target**: a mutant selected for a campaign, together with its triage result and plan.

## 4. Components

Each component lists what it does, how it is implemented, and what is verified. "TCB" means code that is trusted and checked only by testing and fuzzing.

### 4.1 Ingest

Reads TMT-C outputs: the site table (`SITE2` rows: id, rule, domain, op, line, column, function, expression, constant operand, signedness) and the campaign report listing surviving mutants with their reach and infection counts.

- Implementation: C with PAL for the parser, fuzzed with its own harness. The record types and their invariants (op, domain and rule ranges; a constant operand exists only when `rhs_is_const`) are F* types shared with TMT-C.
- Depends on the instrument-only interface requested from TMT-C (`targeted-mutation-c/docs.local/issues/open/2026-12-09-instrument-only-interface-for-other-runtimes.md`). Until that interface is published, ingest pins the TMT-C commit and checks the runtime ABI version at registration.

### 4.2 Equivalence triage with CBMC

For each surviving mutant, build a product program at the level of the enclosing function. Assign nondeterministic values to the arguments and to the reachable globals, run the original and the mutant on copies of that state, and assert that the return values, the written memory and the calls with effects are equal. Bound loops and object sizes.

Outcomes:

| Outcome | Meaning | Next step |
|---|---|---|
| Counterexample | A function-entry state exists that kills the mutant locally | Becomes a local goal (4.3) |
| No counterexample, complete bounds | Equivalent within the function | Reported as an equivalence candidate with the bounds |
| No counterexample, incomplete bounds | Weak evidence of equivalence | Lower priority, still fuzzed |
| Timeout or unsupported | No information | Fuzzed with default priority |

A mutant that is locally distinguishable can still be globally equivalent, because callers may never produce the distinguishing state. So triage only orders targets and never removes one, except for an equivalence candidate with complete bounds.

- Implementation: the product harness includes the tmt-cc instrumented translation unit and links the fuzzer's own probe runtime (`runtime/tf_rt.c`). The original run has the runtime off; the mutant run sets the mutant with `tf_rt_set_mutant`. The mutant semantics are therefore the fuzzer's by construction, and no separate model of the mutant needs to be generated or verified (spike S6). Function preconditions come from PAL contracts where the code has them; otherwise the entry state is unconstrained within the bounds, which can only add spurious "differs" verdicts, never spurious equivalences. CBMC is TCB.
- Scope: triage is local to one function. A harness over a whole entry point does not scale: `tmt_fast_strip_module` with a 3-byte symbolic source did not finish building its formula in 10 minutes, and a 39-byte seed with only 2 symbolic bytes did not finish in 15 (spike S7; the concrete seed alone takes 25 s). Functions taking large parser states (`fs_t`, `lowering`) need an entry-state builder before they can be triaged. Measured on pulsec after the output adapter was completed (`eval/triage/signatures.py`, 2026-12-10): of 2000 survivors, 41 are in functions whose parameters are all integers, 103 more allow byte arrays with a length, and 47 more allow integer out-parameters and structs of integers by value, 191 (9.5%) in all. The other 1809 are in functions taking `lowering *`, `fs_t *`, the input tape or other structures. An earlier estimate of about half was wrong, so function-level triage alone reaches a tenth of the survivors.
- Before triage, a cheaper test sorts survivors by what blocks them: the flip pseudo-rule (`TF_RULE_FLIP` in `runtime/tf_rt.h`) gives the opposite result at the k-th evaluation of a site's comparison. A comparison mutant changes the result at some set of evaluations, so a flip that changes the output shows that the change would propagate from that seed; no flip that does shows that propagation, the oracle or equivalence blocks the site. `eval/flips_report.py` classes each survivor as infection-limited (a flip kills, no seed infects: the infection distance of 4.5 is the component), pattern-limited (both), or propagation-limited (no flip kills: 4.6, the oracle, or 4.2 for equivalence).
- Every harness first runs a reachability check (an `assert(0)` that must fail), and a verdict counts only when the equality assertion is the sole failure: in S6, an under-unwound constructor loop in the runtime made every check pass vacuously.

### 4.3 Local goals from counterexamples

A counterexample gives values for the function's arguments and globals at entry. They are used in three ways, in order of directness:

1. If the function is the harness entry, or a thin wrapper over it, the counterexample maps straight to an input. It is replayed and, if it kills, recorded.
2. Otherwise the counterexample's values join the input-to-state dictionary of that target.
3. The runtime records the entry state of the enclosing function on each call, using probes at function entry. The distance from that state to the counterexample state is used as feedback, alongside the branch distance at the site.

The third use turns "find an input that kills" into "find an input whose call into this function looks like the counterexample". This applies to the propagation failures seen in the spikes, because the counterexample already includes a state that propagates within the function.

- Implementation: entry-state probes are added by an instrumentation extension (TCB, shared with TMT-C if accepted upstream). The state distance is an F* function over the PAL rank encoding.
- Verified: distance 0 if and only if the observed state equals the goal on the recorded fields; monotone banding as in 4.5.

### 4.4 Reach guidance

Compute the backward slice of the target site over the program dependence graph (control and data dependence, interprocedural through the call graph), as in DAFL. Use it in two ways:

- Only coverage features inside the slice count toward the target's novelty, so the corpus does not fill with inputs that are irrelevant to the target.
- Inputs are scheduled with a weight that decreases with the dependence distance from the deepest slice node reached.

- Implementation: graph extraction from Clang (libclang or a Clang plugin) is TCB and emits a graph file. The slice and distances are computed in F* on that graph.
- Verified: the slice is closed under the dependence relation; every slice node has a finite distance; the distance is the shortest path. These are F* lemmas.
- Open: this is the largest component. Its value is measured against the 0.1% reach rate seen in the spikes before the full interprocedural version is built (section 7).

### 4.5 Infection

Two mechanisms make the comparison result differ at a reached site:

- **Input-to-state mutator**: write one observed operand's encoding over the other's in the input. Encodings: little and big endian at 1, 2, 4 and 8 bytes, ASCII decimal and hexadecimal, and the constant ± 1 at boundaries. Constants come from the site table (`rhs_const`) and from counterexamples (4.3).
- **Branch distance**: counters for log2 arithmetic distance and Hamming distance between operand ranks at the target site, as in the spikes.

The share of mutations given to each mechanism is set per target by a bandit over observed infection gains, not fixed at one half. The spikes showed that a fixed share hurts targets where input-to-state does not apply.

- Implementation: the mutator is Pulse, extracted with KaRaMeL. The allocation is a pure F* function.
- Verified (Pulse): writes stay inside the buffer; the result length is at most `MaxSize`; the bytes written equal the specified encoding of the value; the input is unchanged outside the written range.
- Verified (F*): for each target, the distance is 0 if and only if the mutated comparison holds; banding is monotone; the infection condition per rule and op is exact (for example, boundary `a < b` to `a <= b` infects if and only if `a == b`). These conditions are shared with TMT-C.
- Verified (F*): the allocation gives every mechanism a nonzero share.

### 4.6 Propagation feedback

After infection, compare the original and mutant executions of the same input:

- Both runs observe every instrumented site after the target (the runtime already supports observation mode). Each run records a compact trace of `(site, outcome)` pairs, plus the return value of the enclosing function.
- Feedback is the set of sites where the two traces first diverge, and how far the divergence reaches (call depth and number of later sites that differ). A new divergence site is a new feature for libFuzzer.
- Inputs whose divergence reaches farther are preferred.

This gives the fuzzer a gradient between "infected" and "killed", which the spikes lacked: one mutant was infected hundreds of times with nothing to guide it further.

- Implementation: trace recording is C with PAL in the runtime. The trace comparison is a pure F* function.
- Verified (PAL/CBMC): trace buffers never overflow; recording is bounded per run.
- Verified (F*): divergence is symmetric; it is empty if the traces are equal; it is monotone under extension of the traces.

### 4.7 Oracles

A mutant is killed when, for the same input, any of these differs between the original and the mutant run:

1. **Output digest**: the harness reports its observable output through `tf_observe(const void *, size_t)`. The runtime hashes it per run.
2. **Harness property**: the original run passes all harness checks and the mutant run fails one (`abort`, a failed `FUZZ_REQUIRE`, or a property function returning false). Existing harnesses already check properties: projection and mapping checks in pulsec, image round trip in pulsetok, `FUZZ_REQUIRE` in fireemu-fstar.
3. **Sanitizer report**: ASan or UBSan fires in the mutant run but not in the original. This is reported separately, because it shows a robustness gap rather than a test gap.

An input that makes the original run fail is a real bug report, not a kill. It is minimized and reported first.

Harnesses must be deterministic and must not keep state between runs, because each input runs twice in one process. Ingest checks this by running each seed twice with mutants off and comparing digests (as S3 did).

The output digest comes from a per-target output adapter (`targets/<target>/observe.c`, compiled once per harness with `TF_HARNESS_<NAME>`), which repeats the harness's library calls and folds every result the calls return. The existing harnesses only check properties, so without an adapter a mutant can be killed only by a property, a crash, a timeout or a sanitizer. Until 2026-12-10 only pulsec had an adapter, and it left out two of the three components the harness calls (fast-strip and dts), where the largest numbers of survivors were. An adapter may call more of the library than the harness does (pulsetok's encodes with the loaded vocabulary), and must leave out anything time- or randomness-derived (fireemu-fstar's services generate IDs).

Kills can depend on earlier inputs. A target may keep state between calls (pulsec's fast-strip keeps its scope tables in a `static _Thread_local`), and a mutant that reads past what the current call wrote sees what an earlier input left there. The original never reads it, so the original stays deterministic and the ingest check passes, but the kill does not replay alone. The kill search keeps the last 4096 inputs (at most 32 MiB) and writes them on a kill by output; classification replays them before the input, reduces them to the shortest killing suffix and then, if it is enough, to the single input that leaves the state, and reports the kill as `stateful`. The test that follows from it calls the target twice in one thread. Uninitialized locals are filled with a pattern (`-ftrivial-auto-var-init=pattern`) and fresh heap blocks up to 1 MiB with ASan's fill byte, so the same kind of read of memory, rather than of kept state, is deterministic.

Oracle gaps are detected rather than assumed away: a survivor that the survey shows infected on many seeds and that triage (4.2) shows locally distinguishable is a candidate for an output the adapter does not report. That is how the pulsec gap was found (spike S6: `lead < 0x80` to `>= 0x80` in the UTF-8 check, infected on 94 seeds, never killed).

### 4.8 Campaign controller

Manages many targets in one campaign: picks the active target, gives each target an execution budget, moves targets between states, and supports stopping and resuming.

Target states: `queued → reaching → reached → infected → killed`, plus `equivalent-candidate`, `stalled` (no progress within its budget) and `original-bug`. A stalled target returns to the queue with a smaller budget.

- Persistence (`tla/TfCampaign.tla`): every change of a target's state or budget level is appended to a journal in the same step; a kill or an original bug first writes its output file, then journals the state, and resume treats a target with an output file as finished whatever the journal says. Only the running target's progress is lost in a crash, and it runs again from the queue.
- Implementation: the state machine is modeled in TLA+ and checked with TLC (no lost target, no double kill, resume reaches the same states as an uninterrupted run, every queued target is eventually scheduled under fairness). The budget allocation is a pure F* function. The controller loop is C with PAL.
- Verified (F*): no target starves; the sum of budgets equals the campaign budget.

### 4.9 Structured inputs

The four targets read structured inputs: TypeScript, tokenizer vocabularies in JSON, HTTP/2 frames, protobuf and CEL. Byte mutation alone handles these poorly.

- Dictionaries: built automatically from site-table constants and string literals in the target files, and merged with the target repository's own dictionaries (for example pulsec's `fragments`).
- Grammar hooks: a target may provide a custom mutator, and ours calls it for a configurable share of mutations. Input-to-state and the target's mutator then work together.

### 4.10 Executor

libFuzzer is the driver (TCB): the input loop, corpus, merge, minimization, fork mode, timeouts and RSS limits. Our parts plug in through:

- `LLVMFuzzerCustomMutator` and `LLVMFuzzerCustomCrossOver`;
- counters registered through `__sanitizer_cov_8bit_counters_init` and `__sanitizer_cov_pcs_init`;
- a wrapper around the target's `LLVMFuzzerTestOneInput` that runs the original and the mutant.

独立したドライバーをlibFuzzerの置き換え候補にする。採用時には、同じ対象と予算でB1とB2の評価条件を満たし、再現入力の保存と再実行、時間・メモリの上限、既存のコーパスの読み込みを確認する。定量評価は`eval/replacement.py`で判定する。

### 4.11 Outputs

For each campaign:

- **Killing inputs**: minimized, saved in the format of the target repository's test corpus, with the mutant and oracle that killed it. A test that replays them is generated by the target's own convention (for example, a seed file plus a line in the test list).
- **Equivalence candidates**: CBMC bounds, the reach and infection counts, and a proposed `tmt:ignore` comment with its reason. Never applied automatically.
- **Original bugs**: the minimized input and the sanitizer or property report.
- **Campaign log**: per-target state history, budgets used and time to kill. Used by the evaluation.

## 5. Language allocation and trusted base

| Part | Language | Verified property |
|---|---|---|
| Infection conditions, distances, banding | F* | Exact per rule and op, distance 0 if and only if the condition holds, monotone |
| Product program generation for CBMC | F* extracted to C | Mutant semantics equal TMT-C runtime |
| State distance to counterexample | F* | 0 if and only if equal on recorded fields |
| Slice and dependence distance | F* | Closed slice, shortest distance |
| Input-to-state mutator | Pulse | Memory safety, length bound, exact encoding, unchanged outside range |
| Budget allocation and mechanism shares | F* | No starvation, budget conserved |
| Trace divergence | F* | Symmetric, empty on equal traces, monotone |
| Target state machine | TLA+ | No lost target, resume equivalence, eventual scheduling |
| Runtime probes, trace recording, controller loop | C with PAL and CBMC | Bounds, no overflow |
| Ingest parsers | C with PAL, fuzzed | Bounds, rejects malformed rows |
| libFuzzer, sanitizers, Clang graph extraction, CBMC, process handling, file I/O | TCB | Tested and fuzzed |

## 6. Sharing with TMT-C

- The probe ABI (`TMT_RT_ABI_VERSION 1`), the type definitions (`TmtCTypes.fst`), interval reasoning (`TmtCInterval.fst`) and patch semantics (`TmtCPatch.fst`) come from TMT-C, not copies. They are pinned by commit and checked by hash in the build.
- The runtime checks the ABI version at `tmt_rt_register_build` and refuses a mismatch.
- The infection conditions (4.5) are written once and used by both projects. If TMT-C does not want them, they live here and TMT-C may import them.
- Requests to TMT-C go to its issue directory: the instrument-only interface (filed), function-entry probes (4.3), and a machine-readable surviving-mutant export if the current report is not enough.

## 7. Evaluation

The evaluation harness is built before the components, and every component is admitted through it.

### Benchmarks

- **B1, surviving mutants**: for each target repository, mutants that TMT-C reports as surviving, plus mutants killed by only one or two seeds, with those seeds removed (as in S4). Labeled by the kill found, if any.
- **B2, real bugs**: commits in the target repositories that fix C code and come with a test (pulsec has 236 commits starting with "fix", targeted-mutation-c 59, pulsetok 18). Each is reverted on its parent to make a buggy version. Only bugs whose test fails after the revert are kept.
- **B3, equivalence labels**: a sample of B1 mutants labeled equivalent or not by hand, used to measure triage precision and recall.

### Baselines

- libFuzzer with `-use_value_profile=1` and comparison tracing (the strongest baseline in the spikes);
- AFL++ with CmpLog, and AFL++ with its directed modes where they apply. AFL++ must be added to the sandbox image.

### Metrics

- B1 and B2: the number killed or found within a fixed budget, and the time and executions to the event. Each cell runs at least 10 trials; the median, the Mann-Whitney U test and the Vargha-Delaney A12 effect size are reported.
- B3: triage precision and recall, and CBMC time per mutant.

### Admission rule

A component is merged when, on B1 and B2 with all other components fixed, it improves the median time to exposure on some targets and makes no target significantly worse. Where it helps on some targets and hurts on others, as input-to-state did in the spikes, it must be gated per target (4.5) before admission.

### Environment

Campaigns run in the Tier 3 sandbox (`sbx vault`). The image needs Clang with compiler-rt (libFuzzer and sanitizers), libclang, CBMC, F*, KaRaMeL and AFL++. Each trial has CPU and memory limits, and trials are compared by executions and CPU time as well as wall-clock time, because the host is shared.

## 8. Build order

1. **Evaluation and environment**: the sandbox image, the B1 to B3 benchmark builders for all four repositories, the baseline runners and the report. The harness adapters for `tf_observe` in each repository are written here.
2. **Shared F* core**: types, infection conditions, distances, the TLA+ model of target states.
3. **Runtime and oracles**: the in-process original and mutant runner with the three oracles, generalized from `spikes/pulsec/kill.c`.
4. **Equivalence triage and local goals** (4.2, 4.3): expected to help most, because it addresses equivalence, propagation and part of reach at once.
5. **Propagation feedback** (4.6).
6. **Infection with adaptive shares** (4.5).
7. **Reach guidance** (4.4): intraprocedural first, then interprocedural if the measurement justifies it.
8. **Structured inputs** (4.9) and **outputs** (4.11), then the campaign controller across many targets (4.8).

Steps 4 to 7 each end with the admission rule in section 7.

## 9. Risks and open questions

- **Product programs may be too large for CBMC** in functions such as pulsec's lowering routines. Fallback: slice the product program to the mutated statement's dependence region, and treat a timeout as no information.
- **Locally distinguishable is not globally killable**. Local goals may lead the fuzzer to states the callers never produce. The admission rule measures this.
- **Harness determinism**: running every input twice requires harnesses without state kept between runs. fireemu-fstar's services use arenas and global configuration, which need checking.
- **Real bugs are scarce**: B2 may hold too few reproducible bugs to show differences. B1 is then the main benchmark, and the conclusions are limited to test-gap closing.
- **Shared code with TMT-C**: if TMT-C changes its site table or patch semantics, triage and runtime must follow. The build checks the pinned hash and the ABI version.
