#ifndef TF_RT_H
#define TF_RT_H
/*
 * Probe runtime for the TMT-C probe ABI v1 (tmt_c_rt.h) that a fuzzing harness can switch
 * between runs inside one process. TMT-C's own runtime reads its mode once from TMT_C_MUTANT at
 * start-up, so it cannot do this. Generalized from spikes/rt/spike_rt.
 *
 * Single-threaded harnesses only; no trace files.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TF_MAX_TARGETS 16u
#define TF_LEVELS 65u /* closeness 0..64, 64 iff lhs == rhs */
#define TF_BANKS 2u   /* bank 0: log2 arithmetic distance, bank 1: Hamming distance */

/* Every site evaluates the original comparison inline. */
void tf_rt_set_off(void);
/* Every site calls the runtime and records reach counts; target sites feed distance counters. */
void tf_rt_set_observe(void);
/* Only `site` calls the runtime (every other site stays inline); it is observed as in observe mode. */
void tf_rt_set_observe_site(uint32_t site);
/* One site evaluates its mutant; every other site the original. Returns 0 on a bad rule. */
int tf_rt_set_mutant(uint32_t site, uint32_t rule, uint32_t op_or_mode, uint64_t param);

/* A pseudo rule for tf_rt_set_mutant: the comparison at the site gives the opposite of the
 * original result at its param-th evaluation in the run (1-based), or at every evaluation when
 * param is 0. op_or_mode is ignored. Any comparison mutant that changes the result at a set of
 * evaluations behaves like flipping exactly those, so whether a flip changes the output bounds
 * whether any mutant of the site can be killed through those evaluations: it separates "no input
 * changes the comparison" (infection) from "the change does not reach the output" (propagation,
 * oracle). Logical-operator sites are not flipped. */
#define TF_RULE_FLIP 100u

/* Sites whose branch distance is written to the libFuzzer counters in observe mode. */
int tf_rt_add_target(uint32_t site);
/* The mutant a target site is searched for. With it, the distance is measured to the set of left
 * operands for which that mutant changes the comparison (fstar/TfInfect.fst); without it, to the
 * right operand. Returns 0 when the site is not a target. */
int tf_rt_set_target_mutant(uint32_t site, uint32_t rule, uint32_t op_or_mode, uint64_t param);
void tf_rt_enable_feedback(bool on);

/* Per-run results. tf_rt_begin_run clears them. */
void tf_rt_begin_run(void);
uint64_t tf_rt_reach_count(uint32_t site);
/* The active mutant gave a different comparison result from the original at least once. */
bool tf_rt_infected(void);
/* Best closeness seen at a target site in this run (0..64), or -1 when not reached. */
int tf_rt_best_level(uint32_t site);

/* Operand values seen at a target site in this run, as ranks, with the TMT domain, and the
 * infecting left operand nearest to lhs (lhs itself when it infects or no mutant is set). */
typedef struct {
  uint64_t lhs_rank, rhs_rank, target_rank;
  uint32_t dom;
} tf_obs;
#define TF_MAX_OBS 32u
size_t tf_rt_observations(uint32_t site, tf_obs *out, size_t max);

uint32_t tf_rt_registered_sites(void);

/* Propagation divergence feedback (docs/design.md 4.6):
 * Records bounded downstream (site, outcome) traces after target_site executes during
 * an original run and a mutant run (excluding target_site itself), then writes downstream
 * divergence features into registered sanitizer coverage counters. */
#define TF_PROP_TRACE_CAP 4096u
#define TF_PROP_COUNTERS 512u
void tf_rt_enable_prop_feedback(bool on);
void tf_rt_begin_prop_orig(uint32_t target_site);
void tf_rt_begin_prop_mutant(uint32_t target_site);
void tf_rt_cancel_prop(void);
uint32_t tf_rt_finish_prop(void);
bool tf_rt_prop_truncated(void);
#endif
