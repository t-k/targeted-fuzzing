#ifndef SPIKE_RT_H
#define SPIKE_RT_H
/*
 * Feasibility spike: a probe runtime for the TMT-C probe ABI v1 (tmt_c_rt.h) that a fuzzing
 * harness can switch between runs inside one process. TMT-C's own runtime reads its mode once
 * from TMT_C_MUTANT at start-up, so it cannot do this.
 *
 * Not production code: no locking (single-threaded harnesses only), no trace files.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SPIKE_MAX_TARGETS 16u
#define SPIKE_LEVELS 65u /* closeness 0..64, 64 iff lhs == rhs */
#define SPIKE_BANKS 2u   /* bank 0: log2 arithmetic distance, bank 1: Hamming distance */

/* Every site evaluates the original comparison inline. */
void spike_rt_set_off(void);
/* Every site calls the runtime and records reach counts; target sites feed distance counters. */
void spike_rt_set_observe(void);
/* Only `site` calls the runtime (every other site stays inline); it is observed as in observe mode. */
void spike_rt_set_observe_site(uint32_t site);
/* One site evaluates its mutant; every other site the original. Returns 0 on a bad rule. */
int spike_rt_set_mutant(uint32_t site, uint32_t rule, uint32_t op_or_mode, uint64_t param);

/* Sites whose branch distance is written to the libFuzzer counters in observe mode. */
int spike_rt_add_target(uint32_t site);
void spike_rt_enable_feedback(bool on);

/* Per-run results. spike_rt_begin_run clears them. */
void spike_rt_begin_run(void);
uint64_t spike_rt_reach_count(uint32_t site);
/* The active mutant gave a different comparison result from the original at least once. */
bool spike_rt_infected(void);
/* Best closeness seen at a target site in this run (0..64), or -1 when not reached. */
int spike_rt_best_level(uint32_t site);

/* Operand values seen at a target site in this run, as ranks, with the TMT domain. */
typedef struct {
  uint64_t lhs_rank, rhs_rank;
  uint32_t dom;
} spike_obs;
#define SPIKE_MAX_OBS 32u
size_t spike_rt_observations(uint32_t site, spike_obs *out, size_t max);

uint32_t spike_rt_registered_sites(void);
#endif
