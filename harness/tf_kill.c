/*
 * Kill search: a libFuzzer (or AFL++ driver) harness that looks for an input killing one TMT-C
 * mutant of a target. Generalized from spike S4.
 *
 * Every input runs the original with only the target site observed, then, if the site was
 * reached, the mutant. A different output digest traps; a property check or sanitizer that fails
 * only in the mutant run stops the process the same way. Telling a kill from a failure of the
 * original is left to a replay with TF_ORIG_ONLY=1 (eval/trial.sh).
 *
 * Environment:
 *   TF_SITE, TF_RULE, TF_OP, TF_PARAM (hex)   the mutant
 *   TF_FEEDBACK=1   write the target site's branch distance into the runtime's counters
 *   TF_I2S=1        let the custom mutator copy operand values seen at the target site into
 *                   the input (libFuzzer builds only)
 *   TF_ORIG_ONLY=1  run only the original
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tf_harness.h"
#include "tf_i2s.h"
#include "tf_rt.h"
#include "tmt_c_rt.h"

static uint32_t g_site, g_rule, g_op;
static uint64_t g_param;
static bool g_i2s, g_orig_only;
static uint64_t g_runs, g_reached, g_infected;

__attribute__((destructor)) static void print_progress(void) {
  fprintf(stderr, "TF: runs=%llu reached=%llu infected=%llu i2s_hits=%llu\n", (unsigned long long)g_runs,
          (unsigned long long)g_reached, (unsigned long long)g_infected, (unsigned long long)tf_i2s_hits());
}

static uint64_t env_u64(const char *name, uint64_t fallback, int base) {
  const char *v = getenv(name);
  return v && v[0] ? strtoull(v, NULL, base) : fallback;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  g_site = (uint32_t)env_u64("TF_SITE", UINT32_MAX, 10);
  g_rule = (uint32_t)env_u64("TF_RULE", 0, 10);
  g_op = (uint32_t)env_u64("TF_OP", 0, 10);
  g_param = env_u64("TF_PARAM", 0, 16);
  g_i2s = env_u64("TF_I2S", 0, 10) == 1;
  g_orig_only = env_u64("TF_ORIG_ONLY", 0, 10) == 1;
  if (!tf_rt_add_target(g_site) || !tf_rt_set_target_mutant(g_site, g_rule, g_op, g_param) ||
      !tf_rt_set_mutant(g_site, g_rule, g_op, g_param)) {
    fprintf(stderr, "TF: bad mutant site=%u rule=%u\n", g_site, g_rule);
    abort();
  }
  tf_rt_enable_feedback(env_u64("TF_FEEDBACK", 0, 10) == 1);
  tf_init_target(argc, argv);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  tf_rt_set_observe_site(g_site);
  tf_rt_begin_run();
  uint64_t original = tf_run_digest(data, size);
  g_runs++;
  if (!tf_rt_reach_count(g_site) || g_orig_only) return 0;
  g_reached++;
  if (g_i2s) {
    tf_obs obs[TF_I2S_OBS];
    size_t n = tf_rt_observations(g_site, obs, TF_I2S_OBS);
    tf_i2s_remember(data, size, obs, n);
  }
  tf_rt_set_mutant(g_site, g_rule, g_op, g_param);
  tf_rt_begin_run();
  uint64_t mutated = tf_run_digest(data, size);
  if (tf_rt_infected()) g_infected++;
  if (mutated != original) {
    fprintf(stderr, "TF: kill by output\n");
    __builtin_trap();
  }
  return 0;
}

#ifndef TF_NO_CUSTOM_MUTATOR
size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed) {
  if (g_i2s && !(seed & 1u)) {
    size_t n = tf_i2s_mutate(data, size, max_size, seed >> 1);
    if (n) return n;
  }
  return LLVMFuzzerMutate(data, size, max_size);
}
#endif
