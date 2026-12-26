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
 *   TF_HISTORY_DIR  keep the inputs run so far in <dir>/history.bin (harness/tf_history.c), for replaying a kill
 *                   that depends on earlier inputs
 *
 * Kills that depend on earlier inputs: a target can keep state between calls (pulsec's
 * fast-strip keeps its scope tables in a static _Thread_local). A mutant that reads past what the
 * current call wrote then sees what an earlier input left there, and its kill does not replay
 * alone (fast-strip.c:2231, i < count -> i < count + 1). The original never reads that state, so
 * it stays deterministic. eval/trial.sh replays that history before the input to classify
 * such a kill, and keeps the shortest suffix of it that still kills.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tf_bandit.h"
#include "tf_harness.h"
#include "tf_history.h"
#include "tf_i2s.h"
#include "tf_rt.h"
#include "tmt_c_rt.h"

static uint32_t g_site, g_rule, g_op;
static uint64_t g_param;
static bool g_i2s, g_orig_only, g_mut_only, g_prop;
static uint64_t g_runs, g_reached, g_infected, g_prop_div_events, g_prop_trunc_events, g_prop_checked;
static uint32_t g_best_prop_div;
static int g_best = -1; /* best closeness to the infection set seen at the site (0..64, 64: infects) */
static tf_bandit g_bandit;
static int g_last_arm = TF_ARM_GENERIC;
static bool g_has_mutated = false;

/* Progress for eval/trial.sh, which keeps the last line: at every power of two of runs (libFuzzer
 * may end without running destructors) and at exit. */
static void print_progress(void) {
  fprintf(stderr,
          "TF: runs=%llu reached=%llu infected=%llu best=%d i2s_hits=%llu i2s_pct=%u prop_div=%u prop_trunc=%llu prop_checked=%llu\n",
          (unsigned long long)g_runs, (unsigned long long)g_reached, (unsigned long long)g_infected, g_best,
          (unsigned long long)tf_i2s_hits(), g_bandit.i2s_pct, g_best_prop_div,
          (unsigned long long)g_prop_trunc_events, (unsigned long long)g_prop_checked);
}
__attribute__((destructor)) static void print_progress_at_exit(void) { print_progress(); }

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
  g_mut_only = env_u64("TF_MUT_ONLY", 0, 10) == 1;
  g_prop = env_u64("TF_PROP", 0, 10) == 1;
  tf_bandit_init(&g_bandit);
  tf_history_open(getenv("TF_HISTORY_DIR"));
  if (!tf_rt_add_target(g_site) || !tf_rt_set_target_mutant(g_site, g_rule, g_op, g_param) ||
      !tf_rt_set_mutant(g_site, g_rule, g_op, g_param)) {
    fprintf(stderr, "TF: bad mutant site=%u rule=%u\n", g_site, g_rule);
    abort();
  }
  tf_rt_enable_feedback(env_u64("TF_FEEDBACK", 0, 10) == 1);
  tf_rt_enable_prop_feedback(g_prop);
  tf_init_target(argc, argv);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (g_mut_only && !g_orig_only) {
    /* Mutant-only timing/timeout verification mode (no paired original execution). */
    tf_rt_set_mutant(g_site, g_rule, g_op, g_param);
    tf_rt_begin_run();
    (void)tf_run_digest(data, size);
    g_runs++;
    return 0;
  }
  if (g_prop && !g_orig_only) {
    tf_rt_begin_prop_orig(g_site);
  } else {
    tf_rt_set_observe_site(g_site);
    tf_rt_begin_run();
  }
  uint64_t original = tf_run_digest(data, size);
  g_runs++;
  int level = tf_rt_best_level(g_site);
  bool level_improved = level > g_best;
  if (level_improved) g_best = level;
  if ((g_runs & (g_runs - 1)) == 0) print_progress();
  if (!tf_rt_reach_count(g_site) || g_orig_only) {
    if (g_prop && !g_orig_only) tf_rt_cancel_prop();
    if (g_i2s && g_has_mutated) {
      tf_bandit_feedback(&g_bandit, g_last_arm, false);
      g_has_mutated = false;
    }
    tf_history_push(data, size);
    return 0;
  }
  g_reached++;
  if (g_i2s) {
    tf_obs obs[TF_I2S_OBS];
    size_t n = tf_rt_observations(g_site, obs, TF_I2S_OBS);
    tf_i2s_remember(data, size, obs, n);
  }
  tf_rt_set_mutant(g_site, g_rule, g_op, g_param);
  if (g_prop) {
    tf_rt_begin_prop_mutant(g_site);
  } else {
    tf_rt_begin_run();
  }
  uint64_t mutated = tf_run_digest(data, size);
  bool inf = tf_rt_infected();
  if (inf) g_infected++;
  if (g_i2s && g_has_mutated) {
    tf_bandit_feedback(&g_bandit, g_last_arm, level_improved || inf);
    g_has_mutated = false;
  }
  if (mutated != original) {
    if (g_prop) tf_rt_cancel_prop();
    fprintf(stderr, "TF: kill by output\n");
    __builtin_trap();
  }
  if (g_prop) {
    if (inf) {
      uint32_t divs = tf_rt_finish_prop();
      if (divs > 0) ++g_prop_div_events;
      if (divs > g_best_prop_div) g_best_prop_div = divs;
      if (tf_rt_prop_truncated()) {
        ++g_prop_trunc_events;
      } else {
        ++g_prop_checked;
      }
    } else {
      tf_rt_cancel_prop();
    }
  }
  tf_history_push(data, size);
  return 0;
}

#ifndef TF_NO_CUSTOM_MUTATOR
size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed) {
  if (g_i2s && tf_bandit_choose(&g_bandit, seed) == TF_ARM_I2S) {
    size_t n = tf_i2s_mutate(data, size, max_size, seed >> 1);
    if (n) {
      g_last_arm = TF_ARM_I2S;
      g_has_mutated = true;
      return n;
    }
  }
  g_last_arm = TF_ARM_GENERIC;
  g_has_mutated = true;
  return LLVMFuzzerMutate(data, size, max_size);
}
#endif
