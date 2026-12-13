#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tf_bandit.h"

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s test/bandit.tsv\n", argv[0]);
    return 2;
  }
  FILE *f = fopen(argv[1], "r");
  if (!f) {
    perror(argv[1]);
    return 2;
  }
  char line[256];
  int cases = 0;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "RewardMode", 10) == 0) continue;
    char mode[32], fb[16];
    unsigned steps = 0;
    if (sscanf(line, "%31s %u %15s", mode, &steps, fb) != 3) continue;
    ++cases;

    tf_bandit b;
    tf_bandit_init(&b);
    assert(b.i2s_pct == TF_BANDIT_INIT_PCT);

    bool fallback = strcmp(fb, "yes") == 0;
    uint32_t rng = 123456789u + (uint32_t)cases;
    unsigned chosen_gen = 0, chosen_i2s = 0;

    for (unsigned s = 0; s < steps; ++s) {
      rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
      int arm = tf_bandit_choose(&b, rng >> 8);
      assert(arm == TF_ARM_GENERIC || arm == TF_ARM_I2S);
      if (arm == TF_ARM_I2S && fallback) {
        /* Simulate I2S producing no candidate and falling back to generic. */
        arm = TF_ARM_GENERIC;
      }
      if (arm == TF_ARM_I2S) ++chosen_i2s;
      else ++chosen_gen;

      bool rew = false;
      if (strcmp(mode, "i2s_only") == 0) rew = (arm == TF_ARM_I2S);
      else if (strcmp(mode, "gen_only") == 0) rew = (arm == TF_ARM_GENERIC);
      else if (strcmp(mode, "both_equal") == 0) rew = (s % 4 == 0);
      tf_bandit_feedback(&b, arm, rew);

      /* Invariant: both arms always keep a nonzero share in [MIN_PCT, MAX_PCT]. */
      assert(b.i2s_pct >= TF_BANDIT_MIN_PCT && b.i2s_pct <= TF_BANDIT_MAX_PCT);
    }

    if (steps >= 256) {
      if (strcmp(mode, "i2s_only") == 0 && !fallback) {
        assert(b.i2s_pct > TF_BANDIT_INIT_PCT);
      } else if (strcmp(mode, "gen_only") == 0 || strcmp(mode, "none") == 0) {
        assert(b.i2s_pct < TF_BANDIT_INIT_PCT);
      }
      /* Nonzero share: generic is always chosen at least once. */
      assert(chosen_gen > 0);
      if (!fallback) assert(chosen_i2s > 0);
    }
  }
  fclose(f);
  printf("test_bandit: %d cases ok\n", cases);
  return 0;
}
