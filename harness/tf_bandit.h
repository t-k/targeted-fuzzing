#ifndef TF_BANDIT_H
#define TF_BANDIT_H

#include <stdbool.h>
#include <stdint.h>

/*
 * Two-arm adaptive bandit for allocating mutations between the generic mutator
 * (ARM_GENERIC = 0) and the targeted infection-set I2S mutator (ARM_I2S = 1).
 *
 * Invariants (docs/design.md 4.5):
 *   - Both arms always keep a nonzero share: i2s_pct in [TF_BANDIT_MIN_PCT, TF_BANDIT_MAX_PCT].
 *   - Pure integer arithmetic (no floating point, deterministic given seed).
 */

enum {
  TF_ARM_GENERIC = 0,
  TF_ARM_I2S = 1,
  TF_BANDIT_MIN_PCT = 5,
  TF_BANDIT_INIT_PCT = 25,
  TF_BANDIT_MAX_PCT = 80,
  TF_BANDIT_WINDOW = 64,
};

typedef struct {
  uint32_t i2s_pct;
  uint32_t pulls[2];
  uint32_t rewards[2];
  uint32_t window_steps;
  int last_arm;
} tf_bandit;

void tf_bandit_init(tf_bandit *b);
int tf_bandit_choose(tf_bandit *b, uint32_t seed);
void tf_bandit_feedback(tf_bandit *b, int arm, bool rewarded);

#endif /* TF_BANDIT_H */
