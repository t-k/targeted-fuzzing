#include "tf_bandit.h"

void tf_bandit_init(tf_bandit *b) {
  b->i2s_pct = TF_BANDIT_INIT_PCT;
  b->pulls[0] = 0;
  b->pulls[1] = 0;
  b->rewards[0] = 0;
  b->rewards[1] = 0;
  b->window_steps = 0;
  b->last_arm = TF_ARM_GENERIC;
}

int tf_bandit_choose(tf_bandit *b, uint32_t seed) {
  uint32_t pct = b->i2s_pct;
  if (pct < TF_BANDIT_MIN_PCT) pct = TF_BANDIT_MIN_PCT;
  if (pct > TF_BANDIT_MAX_PCT) pct = TF_BANDIT_MAX_PCT;
  int arm = ((seed % 100u) < pct) ? TF_ARM_I2S : TF_ARM_GENERIC;
  b->last_arm = arm;
  return arm;
}

void tf_bandit_feedback(tf_bandit *b, int arm, bool rewarded) {
  if (arm != TF_ARM_GENERIC && arm != TF_ARM_I2S) return;
  b->pulls[arm]++;
  if (rewarded) b->rewards[arm]++;
  b->window_steps++;

  if (b->window_steps < TF_BANDIT_WINDOW) return;

  /* Compare empirical reward rates using exact cross-multiplication (no float, no div-by-zero). */
  uint64_t p0 = (uint64_t)b->pulls[TF_ARM_GENERIC] + 1u;
  uint64_t p1 = (uint64_t)b->pulls[TF_ARM_I2S] + 1u;
  uint64_t r0 = (uint64_t)b->rewards[TF_ARM_GENERIC];
  uint64_t r1 = (uint64_t)b->rewards[TF_ARM_I2S];

  uint64_t lhs_i2s = r1 * p0;
  uint64_t rhs_gen = r0 * p1;

  if (r1 > 0 && lhs_i2s > rhs_gen) {
    /* I2S is outperforming generic: increase share up to MAX_PCT. */
    uint32_t next = b->i2s_pct + 15u;
    b->i2s_pct = next > TF_BANDIT_MAX_PCT ? TF_BANDIT_MAX_PCT : next;
  } else if (r1 == 0 || lhs_i2s < rhs_gen) {
    /* I2S gave no gain or trails generic: decay toward MIN_PCT so generic runs at ~95%. */
    uint32_t next = b->i2s_pct > (TF_BANDIT_MIN_PCT + 10u) ? (b->i2s_pct - 10u) : TF_BANDIT_MIN_PCT;
    b->i2s_pct = next;
  }

  /* Halve counts to keep adaptation responsive to phase changes while retaining history. */
  b->pulls[0] >>= 1;
  b->pulls[1] >>= 1;
  b->rewards[0] >>= 1;
  b->rewards[1] >>= 1;
  b->window_steps = 0;
}
