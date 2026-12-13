#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "tf_rt.h"
#include "tmt_c_rt.h"

static uint8_t *g_prop_reg_start = NULL;
static size_t g_prop_reg_len = 0;

void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) {
  size_t len = (size_t)(stop - start);
  if (len == TF_PROP_COUNTERS) {
    g_prop_reg_start = start;
    g_prop_reg_len = len;
  }
}

void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end) {
  (void)pcs_beg;
  (void)pcs_end;
}

static uint32_t sum_prop_counters(void) {
  uint32_t s = 0;
  for (size_t i = 0; i < g_prop_reg_len; ++i) s += g_prop_reg_start[i];
  return s;
}

int main(void) {
  assert(g_prop_reg_start != NULL && g_prop_reg_len == TF_PROP_COUNTERS);
  tf_rt_enable_prop_feedback(true);

  /* 1. Identical traces: 0 divergences, 0 prop counters touched */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  tf_rt_begin_prop_orig(10);
  (void)tmt_rt_cmp_i32(10, 4, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(11, 1, 2, TMT_OP_LT);
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  (void)tmt_rt_cmp_i32(10, 4, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(11, 1, 2, TMT_OP_LT);
  assert(!tf_rt_infected());
  uint32_t d0 = tf_rt_finish_prop();
  assert(d0 == 0);
  assert(!tf_rt_prop_truncated());
  assert(sum_prop_counters() == 0);

  /* 2. Target-only infection with NO downstream divergence: must report 0 divergences! */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  tf_rt_begin_prop_orig(10);
  (void)tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT); /* 0 */
  (void)tmt_rt_cmp_i32(11, 1, 2, TMT_OP_LT); /* same downstream */
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  (void)tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT); /* 1: infected at target site 10 */
  (void)tmt_rt_cmp_i32(11, 1, 2, TMT_OP_LT); /* same downstream */
  assert(tf_rt_infected());
  uint32_t d_target_only = tf_rt_finish_prop();
  assert(d_target_only == 0);
  assert(sum_prop_counters() == 0);

  /* 3. Infection at site 10 propagates to downstream site 11: exactly 1 divergence, counters fire */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  tf_rt_begin_prop_orig(10);
  int r0 = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(11, r0, 0, TMT_OP_NE);
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  int r1 = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(11, r1, 0, TMT_OP_NE);
  assert(tf_rt_infected());
  uint32_t d1 = tf_rt_finish_prop();
  assert(d1 == 1);
  assert(sum_prop_counters() > 0);

  /* 4. Insertion + reconvergence: 1 extra comparison in mutant followed by shared tail -> divs == 1 */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  tf_rt_begin_prop_orig(10);
  (void)tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(13, 1, 2, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(14, 2, 3, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(15, 3, 4, TMT_OP_LT);
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  int rm = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  if (rm) (void)tmt_rt_cmp_i32(12, 9, 9, TMT_OP_EQ); /* 1 inserted comparison */
  (void)tmt_rt_cmp_i32(13, 1, 2, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(14, 2, 3, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(15, 3, 4, TMT_OP_LT);
  uint32_t d_resync = tf_rt_finish_prop();
  assert(d_resync == 1);

  /* 5. >4096 pre-target comparisons must NOT starve post-target downstream trace */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  tf_rt_begin_prop_orig(10);
  for (uint32_t i = 0; i < TF_PROP_TRACE_CAP + 512u; ++i) (void)tmt_rt_cmp_u32(2, i, 100u, TMT_OP_LT);
  int pre0 = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(11, pre0, 0, TMT_OP_NE);
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  for (uint32_t i = 0; i < TF_PROP_TRACE_CAP + 512u; ++i) (void)tmt_rt_cmp_u32(2, i, 100u, TMT_OP_LT);
  int pre1 = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_i32(11, pre1, 0, TMT_OP_NE);
  uint32_t d_pre = tf_rt_finish_prop();
  assert(!tf_rt_prop_truncated());
  assert(d_pre == 1);

  /* 6. Post-target truncation: exceeding TF_PROP_TRACE_CAP after target sets truncated flag safely */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  tf_rt_begin_prop_orig(10);
  (void)tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  for (uint32_t i = 0; i < TF_PROP_TRACE_CAP + 128u; ++i) (void)tmt_rt_cmp_u32(11, i, 100u, TMT_OP_LT);
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  (void)tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  for (uint32_t i = 0; i < TF_PROP_TRACE_CAP + 128u; ++i) (void)tmt_rt_cmp_u32(11, i, 100u, TMT_OP_LT);
  uint32_t d_trunc = tf_rt_finish_prop();
  assert(d_trunc == 0);
  assert(tf_rt_prop_truncated());

  /* 7. Float and pointer downstream comparisons are recorded */
  memset(g_prop_reg_start, 0, g_prop_reg_len);
  int dummy_a = 1, dummy_b = 2;
  tf_rt_begin_prop_orig(10);
  int fp0 = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_f64(20, fp0 ? 2.0 : 0.5, 1.0, TMT_OP_GT);
  (void)tmt_rt_cmp_ptr(21, fp0 ? &dummy_a : &dummy_b, &dummy_a, TMT_OP_EQ);
  assert(tf_rt_set_mutant(10, TMT_RULE_CMP_BOUNDARY, TMT_OP_LE, 0));
  tf_rt_begin_prop_mutant(10);
  int fp1 = tmt_rt_cmp_i32(10, 5, 5, TMT_OP_LT);
  (void)tmt_rt_cmp_f64(20, fp1 ? 2.0 : 0.5, 1.0, TMT_OP_GT);
  (void)tmt_rt_cmp_ptr(21, fp1 ? &dummy_a : &dummy_b, &dummy_a, TMT_OP_EQ);
  uint32_t d_fp = tf_rt_finish_prop();
  assert(d_fp == 2);
  assert(sum_prop_counters() > 0);

  /* 8. TF_RULE_FLIP k=2 flips only the 2nd evaluation cleanly after tf_rt_begin_prop_mutant */
  tf_rt_begin_prop_orig(10);
  int fl0_a = tmt_rt_cmp_i32(10, 1, 2, TMT_OP_LT); /* 1 */
  int fl0_b = tmt_rt_cmp_i32(10, 1, 2, TMT_OP_LT); /* 1 */
  (void)tmt_rt_cmp_i32(11, fl0_a, fl0_b, TMT_OP_EQ);
  assert(tf_rt_set_mutant(10, TF_RULE_FLIP, 0, 2));
  tf_rt_begin_prop_mutant(10);
  int fl1_a = tmt_rt_cmp_i32(10, 1, 2, TMT_OP_LT); /* 1st eval: not flipped -> 1 */
  int fl1_b = tmt_rt_cmp_i32(10, 1, 2, TMT_OP_LT); /* 2nd eval: flipped -> 0 */
  (void)tmt_rt_cmp_i32(11, fl1_a, fl1_b, TMT_OP_EQ);
  assert(fl1_a == 1 && fl1_b == 0);
  assert(tf_rt_infected());
  uint32_t d_flip = tf_rt_finish_prop();
  assert(d_flip == 1);

  printf("test_prop: ok\n");
  return 0;
}
