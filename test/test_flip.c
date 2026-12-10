/* TF_RULE_FLIP (runtime/tf_rt.h): the k-th evaluation of the site in a run gives the opposite
 * result, k = 0 every evaluation; other sites, other runs and logical-operator sites are unchanged. */
#include <stdio.h>

#include "tf_rt.h"
#include "tmt_c_rt.h"

void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) { (void)start; (void)stop; }
void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) { (void)beg; (void)end; }

static int failures;
#define CHECK(c)                                                    \
  do {                                                              \
    if (!(c)) {                                                     \
      fprintf(stderr, "test_flip: %s:%d: %s\n", __FILE__, __LINE__, #c); \
      failures++;                                                   \
    }                                                               \
  } while (0)

int main(void) {
  /* 3 < 5 is true; the flip at evaluation 2 makes only that one false, in every run. */
  CHECK(tf_rt_set_mutant(7, TF_RULE_FLIP, 0, 2) == 1);
  for (int run = 0; run < 2; run++) {
    tf_rt_begin_run();
    CHECK(tmt_rt_cmp_u32(7, 3, 5, TMT_OP_LT) == 1);
    CHECK(!tf_rt_infected());
    CHECK(tmt_rt_cmp_u32(7, 3, 5, TMT_OP_LT) == 0);
    CHECK(tf_rt_infected());
    CHECK(tmt_rt_cmp_u32(7, 3, 5, TMT_OP_LT) == 1);
    CHECK(tmt_rt_cmp_u32(8, 3, 5, TMT_OP_LT) == 1); /* another site */
    CHECK(tf_rt_reach_count(7) == 3);
  }
  /* Every evaluation, over each domain and the pointer and floating-point probes. */
  CHECK(tf_rt_set_mutant(9, TF_RULE_FLIP, 0, 0) == 1);
  tf_rt_begin_run();
  CHECK(tmt_rt_cmp_i32(9, -1, 0, TMT_OP_LT) == 0);
  CHECK(tmt_rt_cmp_i64(9, 4, 4, TMT_OP_EQ) == 0);
  CHECK(tmt_rt_cmp_u64(9, 4, 4, TMT_OP_NE) == 1);
  CHECK(tmt_rt_cmp_f64(9, 1.0, 2.0, TMT_OP_GT) == 1);
  int x = 0;
  CHECK(tmt_rt_cmp_ptr(9, &x, &x, TMT_OP_EQ) == 0);
  CHECK(tmt_rt_logic_mode(9) == 0u); /* not flipped */
  /* Off: the original. */
  tf_rt_set_off();
  tf_rt_begin_run();
  CHECK(tmt_rt_cmp_u32(9, 3, 5, TMT_OP_LT) == 1);
  /* Bad rules are still refused. */
  CHECK(tf_rt_set_mutant(9, 99u, 0, 0) == 0);
  if (failures) return 1;
  printf("test_flip: ok\n");
  return 0;
}
