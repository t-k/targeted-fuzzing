/* CBMC model of the TMT-C probe runtime for mutant triage: every probe evaluates the original
 * comparison, except site TF_SITE while tf_on is set, which evaluates the mutant. */
#include <stdbool.h>
#include <stdint.h>
#include "tmt_c_rt.h"
uint32_t tmt_rt_fast_active_site = TMT_RT_FAST_SLOWPATH;
static int tf_on;
static int tf_ev(uint32_t op, uint64_t l, uint64_t r) {
  return op == 1 ? l < r : op == 2 ? l <= r : op == 3 ? l > r : op == 4 ? l >= r : op == 5 ? l == r : op == 6 ? l != r : 0;
}
static int tf_evs(uint32_t op, int64_t l, int64_t r) {
  return op == 1 ? l < r : op == 2 ? l <= r : op == 3 ? l > r : op == 4 ? l >= r : op == 5 ? l == r : op == 6 ? l != r : 0;
}
static int tf_pick(uint32_t s, uint32_t op) { return tf_on && s == TF_SITE && TF_RULE <= 2 ? TF_MOP : op; }
int tmt_rt_cmp_u64(uint32_t s, uint64_t l, uint64_t r, uint32_t op) { return tf_ev(tf_pick(s, op), l, r); }
int tmt_rt_cmp_u32(uint32_t s, uint32_t l, uint32_t r, uint32_t op) { return tf_ev(tf_pick(s, op), l, r); }
int tmt_rt_cmp_i64(uint32_t s, int64_t l, int64_t r, uint32_t op) { return tf_evs(tf_pick(s, op), l, r); }
int tmt_rt_cmp_i32(uint32_t s, int32_t l, int32_t r, uint32_t op) { return tf_evs(tf_pick(s, op), l, r); }
int tmt_rt_cmp_f64(uint32_t s, double l, double r, uint32_t op) { (void)s; return op == 1 ? l < r : op == 2 ? l <= r : op == 3 ? l > r : op == 4 ? l >= r : op == 5 ? l == r : l != r; }
int tmt_rt_cmp_ptr(uint32_t s, const void *l, const void *r, uint32_t op) { (void)s; return op == 5 ? l == r : l != r; }
uint32_t tmt_rt_logic_mode(uint32_t s) { (void)s; return 0; }
void tmt_rt_mark_reached(uint32_t s) { (void)s; }
void tmt_rt_register_build(uint64_t b, uint32_t n) { (void)b; (void)n; }
/* Allocation never fails, as in the fuzzer's runs; otherwise CBMC's independent nondeterministic
 * failures make the original and mutant runs see different environments. */
#include <stdlib.h>
#include <string.h>
static void *tf_realloc(void *p, size_t n) {
  void *q = malloc(n ? n : 1);
  __CPROVER_assume(q != NULL);
  if (p) {
    size_t old = __CPROVER_OBJECT_SIZE(p);
    for (size_t i = 0; i < old && i < n; i++) ((char *)q)[i] = ((char *)p)[i];
    free(p);
  }
  return q;
}
#define realloc tf_realloc
