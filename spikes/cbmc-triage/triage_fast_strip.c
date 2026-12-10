/* S7: entry-point triage.
 * With -DTF_SEED_H="file.h" (defining TF_N, tf_seed[] and tf_sym[]), the source is the seed with
 * only the bytes where tf_sym[i] is set left symbolic. Without it, every byte is symbolic. tmt_fast_strip_module (pulsec native/compiler/fast-strip.c) on a
 * symbolic source of TF_N bytes, run once with the runtime off and once with the mutant set
 * (runtime/tf_rt.c), comparing the result pointer kind, the length, the edited flag and the bytes.
 * A counterexample is a whole input, so it can go to the fuzzer's corpus as it is. */
#include <assert.h>
#include <stdlib.h>
#include "tf_rt.h"
#include TF_TU
#ifdef TF_SEED_H
#include TF_SEED_H
#endif
#ifndef TF_N
#define TF_N 3
#endif
void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) { (void)start; (void)stop; }
void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) { (void)beg; (void)end; }
uint8_t nondet_u8(void);
_Bool nondet_bool(void);
void harness(void) {
  uint8_t src[TF_N];
  for (int i = 0; i < TF_N; i++) {
#ifdef TF_SEED_H
    src[i] = tf_sym[i] ? nondet_u8() : tf_seed[i];
#else
    src[i] = nondet_u8();
#endif
  }
  _Bool esm = nondet_bool();
  char a_buf[TF_N + 32], b_buf[TF_N + 32];
  size_t a_len = 0, b_len = 0;
  bool a_ed = false, b_ed = false;
  tf_rt_set_off();
  char *a = tmt_fast_strip_module(src, TF_N, 0, esm, a_buf, &a_len, &a_ed);
  int set = tf_rt_set_mutant(TF_SITE, TF_RULE, TF_OP, TF_PARAM);
  assert(set == 1);
  char *b = tmt_fast_strip_module(src, TF_N, 0, esm, b_buf, &b_len, &b_ed);
  _Bool same = (a == NULL) == (b == NULL) && a_ed == b_ed;
  if (same && a && b) {
    same = a_len == b_len;
    for (size_t i = 0; same && i < a_len && i < TF_N + 32; i++) same = a[i] == b[i];
  }
  assert(same);
#ifdef TF_REACH
  assert(0);
#endif
}
