/* S6: CBMC triage of tmt_dts_utf8_step (pulsec native/compiler/dts.c) with the real probe runtime
 * (runtime/tf_rt.c): the original run has the runtime off, the mutant run has the mutant set with
 * tf_rt_set_mutant, so the mutant semantics are the fuzzer's. The precondition is the function's
 * PAL contract (text._length == size && at < size). */
#include <assert.h>
#include "tf_rt.h"
#include TF_TU
#ifndef TF_N
#define TF_N 8
#endif
/* libFuzzer's registration hooks, which the runtime's constructor calls. */
void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) { (void)start; (void)stop; }
void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) { (void)beg; (void)end; }
size_t nondet_size(void);
uint8_t nondet_u8(void);
void harness(void) {
  uint8_t text[TF_N];
  for (int i = 0; i < TF_N; i++) text[i] = nondet_u8();
  size_t size = nondet_size();
  size_t at = nondet_size();
  __CPROVER_assume(size <= TF_N && at < size);
  tf_rt_set_off();
  size_t a = tmt_dts_utf8_step(text, size, at);
  /* An assert, not an assume: an assumption that fails would make every check pass vacuously. */
  int set = tf_rt_set_mutant(TF_SITE, TF_RULE, TF_OP, TF_PARAM);
  assert(set == 1);
  size_t b = tmt_dts_utf8_step(text, size, at);
  assert(a == b);
#ifdef TF_REACH
  assert(0); /* expected to fail: the end of the harness is reachable */
#endif
}
