#ifndef TF_SITE
#define TF_SITE 4u
#endif
#define TF_RULE 1u
#ifndef TF_MOP
#define TF_MOP 2u
#endif
#define TMT_SCALAR_SCANS 1
#include <assert.h>
#include "tf_cbmc_rt.h"
#include TF_TU /* the tmt-cc instrumented lowering.c, passed with -DTF_TU=... */
size_t nondet_size(void);
_Bool nondet_bool(void);
void harness(void) {
  writer a;
  size_t cap = nondet_size();
  __CPROVER_assume(cap <= 4);
  a.capacity = cap;
  a.length = nondet_size();
  __CPROVER_assume(a.length <= cap);
  a.limit = nondet_size();
  a.failed = nondet_bool();
  a.runs = NULL;
  a.code = malloc(cap ? cap : 1);
  __CPROVER_assume(a.code != NULL);
  writer b = a;
  b.code = malloc(cap ? cap : 1);
  __CPROVER_assume(b.code != NULL);
  for (size_t i = 0; i < cap; i++) b.code[i] = a.code[i];
  char bytes[4];
  size_t size = nondet_size();
  __CPROVER_assume(size <= 4);
  tf_on = 0;
  write_bytes(&a, bytes, size);
  tf_on = 1;
  write_bytes(&b, bytes, size);
  assert(a.failed == b.failed);
  assert(a.length == b.length);
  assert(a.capacity == b.capacity);
  if (!a.failed)
    for (size_t i = 0; i < a.length; i++) assert(a.code[i] == b.code[i]);
}
