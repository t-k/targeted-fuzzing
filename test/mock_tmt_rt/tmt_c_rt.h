/* Minimal self-contained TMT-C runtime header stub for standalone CI survey tests. */
#ifndef TMT_C_RT_H
#define TMT_C_RT_H
#include <stdint.h>

#define TMT_RT_MAX_SITES 1024u

int tmt_rt_cmp_u32(uint32_t site, uint32_t lhs, uint32_t rhs, uint32_t op);

#endif
