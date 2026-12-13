/* PulseEquiv entry wrappers for engine/tf_simd_cov.h. */
#include "tf_simd_cov.h"

uint32_t entry_has_nonzero_64(const uint8_t *c) { return tf_cov_has_nonzero_64(c); }

uint32_t entry_nonzero_mask_256(const uint8_t *c) { return tf_cov_nonzero_mask_256(c); }

void entry_clear_block64(uint8_t *c) { tf_cov_clear_block64(c); }

uint8_t entry_bucket_bit(uint8_t count) { return tf_cov_bucket_bit(count); }
