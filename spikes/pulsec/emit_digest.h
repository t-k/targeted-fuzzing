#ifndef SPIKE_EMIT_DIGEST_H
#define SPIKE_EMIT_DIGEST_H
#include <stddef.h>
#include <stdint.h>
/* data[0] selects options as in pulsec's fuzz target; the rest is the source. */
uint64_t emit_digest(const uint8_t *data, size_t size);
#endif
