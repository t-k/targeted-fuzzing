#ifndef TF_I2S_H
#define TF_I2S_H
/*
 * Input-to-state mutation: write operand values observed at the target site over the bytes of
 * the other operand in the input. This C version comes from spike S4; the design (docs/design.md,
 * 4.5) replaces it with a Pulse implementation.
 */
#include <stddef.h>
#include <stdint.h>

#include "tf_rt.h"

#define TF_I2S_OBS 8u

/* Remembers the observations made while running `data`, keyed by the input's hash. */
void tf_i2s_remember(const uint8_t *data, size_t size, const tf_obs *obs, size_t n);

/* Mutates `data` in place using the observations remembered for it. Returns the new size, or 0
 * when nothing was written (no observations for this input, or no operand found in it). */
size_t tf_i2s_mutate(uint8_t *data, size_t size, size_t max_size, unsigned seed);

uint64_t tf_i2s_hits(void);
#endif
