/* Target for spike S2. Two chained 64-bit equalities: without feedback from inside this
 * translation unit a fuzzer has to guess 128 bits. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int spike_target(const uint8_t *data, size_t size) {
  if (size < 16) return 0;
  uint64_t a, b;
  memcpy(&a, data, 8);
  memcpy(&b, data + 8, 8);
  if (a == 0x5DEECE66DA1B2C3Dull) {
    if (b == 0x0123456789ABCDEFull) return 2;
    return 1;
  }
  return 0;
}
