/* Reference for spike S2: plain libFuzzer with its own comparison tracing on the target. */
#include <stddef.h>
#include <stdint.h>

int spike_target(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (spike_target(data, size) == 2) __builtin_trap();
  return 0;
}
