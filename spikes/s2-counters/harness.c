/* Spike S2 harness: does libFuzzer on macOS treat counters registered by the probe runtime as
 * coverage? SPIKE_FEEDBACK=1 writes branch distance of the target sites into those counters,
 * SPIKE_FEEDBACK=0 leaves them untouched (same binary, same registration). SPIKE_TARGETS lists
 * the site IDs, comma separated. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "spike_rt.h"

int spike_target(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  const char *fb = getenv("SPIKE_FEEDBACK");
  const char *targets = getenv("SPIKE_TARGETS");
  spike_rt_set_observe();
  spike_rt_enable_feedback(fb && fb[0] == '1');
  for (const char *p = targets ? targets : ""; *p;) {
    char *end = NULL;
    unsigned long site = strtoul(p, &end, 10);
    if (end == p || !spike_rt_add_target((uint32_t)site)) abort();
    p = *end == ',' ? end + 1 : end;
  }
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  spike_rt_begin_run();
  if (spike_target(data, size) == 2) __builtin_trap();
  return 0;
}
