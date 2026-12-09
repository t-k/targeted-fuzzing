/* Runs a target once and digests its reported output. See tf_harness.h. */
#include "tf_harness.h"

#include <stdbool.h>

static uint64_t g_digest;
static bool g_initialized;

void tf_observe(const void *bytes, size_t n) {
  const uint8_t *p = bytes;
  uint64_t h = g_digest ^ (0x9e3779b97f4a7c15ULL * (n + 1u));
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
  g_digest = h;
}

void tf_init_target(int *argc, char ***argv) {
  if (g_initialized) return;
  g_initialized = true;
  if (tf_target_initialize) {
    int dummy_argc = 0;
    char **dummy_argv = 0;
    (void)tf_target_initialize(argc ? argc : &dummy_argc, argv ? argv : &dummy_argv);
  }
}

uint64_t tf_run_digest(const uint8_t *data, size_t size) {
  g_digest = 0xcbf29ce484222325ULL;
  (void)tf_target_one_input(data, size);
  if (tf_target_observe) tf_target_observe(data, size);
  return g_digest;
}
