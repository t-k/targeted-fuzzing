/* Test target for tf_survey's watchdog (test/test_survey_watchdog.sh): the input "hang" blocks
 * SIGALRM and spins, which the per-seed alarm() cannot end. Other inputs return at once. */
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "tf_harness.h"

int tf_target_one_input(const uint8_t *data, size_t size) {
  if (size == 4 && memcmp(data, "hang", 4) == 0) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    sigprocmask(SIG_BLOCK, &s, NULL);
    for (volatile unsigned long i = 0;; i++) {
    }
  }
  tf_observe(data, size);
  return 0;
}
