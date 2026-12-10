/* Test target for tf_survey (test/test_survey_watchdog.sh): the input "hang" blocks SIGALRM and
 * spins, which the per-seed alarm() cannot end. Any other 4-byte input reaches site 0,
 * `4 < size` (u32, LT): its boundary mutant `4 <= size` spins until the alarm, so that mutant
 * times out on every such seed. Other inputs return at once. */
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "tf_harness.h"
#include "tmt_c_rt.h"

int tf_target_one_input(const uint8_t *data, size_t size) {
  if (size == 4 && memcmp(data, "hang", 4) == 0) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    sigprocmask(SIG_BLOCK, &s, NULL);
    for (volatile unsigned long i = 0;; i++) {
    }
  }
  if (size == 4 && tmt_rt_cmp_u32(0, 4u, (uint32_t)size, 1u)) {
    for (volatile unsigned long i = 0;; i++) {
    }
  }
  tf_observe(data, size);
  return 0;
}
