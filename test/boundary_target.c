#include "tf_harness.h"
#include "tmt_c_rt.h"

int tf_target_initialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

int tf_target_one_input(const uint8_t *data, size_t size) {
  if (size == 1 && data[0] != '!') {
    uint8_t result = (uint8_t)tmt_rt_cmp_u32(0, data[0], 'B', TMT_OP_LT);
    tf_observe(&result, sizeof result);
  }
  return 0;
}

void tf_target_observe(const uint8_t *data, size_t size) {
  (void)data;
  (void)size;
}
