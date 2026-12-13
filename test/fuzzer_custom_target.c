#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);

static int g_init_called = 0;
static int g_mutator_called = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  g_init_called = 1;
  return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {
  g_mutator_called = 1;
  if ((Seed & 3u) == 0 && MaxSize >= 4) {
    memcpy(Data, "GOAL", 4);
    return 4;
  }
  return LLVMFuzzerMutate(Data, Size, MaxSize);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (!g_init_called) abort();
  if (g_mutator_called && Size >= 4 && memcmp(Data, "GOAL", 4) == 0) {
    __builtin_trap();
  }
  return 0;
}
