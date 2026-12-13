#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_mode = 0; /* 0=ok, 1=crash_cov, 2=crash_now, 3=timeout, 4=magic32, 5=dict, 6=oob1, 7=reject, 8=strhooks */
static int g_check_ascii = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  /* Consume a custom target flag "--custom-target-flag" if present (libFuzzer contract). */
  if (argc && argv && *argc > 1) {
    int out = 1;
    for (int i = 1; i < *argc; ++i) {
      if (strcmp((*argv)[i], "--custom-target-flag") == 0) continue;
      (*argv)[out++] = (*argv)[i];
    }
    *argc = out;
  }
  const char *m = getenv("TF_TEST_MODE");
  if (m) {
    if (strcmp(m, "crash_cov") == 0) g_mode = 1;
    else if (strcmp(m, "crash_now") == 0) g_mode = 2;
    else if (strcmp(m, "timeout") == 0) g_mode = 3;
    else if (strcmp(m, "magic32") == 0) g_mode = 4;
    else if (strcmp(m, "dict") == 0) g_mode = 5;
    else if (strcmp(m, "oob1") == 0) g_mode = 6;
    else if (strcmp(m, "reject") == 0) g_mode = 7;
    else if (strcmp(m, "strhooks") == 0) g_mode = 8;
  }
  const char *a = getenv("TF_CHECK_ASCII");
  if (a && strcmp(a, "1") == 0) g_check_ascii = 1;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (g_check_ascii) {
    for (size_t i = 0; i < size; ++i) {
      uint8_t b = data[i];
      if (!((b >= 0x20u && b <= 0x7eu) || b == '\t' || b == '\n')) abort();
    }
  }
  if (g_mode == 2) {
    abort();
  }
  if (g_mode == 3) {
    volatile uint64_t spin = 0;
    for (;;) ++spin;
  }
  if (g_mode == 1 && size >= 4) {
    if (data[0] == 'F') {
      if (data[1] == 'U') {
        if (data[2] == 'Z') {
          if (data[3] == 'Z') {
            __builtin_trap();
          }
        }
      }
    }
  }
  if (g_mode == 4 && size >= 4) {
    uint32_t v = 0;
    memcpy(&v, data, 4);
    if (v == 0xdeadbeefu) __builtin_trap();
  }
  if (g_mode == 5 && size >= 8) {
    if (memcmp(data, "DEADBEEF", 8) == 0) __builtin_trap();
  }
  if (g_mode == 6 && size >= 1) {
    /* 1-byte out-of-bounds read past logical size; must be caught by ASan via exact-size buffer. */
    volatile uint8_t b = data[size];
    (void)b;
  }
  if (g_mode == 7) {
    return -1;
  }
  if (g_mode == 8) {
    /* Short NUL-terminated string vs longer string, and non-NUL 1-byte buffer in strncmp */
    char *empty = (char *)malloc(1);
    char *one = (char *)malloc(1);
    if (empty && one) {
      empty[0] = '\0';
      one[0] = 'A';
      volatile int r1 = strcmp(empty, "LONG_STRING_12345");
      volatile int r2 = strncmp(one, "XYZ_LONG", 8);
      (void)r1;
      (void)r2;
    }
    free(empty);
    free(one);
  }
  return 0;
}
