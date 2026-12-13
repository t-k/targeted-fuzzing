#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_bench = 0;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  const char *m = getenv("TF_BENCH_TARGET");
  if (m) {
    if (strcmp(m, "t1_nested_magic") == 0) g_bench = 1;
    else if (strcmp(m, "t2_memcmp_proto") == 0) g_bench = 2;
    else if (strcmp(m, "t3_tlv_parser") == 0) g_bench = 3;
    else if (strcmp(m, "t4_checksum_gate") == 0) g_bench = 4;
    else if (strcmp(m, "t5_switch_state") == 0) g_bench = 5;
    else if (strcmp(m, "t6_throughput") == 0) g_bench = 6;
  }
  return 0;
}

static void run_t1(const uint8_t *d, size_t n) {
  if (n < 14) return;
  uint64_t magic = 0;
  memcpy(&magic, d, 8);
  if (magic == UINT64_C(0x54465f4d41474943)) {
    uint16_t tag = 0;
    memcpy(&tag, d + 8, 2);
    if (tag == 0x1337u) {
      uint32_t tail = 0;
      memcpy(&tail, d + 10, 4);
      if (tail == 0x454e4421u) __builtin_trap();
    }
  }
}

static void run_t2(const uint8_t *d, size_t n) {
  if (n < 16) return;
  if (memcmp(d, "HDR1:", 5) == 0) {
    if (memcmp(d + 5, "PAYLOAD", 7) == 0) {
      if (memcmp(d + 12, "END!", 4) == 0) __builtin_trap();
    }
  }
}

static void run_t3(const uint8_t *d, size_t n) {
  size_t off = 0;
  int seen1 = 0, seen2 = 0, seen3 = 0;
  while (off + 2 <= n) {
    uint8_t tag = d[off];
    uint8_t len = d[off + 1];
    off += 2;
    if (len > n - off) break;
    if (tag == 0x11 && len == 2 && d[off] == 'O' && d[off + 1] == 'K') seen1 = 1;
    else if (tag == 0x22 && seen1 && len == 4) {
      uint32_t v = 0;
      memcpy(&v, d + off, 4);
      if (v == 0x20261213u) seen2 = 1;
    } else if (tag == 0x33 && seen2 && len == 3 && memcmp(d + off, "FIN", 3) == 0) {
      seen3 = 1;
    }
    off += len;
  }
  if (seen3) __builtin_trap();
}

static void run_t4(const uint8_t *d, size_t n) {
  if (n < 12) return;
  uint32_t a = 0, b = 0, c = 0;
  memcpy(&a, d, 4);
  memcpy(&b, d + 4, 4);
  memcpy(&c, d + 8, 4);
  if (a == 0x12345678u) {
    if ((a ^ b) == 0xabcdef01u) {
      if ((uint32_t)(a + b) == c && c != 0) __builtin_trap();
    }
  }
}

static void run_t5(const uint8_t *d, size_t n) {
  int state = 0;
  for (size_t i = 0; i < n; ++i) {
    uint8_t ch = d[i];
    switch (state) {
      case 0:
        if (ch == '{') state = 1;
        break;
      case 1:
        if (ch == 'k') state = 2;
        else if (ch != ' ') state = 0;
        break;
      case 2:
        if (ch == ':') state = 3;
        else state = 0;
        break;
      case 3:
        if (ch == '9') state = 4;
        else state = 0;
        break;
      case 4:
        if (ch == '}') state = 5;
        else state = 0;
        break;
      case 5:
        if (ch == '!') __builtin_trap();
        state = 0;
        break;
    }
  }
}

static void run_t6(const uint8_t *d, size_t n) {
  uint32_t acc = 0;
  for (size_t i = 0; i < n && i < 64; ++i) acc = acc * 31u + d[i];
  if (acc == 0x7fffffffu && n == 999999u) __builtin_trap();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  switch (g_bench) {
    case 1: run_t1(data, size); break;
    case 2: run_t2(data, size); break;
    case 3: run_t3(data, size); break;
    case 4: run_t4(data, size); break;
    case 5: run_t5(data, size); break;
    case 6: run_t6(data, size); break;
    default: break;
  }
  return 0;
}
