/*
 * libtf_fuzzer: libFuzzer互換のスタンドアロンファザーエンジン
 *
 * 既存の LLVMFuzzerTestOneInput / LLVMFuzzerInitialize / LLVMFuzzerCustomMutator /
 * LLVMFuzzerMutate と -fsanitize=fuzzer-no-link のカバレッジコールバックを受け、
 * カバレッジ誘導・CmpTrace(I2S)ミューテーション・コーパス管理・クラッシュ成果物保存・
 * 単調時計ナノ秒計測・構造化終了記録を提供する。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "tf_fuzzer.h"
#include "tf_policy.h"
#include "tf_simd_cov.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#elif defined(__linux__)
#include <sys/uio.h>
#endif

#ifndef TF_MAX_CORPUS
#define TF_MAX_CORPUS 65536
#endif

enum {
  TF_MAX_REGIONS = 4096,
  TF_MAX_INPUT_LIMIT = 1024 * 1024,
  TF_REPLAY_HARD_LIMIT = 64 * 1024 * 1024,
  TF_DEFAULT_MAX_LEN = 4096,
  TF_CMP_RING = 256,
  TF_MEM_RING = 128,
  TF_MEM_MAX = 64,
  TF_AUTODICT_MAX = 256,
  TF_VP_BYTES = 8192, /* 65536 bits in L1 cache for Value Profile */
  TF_DICT_ENTRY_MAX = 128,
  TF_EXIT_OK = 0,
  TF_EXIT_CONFIG = 2,
  TF_EXIT_CRASH = 77,
  TF_EXIT_INTERRUPT = 130,
};

/* ---------- Weak defaults for optional target hooks ---------- */

static size_t tf_default_mutate(uint8_t *data, size_t size, size_t max_size, uint64_t *rng_state);
static size_t tf_default_crossover(const uint8_t *d1, size_t s1, const uint8_t *d2, size_t s2,
                                   uint8_t *out, size_t max_out, uint64_t *rng_state);

static uint64_t g_rng = UINT64_C(0x9e3779b97f4a7c15);

__attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  return 0;
}

static bool g_default_mutator_used = false;

__attribute__((weak)) size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize,
                                                     unsigned int Seed) {
  g_default_mutator_used = true;
  uint64_t local_rng = ((uint64_t)Seed << 32) ^ g_rng ^ UINT64_C(0x517cc1b727220a95);
  size_t n = tf_default_mutate(Data, Size, MaxSize, &local_rng);
  g_rng ^= local_rng;
  return n;
}

__attribute__((weak)) size_t LLVMFuzzerCustomCrossOver(const uint8_t *Data1, size_t Size1,
                                                       const uint8_t *Data2, size_t Size2,
                                                       uint8_t *Out, size_t MaxOutSize,
                                                       unsigned int Seed) {
  uint64_t local_rng = ((uint64_t)Seed << 32) ^ g_rng ^ UINT64_C(0x2545f4914f6cdd1d);
  size_t n = tf_default_crossover(Data1, Size1, Data2, Size2, Out, MaxOutSize, &local_rng);
  g_rng ^= local_rng;
  return n;
}

size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize) {
  return tf_default_mutate(Data, Size, MaxSize, &g_rng);
}

/* ---------- Compact SHA-256 (async-signal-safe, no heap/libc calls) ---------- */

static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_bytes(const uint8_t *msg, size_t len, uint8_t out[32]) {
  static const uint32_t k[64] = {
      0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
      0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
      0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
      0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
      0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
      0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
      0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
      0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
      0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
      0xc67178f2u};
  uint32_t h[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  uint64_t total_bits = (uint64_t)len * 8u;
  size_t full_blocks = len / 64u;
  size_t rem = len % 64u;
  size_t total_blocks = full_blocks + (rem + 9u <= 64u ? 1u : 2u);

  for (size_t b = 0; b < total_blocks; ++b) {
    uint8_t blk[64];
    if (b < full_blocks) {
      for (size_t i = 0; i < 64u; ++i) blk[i] = msg[b * 64u + i];
    } else {
      for (size_t i = 0; i < 64u; ++i) blk[i] = 0;
      if (b == full_blocks) {
        for (size_t i = 0; i < rem; ++i) blk[i] = msg[full_blocks * 64u + i];
        blk[rem] = 0x80u;
      }
      if (b + 1u == total_blocks) {
        for (int i = 0; i < 8; ++i) blk[56 + i] = (uint8_t)(total_bits >> (56 - i * 8));
      }
    }
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
      w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
             ((uint32_t)blk[i * 4 + 2] << 8) | (uint32_t)blk[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = hh + S1 + ch + k[i] + w[i];
      uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
      uint32_t t2 = S0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = bb;
      bb = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += bb;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
  }
  for (int i = 0; i < 8; ++i) {
    out[i * 4] = (uint8_t)(h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)(h[i]);
  }
}

static void hex16_of_sha256(const uint8_t *data, size_t size, char out[17]) {
  static const char hex[] = "0123456789abcdef";
  uint8_t digest[32];
  sha256_bytes(data, size, digest);
  for (int i = 0; i < 8; ++i) {
    out[i * 2] = hex[digest[i] >> 4];
    out[i * 2 + 1] = hex[digest[i] & 0x0fu];
  }
  out[16] = '\0';
}

/* ---------- Monotonic clock ---------- */

#define TF_FUZZER_VERSION "0.5.0"

static uint64_t monotonic_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

/* ---------- SanitizerCoverage state ---------- */

typedef struct {
  uint8_t *start;
  size_t len;
} cov_region;

static cov_region g_regions[TF_MAX_REGIONS];
static size_t g_num_regions = 0;
static size_t g_total_counters = 0;
static uint8_t *g_global_cov = NULL;
static uint8_t *g_shared_cov = NULL;
static size_t g_shared_cov_len = 0;
static uint8_t *g_shared_vp = NULL;
enum { TF_BAD_SEED_MAX = 65536 };
typedef struct {
  _Atomic uint64_t total_execs;
  _Atomic uint64_t new_units_added;
  _Atomic uint64_t slowest_unit_ns;
  _Atomic uint64_t total_features;
  _Atomic uint64_t total_crashes;
  _Atomic uint64_t peak_worker_rss_kb;
  _Atomic uint32_t worker_clean_exit[256];
  _Atomic uint64_t worker_execs[256];
  _Atomic uint32_t worker_flushed[256];
  _Atomic uint32_t active_seed_valid[256];
  uint8_t active_seed_hash[256][16];
  _Atomic uint32_t bad_seed_count;
  uint8_t bad_seed_hashes[TF_BAD_SEED_MAX][16];
  _Atomic uint32_t done_seed_count;
  _Atomic uint8_t done_seed_ready[TF_BAD_SEED_MAX];
  uint8_t done_seed_hashes[TF_BAD_SEED_MAX][16];
  _Atomic uint32_t saw_leak;
  _Atomic uint32_t deadline_stop;
  _Atomic int last_crash_sig;
  _Atomic uint32_t warn_len_limits_emitted;
  _Atomic uint32_t warn_bad_seeds_emitted;
  _Atomic uint32_t warn_artifact_cap_emitted;
  _Atomic uint32_t vp_adaptive_enabled;
  _Atomic uint32_t artifacts_saved;
  uint32_t max_artifacts;
  _Atomic uint32_t artifact_published;
  int last_artifact_sig;
  char last_artifact[4096];
  uint8_t shared_vp[TF_VP_BYTES];
  _Atomic uint32_t active_input_valid[256];
  _Atomic uint32_t worker_in_target[256];
  _Atomic uint32_t worker_handled_crash[256];
  _Atomic uint64_t corpus_save_errors;
  _Atomic uint64_t active_input_seq[256];
  uint32_t active_input_len[256];
  uint8_t active_input_buf[256][65536];
} shared_stats;
static shared_stats *g_shared_stats = NULL;
static int g_worker_slot = -1;
static uint16_t *g_edge_freq = NULL;
static size_t g_global_cov_cap = 0;
static uint64_t g_total_features = 0;
static uint64_t g_new_units_added, g_slowest_unit_ns;
static bool g_track_unit_time = false;
static uint64_t g_total_edges = 0;
static uint64_t g_last_rarity_score = 1;
static uint64_t g_last_shared_gained = 0;
static bool g_merge_cov_mode = false;
static bool g_is_respawned_worker = false;
enum { TF_SEED_RARE_MAX = 16 };
static uint32_t g_last_rare_edges[TF_SEED_RARE_MAX];
static uint8_t g_last_rare_count = 0;

typedef struct {
  uint64_t a;
  uint64_t b;
  uint8_t width;
} cmp_entry;

static cmp_entry g_cmp_ring[TF_CMP_RING];
static size_t g_cmp_head = 0;
static size_t g_cmp_count = 0;
static _Atomic bool g_trace_cmps = false;
static pthread_t g_main_thread;
static _Atomic bool g_main_thread_set = false;

typedef struct {
  uint8_t s1[TF_MEM_MAX];
  uint8_t s2[TF_MEM_MAX];
  uint8_t len;
} mem_cmp_entry;

static mem_cmp_entry g_mem_ring[TF_MEM_RING];
static size_t g_mem_head = 0;
static size_t g_mem_count = 0;

typedef struct {
  uint8_t bytes[TF_MEM_MAX];
  uint8_t len;
} autodict_entry;

static autodict_entry g_autodict[TF_AUTODICT_MAX];
static size_t g_autodict_len = 0;
static size_t g_autodict_head = 0;

static uint8_t g_vp_bits[TF_VP_BYTES];
static uint32_t g_vp_pending[256];
static size_t g_vp_pending_len = 0;
static bool g_vp_enabled = false;

/* Direct-mapped 4KB code-page cache to normalize PCs relative to module base (ASLR-independent). */
enum { TF_PC_CACHE_SIZE = 256 };
typedef struct {
  uintptr_t page;
  uintptr_t base;
} pc_base_cache_entry;
static pc_base_cache_entry g_pc_base_cache[TF_PC_CACHE_SIZE];

static uintptr_t vp_normalize_pc(uintptr_t pc) {
  uintptr_t page = pc >> 12;
  if (page == 0) return pc;
  size_t slot = (size_t)(page & (TF_PC_CACHE_SIZE - 1u));
  if (g_pc_base_cache[slot].page == page) {
    return pc - g_pc_base_cache[slot].base;
  }
  uintptr_t base = (uintptr_t)&vp_normalize_pc;
  Dl_info info;
  if (dladdr((void *)pc, &info) != 0 && info.dli_fbase != NULL) {
    base = (uintptr_t)info.dli_fbase;
  }
  g_pc_base_cache[slot].page = page;
  g_pc_base_cache[slot].base = base;
  return pc - base;
}

static void vp_mark_norm(uintptr_t rel_pc, uint32_t bucket) {
  if (!g_vp_enabled || g_vp_pending_len >= 256u) return;
  uint64_t h = ((uint64_t)rel_pc * UINT64_C(0x9e3779b97f4a7c15)) ^ ((uint64_t)bucket * UINT64_C(0xbf58476d1ce4e5b9));
  uint32_t idx = (uint32_t)((h >> 16) & ((TF_VP_BYTES * 8u) - 1u));
  uint8_t mask = (uint8_t)(1u << (idx & 7u));
  if (!(g_vp_bits[idx >> 3] & mask)) {
    g_vp_pending[g_vp_pending_len++] = idx;
  }
}

static void vp_mark(uintptr_t pc, uint32_t bucket) {
  if (!g_vp_enabled || g_vp_pending_len >= 256u) return;
  vp_mark_norm(vp_normalize_pc(pc), bucket);
}

static uint64_t vp_commit_pending(uint64_t *out_shared_gained) {
  uint64_t gained = 0;
  uint64_t shared = 0;
  for (size_t i = 0; i < g_vp_pending_len; ++i) {
    uint32_t idx = g_vp_pending[i];
    uint8_t mask = (uint8_t)(1u << (idx & 7u));
    uint8_t *slot = &g_vp_bits[idx >> 3];
    if (!(*slot & mask)) {
      *slot |= mask;
      ++gained;
      if (g_shared_vp) {
        uint8_t prev = __atomic_fetch_or(&g_shared_vp[idx >> 3], mask, __ATOMIC_RELAXED);
        if (!(prev & mask)) ++shared;
      } else {
        ++shared;
      }
    }
  }
  g_vp_pending_len = 0;
  if (out_shared_gained) *out_shared_gained = shared;
  return gained;
}

static bool bytes_equal(const uint8_t *a, const uint8_t *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

static size_t bounded_strlen(const char *s, size_t max_n) {
  size_t i = 0;
  while (i < max_n && s[i] != '\0') ++i;
  return i;
}

static void autodict_add(const uint8_t *bytes, size_t len) {
  if (len < 2 || len > TF_MEM_MAX) return;
  /* Skip all-zero or single-byte repeated buffers */
  bool varied = false;
  for (size_t i = 1; i < len; ++i) {
    if (bytes[i] != bytes[0]) {
      varied = true;
      break;
    }
  }
  if (!varied) return;
  for (size_t i = 0; i < g_autodict_len; ++i) {
    if (g_autodict[i].len == len && bytes_equal(g_autodict[i].bytes, bytes, len)) return;
  }
  size_t slot = (g_autodict_len < TF_AUTODICT_MAX) ? g_autodict_len++ : (g_autodict_head++ % TF_AUTODICT_MAX);
  for (size_t i = 0; i < len; ++i) g_autodict[slot].bytes[i] = bytes[i];
  g_autodict[slot].len = (uint8_t)len;
}

static inline bool is_main_thread_for_trace(void) {
  return !atomic_load_explicit(&g_main_thread_set, memory_order_acquire) ||
         pthread_equal(pthread_self(), g_main_thread) != 0;
}

static void record_mem_cmp(uintptr_t pc, const void *p1, const void *p2, size_t n) {
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || !is_main_thread_for_trace() ||
      !p1 || !p2 || n == 0) return;
  atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
  if (n > TF_MEM_MAX) n = TF_MEM_MAX;
  const uint8_t *b1 = (const uint8_t *)p1;
  const uint8_t *b2 = (const uint8_t *)p2;
  size_t common = 0;
  while (common < n && b1[common] == b2[common]) ++common;
  if (common < n) {
    vp_mark(pc, (uint32_t)common);

    mem_cmp_entry *e = &g_mem_ring[g_mem_head];
    for (size_t i = 0; i < n; ++i) {
      e->s1[i] = b1[i];
      e->s2[i] = b2[i];
    }
    e->len = (uint8_t)n;
    g_mem_head = (g_mem_head + 1u) % TF_MEM_RING;
    if (g_mem_count < TF_MEM_RING) ++g_mem_count;

    autodict_add(b1, n);
    autodict_add(b2, n);
  }
  g_trace_cmps = true;
}

/* Address-dependent comparisons must not influence either VP or mutation. */
enum {
  PTR_MAP_LIMIT = 4096,
  PTR_EXCL_LIMIT = 64,
  PTR_MAP_FALLBACK_PAD = 64 * 1024 * 1024,
  PTR_CACHE_SIZE = 512
};
static struct ptr_range { uint64_t start, end; } g_ptr_map[PTR_MAP_LIMIT];
static struct ptr_range g_ptr_tmp[PTR_MAP_LIMIT];
static struct ptr_range g_ptr_excl[PTR_EXCL_LIMIT];
static size_t g_ptr_count;
static size_t g_ptr_excl_count;
static uint64_t g_ptr_map_min, g_ptr_map_max;
static uint64_t g_ptr_guard_lo, g_ptr_guard_hi;
static uint64_t g_ptr_pos_cache[PTR_CACHE_SIZE];
static uint64_t g_ptr_neg_cache[PTR_CACHE_SIZE];
static uint64_t g_ptr_last_refill_execs;
static size_t g_ptr_page_size = 4096u;
static unsigned g_ptr_page_shift = 12u;
static uint64_t g_asan_shadow_lo, g_asan_shadow_hi;
static volatile uint64_t g_execs = 0;
static _Atomic bool g_in_target_alloc_track = false;

static void init_asan_shadow_bounds(void) {
  long pg = sysconf(_SC_PAGESIZE);
  if (pg > 0 && ((size_t)pg & ((size_t)pg - 1u)) == 0) {
    g_ptr_page_size = (size_t)pg;
    unsigned sh = 0;
    size_t t = g_ptr_page_size;
    while (t > 1u) { t >>= 1; ++sh; }
    g_ptr_page_shift = sh;
  }
  typedef void (*asan_shadow_fn)(size_t *, size_t *);
  void *sym = dlsym(RTLD_DEFAULT, "__asan_get_shadow_mapping");
  if (!sym) return;
  asan_shadow_fn fn;
  memcpy(&fn, &sym, sizeof fn);
  size_t scale = 0, offset = 0;
  fn(&scale, &offset);
  if (scale > 0 && scale < 32 && offset > 0) {
    g_asan_shadow_lo = (uint64_t)offset;
    uint64_t span = UINT64_C(1) << (48u - scale);
    g_asan_shadow_hi = (UINT64_MAX - g_asan_shadow_lo < span) ? UINT64_MAX : (g_asan_shadow_lo + span);
  }
}

#ifdef __linux__
static bool parse_maps_line(const char *line, uint64_t *out_start, uint64_t *out_end, char out_perms[4]) {
  const char *p = line;
  uint64_t start = 0, end = 0;
  size_t d1 = 0, d2 = 0;
  while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) {
    uint64_t nib = (*p <= '9') ? (uint64_t)(*p - '0')
                 : (*p <= 'F') ? (uint64_t)(*p - 'A' + 10)
                               : (uint64_t)(*p - 'a' + 10);
    start = (start << 4) | nib;
    ++p;
    ++d1;
  }
  if (d1 == 0 || *p != '-') return false;
  ++p;
  while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) {
    uint64_t nib = (*p <= '9') ? (uint64_t)(*p - '0')
                 : (*p <= 'F') ? (uint64_t)(*p - 'A' + 10)
                               : (uint64_t)(*p - 'a' + 10);
    end = (end << 4) | nib;
    ++p;
    ++d2;
  }
  if (d2 == 0 || *p != ' ') return false;
  ++p;
  for (int i = 0; i < 4; ++i) {
    if (!p[i] || p[i] == ' ' || p[i] == '\n') return false;
    out_perms[i] = p[i];
  }
  *out_start = start;
  *out_end = end;
  return true;
}
#endif

/* Both OS iterators return ranges in ascending address order. */
static void append_ptr_range_to(struct ptr_range *arr, size_t *cnt, uint64_t start, uint64_t end) {
  if (start >= end) return;
  if (*cnt) {
    struct ptr_range *last = &arr[*cnt - 1];
    if (start <= last->end) {
      if (end > last->end) last->end = end;
      return;
    }
  }
  if (*cnt < PTR_MAP_LIMIT) {
    arr[(*cnt)++] = (struct ptr_range){start, end};
  }
}

static bool ptr_map_contains(uint64_t v) {
  if (!g_ptr_count || v < g_ptr_map_min || v >= g_ptr_map_max) return false;
  size_t lo = 0, hi = g_ptr_count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (v < g_ptr_map[mid].start) hi = mid;
    else if (v >= g_ptr_map[mid].end) lo = mid + 1;
    else return true;
  }
  return false;
}

static void append_ptr_excl(struct ptr_range *arr, size_t *cnt, uint64_t start, uint64_t end) {
  if (start >= end) return;
  if (*cnt) {
    struct ptr_range *last = &arr[*cnt - 1];
    if (start <= last->end) {
      if (end > last->end) last->end = end;
      return;
    }
  }
  if (*cnt < PTR_EXCL_LIMIT) {
    arr[(*cnt)++] = (struct ptr_range){start, end};
  }
}

static bool ptr_excl_contains(uint64_t v) {
  for (size_t i = 0; i < g_ptr_excl_count; ++i) {
    if (v >= g_ptr_excl[i].start && v < g_ptr_excl[i].end) return true;
  }
  return false;
}

static void init_ptr_map_ranges(void) {
  int saved_errno = errno;
  size_t tmp_count = 0;
  struct ptr_range excl_tmp[PTR_EXCL_LIMIT];
  size_t excl_count = 0;
#ifdef __linux__
  int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    char buf[4096];
    char line[512];
    size_t line_len = 0;
    bool discard_line = false;
    bool read_err = false;
    for (;;) {
      ssize_t n = read(fd, buf, sizeof buf);
      if (n < 0) {
        if (errno == EINTR) continue;
        read_err = true;
        break;
      }
      if (n == 0) break;
      for (ssize_t i = 0; i < n; ++i) {
        char ch = buf[i];
        if (ch == '\n') {
          if (!discard_line && line_len > 0) {
            line[line_len] = '\0';
            uint64_t start = 0, end = 0;
            char perms[4];
            if (parse_maps_line(line, &start, &end, perms) && start < (UINT64_C(1) << 57)) {
              bool is_none = (perms[0] == '-' && perms[1] == '-' && perms[2] == '-');
              bool is_shadow = (g_asan_shadow_lo && start >= g_asan_shadow_lo && end <= g_asan_shadow_hi &&
                                (end - start) >= (UINT64_C(64) << 20));
              if (is_shadow) {
                append_ptr_excl(excl_tmp, &excl_count, start, end);
              } else if (!is_none) {
                append_ptr_range_to(g_ptr_tmp, &tmp_count, start, end);
              }
            }
          }
          line_len = 0;
          discard_line = false;
        } else if (!discard_line) {
          if (line_len + 1u < sizeof line) {
            line[line_len++] = ch;
          } else {
            /* Long pathname tail is irrelevant to the first two fields; keep prefix. */
            discard_line = false;
          }
        }
      }
    }
    if (!read_err && line_len > 0) {
      line[line_len] = '\0';
      uint64_t start = 0, end = 0;
      char perms[4];
      if (parse_maps_line(line, &start, &end, perms) && start < (UINT64_C(1) << 57)) {
        bool is_none = (perms[0] == '-' && perms[1] == '-' && perms[2] == '-');
        bool is_shadow = (g_asan_shadow_lo && start >= g_asan_shadow_lo && end <= g_asan_shadow_hi &&
                          (end - start) >= (UINT64_C(64) << 20));
        if (is_shadow) {
          append_ptr_excl(excl_tmp, &excl_count, start, end);
        } else if (!is_none) {
          append_ptr_range_to(g_ptr_tmp, &tmp_count, start, end);
        }
      }
    }
    if (read_err) tmp_count = 0;
    close(fd);
  }
#elif defined(__APPLE__)
  mach_vm_address_t addr = 0;
  for (;;) {
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t rc = mach_vm_region(mach_task_self(), &addr, &size,
        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
    if (MACH_PORT_VALID(object)) mach_port_deallocate(mach_task_self(), object);
    if (rc == KERN_INVALID_ADDRESS) break;
    if (rc != KERN_SUCCESS || !size || size > UINT64_MAX - addr) {
      tmp_count = 0;
      break;
    }
    bool is_shadow = (g_asan_shadow_lo && addr >= g_asan_shadow_lo && (addr + size) <= g_asan_shadow_hi &&
                      size >= (UINT64_C(64) << 20));
    if (is_shadow) {
      append_ptr_excl(excl_tmp, &excl_count, addr, addr + size);
    } else if (info.protection != VM_PROT_NONE && addr >= UINT64_C(0x10000)) {
      append_ptr_range_to(g_ptr_tmp, &tmp_count, addr, addr + size);
    }
    addr += size;
  }
#endif
  if (!tmp_count && !g_ptr_count) {
    uint64_t points[2] = {(uintptr_t)&tmp_count, (uintptr_t)&init_ptr_map_ranges};
    if (points[1] < points[0]) {
      uint64_t tmp = points[0];
      points[0] = points[1];
      points[1] = tmp;
    }
    for (size_t i = 0; i < 2; ++i) {
      uint64_t v = points[i];
      append_ptr_range_to(g_ptr_tmp, &tmp_count,
                          v > PTR_MAP_FALLBACK_PAD ? v - PTR_MAP_FALLBACK_PAD : 0,
                          v > UINT64_MAX - PTR_MAP_FALLBACK_PAD ? UINT64_MAX : v + PTR_MAP_FALLBACK_PAD);
    }
  }
  if (tmp_count > 0) {
    memcpy(g_ptr_map, g_ptr_tmp, tmp_count * sizeof g_ptr_map[0]);
    g_ptr_count = tmp_count;
    g_ptr_map_min = g_ptr_map[0].start;
    g_ptr_map_max = g_ptr_map[g_ptr_count - 1].end;
    if (excl_count > 0) {
      memcpy(g_ptr_excl, excl_tmp, excl_count * sizeof g_ptr_excl[0]);
    }
    g_ptr_excl_count = excl_count;
    /* Clear dynamic caches on explicit map refresh (e.g. guard buffer resize). */
    memset(g_ptr_pos_cache, 0, sizeof g_ptr_pos_cache);
    memset(g_ptr_neg_cache, 0, sizeof g_ptr_neg_cache);
  }
  errno = saved_errno;
}

static bool probe_mapped_page_o1(uint64_t v) {
  if (v > (uint64_t)UINTPTR_MAX) return false;
  int saved_errno = errno;
  bool prev_trace = g_trace_cmps;
  g_trace_cmps = false;
  bool mapped = false;
#ifdef __linux__
  unsigned char vec = 0;
  uintptr_t page = (uintptr_t)(v & ~(uint64_t)(g_ptr_page_size - 1u));
  if (mincore((void *)page, g_ptr_page_size, &vec) == 0) {
    /* Distinguish readable mapped pages from PROT_NONE reservations without risking SIGSEGV. */
    uint8_t byte_tmp = 0;
    struct iovec liov = {&byte_tmp, 1u};
    struct iovec riov = {(void *)page, 1u};
    ssize_t nr = process_vm_readv(getpid(), &liov, 1u, &riov, 1u, 0u);
    if (nr == 1) {
      mapped = true;
    } else if (errno != EFAULT) {
      /* Fallback if process_vm_readv is blocked by seccomp/yama (EPERM/ENOSYS). */
      mapped = true;
    }
  }
#elif defined(__APPLE__)
  mach_vm_address_t q = (mach_vm_address_t)v;
  mach_vm_size_t sz = 0;
  vm_region_basic_info_data_64_t info;
  mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
  mach_port_t obj = MACH_PORT_NULL;
  kern_return_t rc = mach_vm_region(mach_task_self(), &q, &sz,
      VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj);
  if (MACH_PORT_VALID(obj)) mach_port_deallocate(mach_task_self(), obj);
  if (rc == KERN_SUCCESS && q <= (mach_vm_address_t)v && info.protection != VM_PROT_NONE) {
    mapped = true;
  }
#else
  (void)v;
#endif
  g_trace_cmps = prev_trace;
  errno = saved_errno;
  return mapped;
}

static bool is_likely_mapped_pointer(uint64_t v) {
  if (v < UINT64_C(0x10000) || v >= (UINT64_C(1) << 57)) return false;
  if (g_ptr_guard_lo && v >= g_ptr_guard_lo && v < g_ptr_guard_hi) return true;
  if (ptr_map_contains(v)) return true;
  if (ptr_excl_contains(v)) return false;
  /* Periodically expire OS-page-granular dynamic caches based on deterministic exec count. */
  if (g_execs >= g_ptr_last_refill_execs + 256u) {
    uint64_t ticks = (g_execs - g_ptr_last_refill_execs) / 256u;
    g_ptr_last_refill_execs += ticks * 256u;
    memset(g_ptr_pos_cache, 0, sizeof g_ptr_pos_cache);
    memset(g_ptr_neg_cache, 0, sizeof g_ptr_neg_cache);
  }
  uint64_t pg_key = v >> g_ptr_page_shift;
  size_t slot = (size_t)(((pg_key * UINT64_C(0x9e3779b97f4a7c15)) >> 55) & (PTR_CACHE_SIZE - 1u));
  if (g_ptr_pos_cache[slot] == pg_key) return true;
  if (g_ptr_neg_cache[slot] == pg_key) return false;
  if (probe_mapped_page_o1(v)) {
    g_ptr_pos_cache[slot] = pg_key;
    return true;
  }
  g_ptr_neg_cache[slot] = pg_key;
  return false;
}

/* Single-threaded fuzz target assumption: CmpTrace ring is updated without locks. */
static void record_cmp_ex(uintptr_t pc, uint64_t a, uint64_t b, uint8_t width, bool b_is_const) {
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || a == b) return;
  if (atomic_load_explicit(&g_main_thread_set, memory_order_acquire) &&
      !pthread_equal(pthread_self(), g_main_thread)) {
    return;
  }
  if (width == 8) {
    if (b_is_const) {
      if (is_likely_mapped_pointer(a)) return;
    } else {
      if (is_likely_mapped_pointer(a) || is_likely_mapped_pointer(b)) return;
    }
  }
  if (g_vp_enabled) {
    atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
    uint64_t diff = a ^ b;
    uint32_t match_bits = (uint32_t)(64 - __builtin_popcountll(diff));
    vp_mark(pc, match_bits);
    atomic_store_explicit(&g_trace_cmps, true, memory_order_relaxed);
  }
  g_cmp_ring[g_cmp_head].a = a;
  g_cmp_ring[g_cmp_head].b = b;
  g_cmp_ring[g_cmp_head].width = width;
  g_cmp_head = (g_cmp_head + 1u) % TF_CMP_RING;
  if (g_cmp_count < TF_CMP_RING) ++g_cmp_count;
}

static void record_cmp(uintptr_t pc, uint64_t a, uint64_t b, uint8_t width) {
  record_cmp_ex(pc, a, b, width, false);
}

typedef struct {
  uintptr_t lo;
  uintptr_t hi;
} cov_span;

static cov_span g_pending_spans[TF_MAX_REGIONS];
static size_t g_regions_overflow_count = 0;

/*
 * SanitizerCoverage contract: [start, stop) is a valid contiguous counter range within one
 * live object (executable or loaded DSO that remains mapped during fuzzing).
 * Existing regions never move so local g_global_cov/g_edge_freq offsets remain stable across
 * late registrations (e.g. dlopen). Note: in -fork mode, g_shared_cov is sized before fork(),
 * so regions registered after fork() are tracked locally per worker.
 */
void __sanitizer_cov_8bit_counters_init(uint8_t *start, uint8_t *stop) {
  uintptr_t base = (uintptr_t)start;
  uintptr_t end = (uintptr_t)stop;
  if (!start || !stop || end <= base) return;

  /* Fast path: exact duplicate or fully covered by an existing region (common across multi-TU links). */
  for (size_t r = 0; r < g_num_regions; ++r) {
    uintptr_t rs = (uintptr_t)g_regions[r].start;
    uintptr_t re = rs + g_regions[r].len;
    if (base >= rs && end <= re) return;
  }

  /* Subtract all existing regions so g_regions stays pairwise disjoint and existing offsets never move. */
  size_t n = 1;
  bool overflow = false;
  g_pending_spans[0].lo = base;
  g_pending_spans[0].hi = end;

  for (size_t r = 0; r < g_num_regions && n > 0; ++r) {
    uintptr_t rs = (uintptr_t)g_regions[r].start;
    uintptr_t re = rs + g_regions[r].len;
    size_t j = 0;
    while (j < n) {
      uintptr_t ps = g_pending_spans[j].lo;
      uintptr_t pe = g_pending_spans[j].hi;
      if (pe <= rs || ps >= re) {
        ++j;
      } else if (ps >= rs && pe <= re) {
        g_pending_spans[j] = g_pending_spans[--n];
      } else if (ps < rs && pe <= re) {
        g_pending_spans[j].hi = rs;
        ++j;
      } else if (ps >= rs && pe > re) {
        g_pending_spans[j].lo = re;
        ++j;
      } else {
        /* ps < rs && pe > re: split into [ps, rs) and [re, pe). */
        g_pending_spans[j].hi = rs;
        if (n < TF_MAX_REGIONS) {
          g_pending_spans[n].lo = re;
          g_pending_spans[n].hi = pe;
          ++n;
        } else {
          overflow = true;
        }
        ++j;
      }
    }
  }

  if (n == 0) return;

  /* All-or-nothing capacity check: never partially register fragments and silently drop the rest. */
  size_t needed = 0;
  for (size_t j = 0; j < n; ++j) {
    if (g_pending_spans[j].hi > g_pending_spans[j].lo) ++needed;
  }
  if (overflow || needed > TF_MAX_REGIONS - g_num_regions) {
    if (g_regions_overflow_count == 0) {
      static const char msg[] =
          "WARNING: libtf_fuzzer: counter region table full (TF_MAX_REGIONS); ignoring additional regions\n";
      ssize_t ign = write(STDERR_FILENO, msg, sizeof(msg) - 1u);
      (void)ign;
    }
    ++g_regions_overflow_count;
    return;
  }

  for (size_t j = 0; j < n; ++j) {
    size_t len = (size_t)(g_pending_spans[j].hi - g_pending_spans[j].lo);
    if (len == 0) continue;
    g_regions[g_num_regions].start = start + (size_t)(g_pending_spans[j].lo - base);
    g_regions[g_num_regions].len = len;
    ++g_num_regions;
    g_total_counters += len;
  }
}

void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end) {
  (void)pcs_beg;
  (void)pcs_end;
}

void __sanitizer_cov_trace_cmp1(uint8_t Arg1, uint8_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg1, Arg2, 1);
}
void __sanitizer_cov_trace_cmp2(uint16_t Arg1, uint16_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg1, Arg2, 2);
}
void __sanitizer_cov_trace_cmp4(uint32_t Arg1, uint32_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg1, Arg2, 4);
}
void __sanitizer_cov_trace_cmp8(uint64_t Arg1, uint64_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg1, Arg2, 8);
}
/* LLVM SanitizerCoverage calls trace_const_cmp(ConstArg, VariableArg), so swap to (var, const). */
void __sanitizer_cov_trace_const_cmp1(uint8_t Arg1, uint8_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg2, Arg1, 1);
}
void __sanitizer_cov_trace_const_cmp2(uint16_t Arg1, uint16_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg2, Arg1, 2);
}
void __sanitizer_cov_trace_const_cmp4(uint32_t Arg1, uint32_t Arg2) {
  record_cmp((uintptr_t)__builtin_return_address(0), Arg2, Arg1, 4);
}
void __sanitizer_cov_trace_const_cmp8(uint64_t Arg1, uint64_t Arg2) {
  record_cmp_ex((uintptr_t)__builtin_return_address(0), Arg2, Arg1, 8, true);
}

void __sanitizer_cov_trace_switch(uint64_t Val, uint64_t *Cases) {
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || !Cases) return;
  if (atomic_load_explicit(&g_main_thread_set, memory_order_acquire) &&
      !pthread_equal(pthread_self(), g_main_thread)) {
    return;
  }
  uint64_t n = Cases[0];
  uint64_t bits = Cases[1];
  uint8_t w = (bits <= 8) ? 1 : (bits <= 16) ? 2 : (bits <= 32) ? 4 : 8;
  if (w == 8 && is_likely_mapped_pointer(Val)) return;
  atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
  uintptr_t pc = (uintptr_t)__builtin_return_address(0);
  uintptr_t rel_pc = g_vp_enabled ? vp_normalize_pc(pc) : 0;
  uint64_t limit = n < 16 ? n : 16;
  for (uint64_t i = 0; i < limit; ++i) {
    uint64_t c = Cases[2 + i];
    if (Val == c) continue;
    if (g_vp_enabled) {
      uint64_t diff = Val ^ c;
      uint32_t match_bits = (uint32_t)(64 - __builtin_popcountll(diff));
      vp_mark_norm(rel_pc + (uintptr_t)i, match_bits);
    }
    g_cmp_ring[g_cmp_head].a = Val;
    g_cmp_ring[g_cmp_head].b = c;
    g_cmp_ring[g_cmp_head].width = w;
    g_cmp_head = (g_cmp_head + 1u) % TF_CMP_RING;
    if (g_cmp_count < TF_CMP_RING) ++g_cmp_count;
  }
  g_trace_cmps = true;
}

void __sanitizer_cov_trace_div4(uint32_t Val) {
  record_cmp((uintptr_t)__builtin_return_address(0), Val, 0, 4);
}
void __sanitizer_cov_trace_div8(uint64_t Val) {
  record_cmp((uintptr_t)__builtin_return_address(0), Val, 0, 8);
}
void __sanitizer_cov_trace_gep(uintptr_t Idx) { (void)Idx; }
void __sanitizer_cov_trace_pc_indir(uintptr_t Callee) { (void)Callee; }

void __sanitizer_weak_hook_memcmp(void *caller_pc, const void *s1, const void *s2, size_t n, int result) {
  if (result != 0) record_mem_cmp((uintptr_t)caller_pc, s1, s2, n);
}

void __sanitizer_weak_hook_strncmp(void *caller_pc, const char *s1, const char *s2, size_t n, int result) {
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || !is_main_thread_for_trace() ||
      result == 0 || !s1 || !s2 || n == 0) return;
  atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
  /* Never read past the first mismatching byte or NUL terminator of either operand. */
  size_t lim = n < TF_MEM_MAX ? n : TF_MEM_MAX;
  size_t common = 0;
  while (common < lim && s1[common] != '\0' && s2[common] != '\0' && s1[common] == s2[common]) {
    ++common;
  }
  vp_mark((uintptr_t)caller_pc, (uint32_t)common);
  size_t safe_len = common;
  if (safe_len < lim && s1[safe_len] != '\0' && s2[safe_len] != '\0') ++safe_len;
  if (safe_len > 0) {
    mem_cmp_entry *e = &g_mem_ring[g_mem_head];
    for (size_t i = 0; i < safe_len; ++i) {
      e->s1[i] = (uint8_t)s1[i];
      e->s2[i] = (uint8_t)s2[i];
    }
    e->len = (uint8_t)safe_len;
    g_mem_head = (g_mem_head + 1u) % TF_MEM_RING;
    if (g_mem_count < TF_MEM_RING) ++g_mem_count;
    autodict_add((const uint8_t *)s1, safe_len);
    autodict_add((const uint8_t *)s2, safe_len);
  }
  g_trace_cmps = true;
}

void __sanitizer_weak_hook_strcmp(void *caller_pc, const char *s1, const char *s2, int result) {
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || !is_main_thread_for_trace() ||
      result == 0 || !s1 || !s2) return;
  atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
  /* Each operand is NUL-terminated; measure each independently to avoid OOB reads past shorter NUL. */
  size_t l1 = bounded_strlen(s1, TF_MEM_MAX);
  size_t l2 = bounded_strlen(s2, TF_MEM_MAX);
  size_t min_len = l1 < l2 ? l1 : l2;
  size_t common = 0;
  while (common < min_len && s1[common] == s2[common]) ++common;
  vp_mark((uintptr_t)caller_pc, (uint32_t)common);
  if (min_len > 0) {
    mem_cmp_entry *e = &g_mem_ring[g_mem_head];
    for (size_t i = 0; i < min_len; ++i) {
      e->s1[i] = (uint8_t)s1[i];
      e->s2[i] = (uint8_t)s2[i];
    }
    e->len = (uint8_t)min_len;
    g_mem_head = (g_mem_head + 1u) % TF_MEM_RING;
    if (g_mem_count < TF_MEM_RING) ++g_mem_count;
  }
  if (l1 >= 2) autodict_add((const uint8_t *)s1, l1);
  if (l2 >= 2) autodict_add((const uint8_t *)s2, l2);
  g_trace_cmps = true;
}

void __sanitizer_weak_hook_strstr(void *caller_pc, const char *s1, const char *s2, char *result) {
  (void)s1;
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || !is_main_thread_for_trace() ||
      result || !s2) return;
  atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
  size_t l2 = bounded_strlen(s2, TF_MEM_MAX);
  if (l2 >= 2) {
    autodict_add((const uint8_t *)s2, l2);
    vp_mark((uintptr_t)caller_pc, 0);
  }
  g_trace_cmps = true;
}

void __sanitizer_weak_hook_memmem(void *caller_pc, const void *s1, size_t len1, const void *s2, size_t len2,
                                  void *result) {
  (void)s1;
  (void)len1;
  if (!atomic_load_explicit(&g_trace_cmps, memory_order_relaxed) || !is_main_thread_for_trace() ||
      result || !s2 || len2 < 2) return;
  atomic_store_explicit(&g_trace_cmps, false, memory_order_relaxed);
  autodict_add((const uint8_t *)s2, len2 > TF_MEM_MAX ? TF_MEM_MAX : len2);
  vp_mark((uintptr_t)caller_pc, 0);
  g_trace_cmps = true;
}

static inline uint8_t bucket_bit(uint8_t count) { return tf_cov_bucket_bit(count); }

static bool ensure_global_cov(void) {
  if (g_total_counters <= g_global_cov_cap) return true;
  uint8_t *grown = realloc(g_global_cov, g_total_counters);
  if (!grown) return false;
  memset(grown + g_global_cov_cap, 0, g_total_counters - g_global_cov_cap);
  g_global_cov = grown;
  uint16_t *freq_grown = realloc(g_edge_freq, g_total_counters * sizeof *freq_grown);
  if (!freq_grown) return false;
  memset(freq_grown + g_global_cov_cap, 0, (g_total_counters - g_global_cov_cap) * sizeof *freq_grown);
  g_edge_freq = freq_grown;
  g_global_cov_cap = g_total_counters;
  return true;
}

static inline uint64_t scan_block_count(const uint8_t *c, size_t n, size_t gbase) {
  uint64_t gained = 0;
  for (size_t k = 0; k < n; ++k) {
    uint8_t v = c[k];
    if (v) {
      uint8_t bit = bucket_bit(v);
      if (!(g_global_cov[gbase + k] & bit)) ++gained;
    }
  }
  return gained;
}

static inline void scan_block_merge(uint8_t *c, size_t n, size_t gbase, uint64_t *gained,
                                    uint64_t *shared_gained, uint64_t *rarity) {
  for (size_t k = 0; k < n; ++k) {
    uint8_t v = c[k];
    if (v) {
      size_t gidx = gbase + k;
      uint8_t bit = bucket_bit(v);
      if (!(g_global_cov[gidx] & bit)) {
        if (g_global_cov[gidx] == 0) ++g_total_edges;
        g_global_cov[gidx] |= bit;
        ++(*gained);
        bool is_shared_new = true;
        if (g_shared_cov && gidx < g_shared_cov_len) {
          uint8_t prev = __atomic_fetch_or(&g_shared_cov[gidx], bit, __ATOMIC_RELAXED);
          if (prev & bit) is_shared_new = false;
        }
        if (is_shared_new) ++(*shared_gained);
      }
      if (g_edge_freq[gidx] < UINT16_MAX) ++g_edge_freq[gidx];
      if (g_edge_freq[gidx] <= 16u) {
        *rarity += 32u / (uint64_t)g_edge_freq[gidx];
        if (g_last_rare_count < TF_SEED_RARE_MAX) g_last_rare_edges[g_last_rare_count++] = (uint32_t)gidx;
      }
    }
  }
}

/* Zero-on-Scan counter clear: avoids dirtying untouched zero pages and write bandwidth on large binaries. */
static void clear_counters(void) {
  for (size_t r = 0; r < g_num_regions; ++r) {
    uint8_t *c = g_regions[r].start;
    size_t len = g_regions[r].len;
    size_t i = 0;
#if defined(TF_SIMD_NEON) || defined(TF_SIMD_AVX2)
    while (i + 256u <= len) {
      uint32_t mask = tf_cov_nonzero_mask_256(c + i);
      if (__builtin_expect(mask != 0u, 0)) {
        if (mask & 1u) tf_cov_clear_block64(c + i);
        if (mask & 2u) tf_cov_clear_block64(c + i + 64u);
        if (mask & 4u) tf_cov_clear_block64(c + i + 128u);
        if (mask & 8u) tf_cov_clear_block64(c + i + 192u);
      }
      i += 256u;
    }
    while (i + 64u <= len) {
      if (__builtin_expect(tf_cov_has_nonzero_64(c + i) != 0u, 0)) {
        tf_cov_clear_block64(c + i);
      }
      i += 64u;
    }
#endif
    while (i + 8u <= len) {
      uint64_t w;
      memcpy(&w, c + i, 8u);
      if (w != 0) {
        uint64_t zero = 0;
        memcpy(c + i, &zero, 8u);
      }
      i += 8u;
    }
    for (; i < len; ++i) {
      if (c[i]) c[i] = 0;
    }
  }
}

/* SIMD (NEON/AVX2 256B+64B) + 64-bit SWAR coverage check without mutating global_cov or clearing counters. */
static uint64_t count_new_coverage(void) {
  if (!ensure_global_cov()) return 0;
  uint64_t gained = 0;
  size_t offset = 0;
  for (size_t r = 0; r < g_num_regions; ++r) {
    const uint8_t *c = g_regions[r].start;
    size_t len = g_regions[r].len;
    size_t i = 0;
#if defined(TF_SIMD_NEON) || defined(TF_SIMD_AVX2)
    while (i + 256u <= len) {
      uint32_t mask = tf_cov_nonzero_mask_256(c + i);
      if (__builtin_expect(mask != 0u, 0)) {
        if (mask & 1u) gained += scan_block_count(c + i, 64u, offset + i);
        if (mask & 2u) gained += scan_block_count(c + i + 64u, 64u, offset + i + 64u);
        if (mask & 4u) gained += scan_block_count(c + i + 128u, 64u, offset + i + 128u);
        if (mask & 8u) gained += scan_block_count(c + i + 192u, 64u, offset + i + 192u);
      }
      i += 256u;
    }
    while (i + 64u <= len) {
      if (__builtin_expect(tf_cov_has_nonzero_64(c + i) != 0u, 0)) {
        gained += scan_block_count(c + i, 64u, offset + i);
      }
      i += 64u;
    }
#endif
    while (i + 8u <= len) {
      uint64_t w;
      memcpy(&w, c + i, 8u);
      if (w != 0) gained += scan_block_count(c + i, 8u, offset + i);
      i += 8u;
    }
    if (i < len) gained += scan_block_count(c + i, len - i, offset + i);
    offset += len;
  }
  return gained;
}

/* SIMD (NEON/AVX2 256B+64B) + 64-bit SWAR Zero-on-Scan: merges coverage, tracks rare edge frequency, clears in 1 pass. */
static uint64_t merge_coverage(void) {
  if (!ensure_global_cov()) return 0;
  uint64_t shared_gained = 0;
  uint64_t gained = vp_commit_pending(&shared_gained);
  uint64_t rarity = 1;
  g_last_rare_count = 0;
  size_t offset = 0;
  for (size_t r = 0; r < g_num_regions; ++r) {
    uint8_t *c = g_regions[r].start;
    size_t len = g_regions[r].len;
    size_t i = 0;
#if defined(TF_SIMD_NEON) || defined(TF_SIMD_AVX2)
    while (i + 256u <= len) {
      uint32_t mask = tf_cov_nonzero_mask_256(c + i);
      if (__builtin_expect(mask != 0u, 0)) {
        if (mask & 1u) {
          scan_block_merge(c + i, 64u, offset + i, &gained, &shared_gained, &rarity);
          tf_cov_clear_block64(c + i);
        }
        if (mask & 2u) {
          scan_block_merge(c + i + 64u, 64u, offset + i + 64u, &gained, &shared_gained, &rarity);
          tf_cov_clear_block64(c + i + 64u);
        }
        if (mask & 4u) {
          scan_block_merge(c + i + 128u, 64u, offset + i + 128u, &gained, &shared_gained, &rarity);
          tf_cov_clear_block64(c + i + 128u);
        }
        if (mask & 8u) {
          scan_block_merge(c + i + 192u, 64u, offset + i + 192u, &gained, &shared_gained, &rarity);
          tf_cov_clear_block64(c + i + 192u);
        }
      }
      i += 256u;
    }
    while (i + 64u <= len) {
      if (__builtin_expect(tf_cov_has_nonzero_64(c + i) != 0u, 0)) {
        scan_block_merge(c + i, 64u, offset + i, &gained, &shared_gained, &rarity);
        tf_cov_clear_block64(c + i);
      }
      i += 64u;
    }
#endif
    while (i + 8u <= len) {
      uint64_t w;
      memcpy(&w, c + i, 8u);
      if (w != 0) {
        uint64_t zero = 0;
        scan_block_merge(c + i, 8u, offset + i, &gained, &shared_gained, &rarity);
        memcpy(c + i, &zero, 8u);
      }
      i += 8u;
    }
    for (; i < len; ++i) {
      if (c[i]) {
        scan_block_merge(c + i, 1u, offset + i, &gained, &shared_gained, &rarity);
        c[i] = 0;
      }
    }
    offset += len;
  }
  g_total_features += shared_gained;
  g_last_shared_gained = shared_gained;
  if (g_merge_cov_mode) {
    g_last_rarity_score = rarity + shared_gained * 8u;
    return shared_gained;
  }
  g_last_rarity_score = rarity + gained * 8u;
  return gained;
}

/* ---------- Configuration & global runtime state (signal-accessible) ---------- */

typedef struct {
  int64_t runs;
  uint64_t max_total_time;
  size_t max_len;
  bool max_len_set;
  uint64_t seed;
  unsigned timeout_sec;
  unsigned reload_sec;
  uint64_t rss_limit_mb;
  uint64_t malloc_limit_mb;
  bool malloc_limit_mb_set;
  bool seed_set;
  bool print_final_stats;
  bool only_ascii;
  bool use_value_profile;
  bool use_value_profile_set;
  bool strict_flags;
  bool create_missing_dirs;
  bool detect_leaks;
  bool merge;
  bool minimize_crash;
  bool cleanse_crash;
  bool ignore_crashes;
  unsigned fork_workers;
  bool show_help;
  bool show_version;
  bool artifact_prefix_set;
  const char *artifact_prefix;
  const char *exact_artifact_path;
  const char *dict_path;
  const char *summary_path;
  const char **positionals;
  size_t num_positionals;
} fuzzer_config;

static fuzzer_config g_cfg;

typedef struct {
  uint8_t *data;
  size_t size;
  uint64_t hash64;
  uint64_t weight;
  uint64_t exec_count;
  uint32_t rare_edges[TF_SEED_RARE_MAX];
  uint32_t cached_rarity;
  uint32_t slow_penalty;
  uint8_t num_rare_edges;
} corpus_entry;

static corpus_entry *g_corpus = NULL;
static size_t g_corpus_len = 0;
static size_t g_corpus_cap = 0;

typedef struct {
  uint8_t bytes[TF_DICT_ENTRY_MAX];
  size_t len;
} dict_entry;

static dict_entry *g_dict = NULL;
static size_t g_dict_len = 0;
static size_t g_dict_cap = 0;

/* Dynamically resolved sanitizer runtime hooks (dlsym works on both Linux and macOS non-ASan builds). */
typedef int (*lsan_check_fn)(void);
typedef void (*lsan_void_fn)(void);
typedef void (*sanitizer_stack_fn)(void);
typedef void (*msan_unpoison_fn)(const volatile void *, size_t);
typedef int (*sanitizer_install_hooks_fn)(void (*)(const volatile void *, size_t),
                                          void (*)(const volatile void *));

static lsan_check_fn g_lsan_check = NULL;
static lsan_void_fn g_lsan_disable = NULL;
static sanitizer_stack_fn g_sanitizer_print_stack_trace = NULL;
static msan_unpoison_fn g_msan_unpoison = NULL;
static bool g_lsan_hooks_installed = false;
static _Atomic uint64_t g_target_allocs = 0;
static _Atomic uint64_t g_target_frees = 0;

static pthread_t g_watchdog_tid;
static _Atomic bool g_watchdog_ready = false;
static _Atomic int g_in_user_call = 0;
static void handle_malloc_oom_safe(size_t alloc_size);

static void tf_malloc_hook(const volatile void *ptr, size_t size) {
  (void)ptr;
  if (atomic_load_explicit(&g_watchdog_ready, memory_order_acquire) &&
      pthread_equal(pthread_self(), g_watchdog_tid)) {
    return;
  }
  if (g_cfg.malloc_limit_mb > 0 && atomic_load_explicit(&g_in_user_call, memory_order_acquire) != 0) {
    uint64_t limit_bytes = g_cfg.malloc_limit_mb * UINT64_C(1048576);
    if ((uint64_t)size > limit_bytes) {
      handle_malloc_oom_safe(size);
    }
  }
  if (!atomic_load_explicit(&g_in_target_alloc_track, memory_order_relaxed)) return;
  atomic_fetch_add_explicit(&g_target_allocs, 1u, memory_order_relaxed);
}

static void tf_free_hook(const volatile void *ptr) {
  if (!ptr || !atomic_load_explicit(&g_in_target_alloc_track, memory_order_relaxed)) return;
  if (atomic_load_explicit(&g_watchdog_ready, memory_order_acquire) &&
      pthread_equal(pthread_self(), g_watchdog_tid)) {
    return;
  }
  atomic_fetch_add_explicit(&g_target_frees, 1u, memory_order_relaxed);
}

static bool g_summary_created_by_self = false;
static bool g_suppress_stack_trace = false;
static dev_t g_summary_dev = 0;
static ino_t g_summary_ino = 0;
static bool g_summary_last_was_ok = false;
static bool g_shared_stats_flushed = false;
static uint32_t g_lsan_checks_done = 0;
static uint32_t g_lsan_backoff_stride = 2;
static uint32_t g_lsan_backoff_skip = 0;
enum {
  TF_LSAN_MAX_PER_INPUT_CHECKS = 32,
  TF_LSAN_BACKOFF_MAX = 16,
  TF_LSAN_CAND_MAX = 16,
  TF_LSAN_CAND_BYTES = 65536
};
typedef struct {
  uint8_t *data;
  size_t len;
  bool from_seed;
} lsan_cand;
static lsan_cand g_lsan_cands[TF_LSAN_CAND_MAX];
static size_t g_lsan_cand_count = 0;
static size_t g_lsan_skipped_since_clean = 0;
static size_t g_lsan_dropped_since_clean = 0;
static lsan_cand g_lsan_fallback_cands[TF_LSAN_CAND_MAX];
static size_t g_lsan_fallback_count = 0;
static size_t g_lsan_fallback_dropped = 0;
static const char *g_orig_argv0 = NULL;

static void clear_lsan_candidates(void) {
  for (size_t i = 0; i < g_lsan_cand_count; ++i) {
    free(g_lsan_cands[i].data);
    g_lsan_cands[i].data = NULL;
    g_lsan_cands[i].len = 0;
    g_lsan_cands[i].from_seed = false;
  }
  g_lsan_cand_count = 0;
  g_lsan_skipped_since_clean = 0;
  g_lsan_dropped_since_clean = 0;
}

static void clear_lsan_fallback_candidates(void) {
  for (size_t i = 0; i < g_lsan_fallback_count; ++i) {
    free(g_lsan_fallback_cands[i].data);
    g_lsan_fallback_cands[i].data = NULL;
    g_lsan_fallback_cands[i].len = 0;
    g_lsan_fallback_cands[i].from_seed = false;
  }
  g_lsan_fallback_count = 0;
  g_lsan_fallback_dropped = 0;
}

static void push_lsan_fallback_candidate(const uint8_t *data, size_t size, bool from_seed) {
  if (size > TF_LSAN_CAND_BYTES) {
    ++g_lsan_fallback_dropped;
    return;
  }
  if (g_lsan_fallback_count > 0) {
    lsan_cand *last = &g_lsan_fallback_cands[g_lsan_fallback_count - 1u];
    if (last->len == size && (size == 0 || memcmp(last->data, data, size) == 0)) {
      if (from_seed) last->from_seed = true;
      return;
    }
  }
  uint8_t *copy = (uint8_t *)malloc(size ? size : 1u);
  if (!copy) {
    ++g_lsan_fallback_dropped;
    return;
  }
  if (size) memcpy(copy, data, size);
  if (g_lsan_fallback_count == TF_LSAN_CAND_MAX) {
    free(g_lsan_fallback_cands[0].data);
    memmove(&g_lsan_fallback_cands[0], &g_lsan_fallback_cands[1],
            (TF_LSAN_CAND_MAX - 1u) * sizeof g_lsan_fallback_cands[0]);
    --g_lsan_fallback_count;
    ++g_lsan_fallback_dropped;
  }
  g_lsan_fallback_cands[g_lsan_fallback_count].data = copy;
  g_lsan_fallback_cands[g_lsan_fallback_count].len = size;
  g_lsan_fallback_cands[g_lsan_fallback_count].from_seed = from_seed;
  ++g_lsan_fallback_count;
}

static void push_lsan_candidate(const uint8_t *data, size_t size) {
  ++g_lsan_skipped_since_clean;
  if (size > TF_LSAN_CAND_BYTES) {
    ++g_lsan_dropped_since_clean;
    return;
  }
  uint8_t *copy = (uint8_t *)malloc(size ? size : 1u);
  if (!copy) {
    ++g_lsan_dropped_since_clean;
    return;
  }
  if (size) memcpy(copy, data, size);
  if (g_lsan_cand_count == TF_LSAN_CAND_MAX) {
    free(g_lsan_cands[0].data);
    memmove(&g_lsan_cands[0], &g_lsan_cands[1], (TF_LSAN_CAND_MAX - 1u) * sizeof g_lsan_cands[0]);
    --g_lsan_cand_count;
    ++g_lsan_dropped_since_clean;
  }
  bool from_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256 &&
                    atomic_load_explicit(&g_shared_stats->active_seed_valid[g_worker_slot],
                                         memory_order_acquire) != 0u);
  g_lsan_cands[g_lsan_cand_count].data = copy;
  g_lsan_cands[g_lsan_cand_count].len = size;
  g_lsan_cands[g_lsan_cand_count].from_seed = from_seed;
  ++g_lsan_cand_count;
}

static mode_t g_file_mode = 0644;

static mode_t umask_file_mode(void) {
  return g_file_mode;
}

static volatile sig_atomic_t g_pending_artifact_sig = 0;

static void publish_shared_artifact_safe(const char *path) {
  if (!g_shared_stats || !path || !path[0]) return;
  uint32_t expected = 0u;
  if (atomic_compare_exchange_strong_explicit(&g_shared_stats->artifact_published, &expected, 1u,
                                              memory_order_acq_rel, memory_order_relaxed)) {
    size_t len = bounded_strlen(path, sizeof g_shared_stats->last_artifact - 1u);
    for (size_t i = 0; i < len; ++i) g_shared_stats->last_artifact[i] = path[i];
    g_shared_stats->last_artifact[len] = '\0';
    g_shared_stats->last_artifact_sig = (int)g_pending_artifact_sig;
    atomic_store_explicit(&g_shared_stats->artifact_published, 2u, memory_order_release);
  }
}

/* Signal-safe execution state: points directly to the caller's untouched input buffer during target run. */
static const uint8_t * volatile g_cur_input = NULL;
static volatile size_t g_cur_size = 0;
static uint8_t *g_splice_buf = NULL;
static size_t g_splice_cap = 0;

/* Page-aligned end-guard input buffer: used when ASan is absent so ASan keeps left-redzone & UAF checks. */
static uint8_t *g_guard_map = NULL;
static size_t g_guard_map_len = 0;
static size_t g_guard_data_bytes = 0;
static uint8_t *g_guard_end = NULL;
static bool g_asan_present = false;

static void init_guard_buffer(size_t max_len) {
  g_asan_present = (dlsym(RTLD_DEFAULT, "__asan_init") != NULL);
  if (g_asan_present) return;
  long pg_l = sysconf(_SC_PAGESIZE);
  size_t pg = (pg_l > 0) ? (size_t)pg_l : 4096u;
  if (pg % 16u != 0u) pg = 4096u;
  size_t data_bytes = max_len ? (((max_len + pg - 1u) / pg) * pg) : pg;
  if (data_bytes > 1073741824u) return;
  size_t total = data_bytes + pg;
  void *p = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return;
  if (mprotect((uint8_t *)p + data_bytes, pg, PROT_NONE) != 0) {
    munmap(p, total);
    return;
  }
  g_guard_map = (uint8_t *)p;
  g_guard_map_len = total;
  g_guard_data_bytes = data_bytes;
  g_guard_end = g_guard_map + data_bytes;
  g_ptr_guard_lo = (uint64_t)(uintptr_t)g_guard_map;
  g_ptr_guard_hi = g_ptr_guard_lo + (uint64_t)total;
}

static void free_guard_buffer(void);

static void ensure_guard_buffer(size_t needed) {
  if (!g_asan_present && needed > g_guard_data_bytes) {
    free_guard_buffer();
    init_guard_buffer(needed);
    init_ptr_map_ranges();
  }
}

static void free_guard_buffer(void) {
  if (g_guard_map) {
    munmap(g_guard_map, g_guard_map_len);
    g_guard_map = NULL;
    g_guard_map_len = 0;
    g_guard_data_bytes = 0;
    g_guard_end = NULL;
    g_ptr_guard_lo = 0;
    g_ptr_guard_hi = 0;
  }
}
static volatile sig_atomic_t g_in_target = 0;
static volatile sig_atomic_t g_is_child = 0;
static volatile sig_atomic_t g_suppress_child_io = 0;
static _Atomic int g_interrupted = 0;
static volatile sig_atomic_t g_interrupt_sig = 0;
static volatile sig_atomic_t g_intr_alarm_armed = 0;
static volatile sig_atomic_t g_crash_handled = 0;
static uint64_t g_start_ns = 0;
static uint64_t g_init_ns = 0;
static volatile uint64_t g_crash_count = 0;
static _Atomic uint64_t g_cached_rss_kb = 0;
static char g_saved_artifact[4096];
static void *g_altstack_mem = NULL;
static size_t g_altstack_size = 0;
static stack_t g_prev_altstack;
static bool g_has_prev_altstack = false;

/* Lock-free watchdog thread state (eliminates per-exec alarm() & clock_gettime() syscalls). */
static pthread_t g_watchdog_thread;
static bool g_watchdog_active = false;
static _Atomic bool g_watchdog_stop = false;
static _Atomic bool g_time_expired = false;
static _Atomic bool g_oom_triggered = false;
static _Atomic uint64_t g_exec_id = 0;
static _Atomic uint64_t g_watchdog_timed_out_id = 0;
static _Atomic uint64_t g_watchdog_oom_id = 0;
static _Atomic bool g_in_target_atomic = false;
static _Atomic bool g_in_mutator_atomic = false;
static _Atomic bool g_crash_in_progress = false;
static _Atomic uintptr_t g_crash_owner_tid = 0;
static _Atomic bool g_progress_due = false;
static uint64_t g_watchdog_deadline_ns = 0;
static pid_t g_parent_pid = 0;
typedef struct {
  _Atomic size_t cur_idx;
  _Atomic size_t processed_count;
  _Atomic uint64_t execs;
  _Atomic uint64_t features;
  _Atomic uint32_t completed;
  _Atomic uint32_t child_interrupted;
  _Atomic int child_interrupt_sig;
  _Atomic uint32_t infra_error;
} merge_shared_hdr;
static merge_shared_hdr *g_merge_hdr = NULL;

static bool g_merge_has_stats = false;
static bool g_merge_complete = true;
static uint64_t g_merge_unprocessed = 0;
static uint64_t g_corpus_save_errors = 0;
static bool g_corpus_save_warned = false;
static bool g_corpus_cap_warned = false;

static uint64_t update_rss_kb(void);

static void *watchdog_loop(void *arg) {
  (void)arg;
  g_watchdog_tid = pthread_self();
  /* Block all signals in watchdog thread so SIGINT/SIGTERM/SIGALRM always go to main thread. */
  sigset_t all_sigs;
  sigfillset(&all_sigs);
  pthread_sigmask(SIG_BLOCK, &all_sigs, NULL);
  atomic_store_explicit(&g_watchdog_ready, true, memory_order_release);

  uint64_t last_id = 0;
  uint64_t stuck_since_ns = 0;
  uint64_t intr_since_ns = 0;
  uint64_t next_progress_ns = monotonic_ns() + UINT64_C(2000000000);
  struct timespec nap = {0, 20000000L}; /* 20 ms */
  while (!atomic_load_explicit(&g_watchdog_stop, memory_order_relaxed)) {
    uint64_t now = monotonic_ns();
    if (now >= next_progress_ns) {
      atomic_store_explicit(&g_progress_due, true, memory_order_relaxed);
      next_progress_ns = now + UINT64_C(2000000000);
    }
    if (g_parent_pid > 1 && getppid() != g_parent_pid) {
      atomic_store_explicit(&g_interrupted, 1, memory_order_release);
      g_interrupt_sig = SIGTERM;
      pthread_kill(g_main_thread, SIGTERM);
    }
    if (g_watchdog_deadline_ns && now >= g_watchdog_deadline_ns) {
      atomic_store_explicit(&g_time_expired, true, memory_order_relaxed);
      if (atomic_load_explicit(&g_in_mutator_atomic, memory_order_acquire) &&
          !atomic_load_explicit(&g_crash_in_progress, memory_order_acquire)) {
        pthread_kill(g_main_thread, SIGALRM);
      }
    }
    if (atomic_load_explicit(&g_interrupted, memory_order_acquire) &&
        !atomic_load_explicit(&g_crash_in_progress, memory_order_acquire)) {
      if (atomic_load_explicit(&g_in_target_atomic, memory_order_acquire) ||
          atomic_load_explicit(&g_in_mutator_atomic, memory_order_acquire)) {
        if (intr_since_ns == 0) {
          intr_since_ns = now;
        } else if (now >= intr_since_ns && (now - intr_since_ns) >= UINT64_C(200000000)) {
          /* Target or custom mutator still hung 200 ms after SIGINT/SIGTERM: deliver SIGALRM to interrupt cleanly. */
          pthread_kill(g_main_thread, SIGALRM);
          intr_since_ns = now;
        }
      } else {
        intr_since_ns = 0;
      }
    }
    if (g_cfg.rss_limit_mb > 0 && !atomic_load_explicit(&g_crash_in_progress, memory_order_acquire)) {
      if (update_rss_kb() > g_cfg.rss_limit_mb * 1024u) {
        uint64_t cur_id = atomic_load_explicit(&g_exec_id, memory_order_acquire);
        atomic_store_explicit(&g_watchdog_oom_id, cur_id, memory_order_release);
        atomic_store_explicit(&g_oom_triggered, true, memory_order_release);
        if (atomic_load_explicit(&g_in_target_atomic, memory_order_acquire)) {
          pthread_kill(g_main_thread, SIGALRM);
        }
      }
    }
    if (g_cfg.timeout_sec > 0 && !atomic_load_explicit(&g_crash_in_progress, memory_order_acquire)) {
      bool in_tgt = atomic_load_explicit(&g_in_target_atomic, memory_order_acquire);
      uint64_t cur_id = atomic_load_explicit(&g_exec_id, memory_order_acquire);
      if (in_tgt) {
        if (cur_id != last_id || stuck_since_ns == 0) {
          last_id = cur_id;
          stuck_since_ns = now;
        } else if (now >= stuck_since_ns &&
                   (now - stuck_since_ns) >= (uint64_t)g_cfg.timeout_sec * UINT64_C(1000000000)) {
          atomic_store_explicit(&g_watchdog_timed_out_id, cur_id, memory_order_release);
          pthread_kill(g_main_thread, SIGALRM);
          /* Reset timer so if main already advanced past cur_id and ignored stale SIGALRM, we keep watching. */
          stuck_since_ns = now;
        }
      } else {
        stuck_since_ns = 0;
      }
    }
    nanosleep(&nap, NULL);
  }
  return NULL;
}

static void start_watchdog(uint64_t deadline_ns) {
  if (g_watchdog_active) return;
  g_watchdog_deadline_ns = deadline_ns;
  atomic_store_explicit(&g_watchdog_stop, false, memory_order_relaxed);
  atomic_store_explicit(&g_watchdog_ready, false, memory_order_relaxed);
  atomic_store_explicit(&g_time_expired, false, memory_order_relaxed);
  atomic_store_explicit(&g_oom_triggered, false, memory_order_relaxed);
  atomic_store_explicit(&g_watchdog_oom_id, 0u, memory_order_relaxed);
  if (pthread_create(&g_watchdog_thread, NULL, watchdog_loop, NULL) == 0) {
    g_watchdog_active = true;
    struct timespec tiny = {0, 100000L}; /* 0.1 ms */
    while (!atomic_load_explicit(&g_watchdog_ready, memory_order_acquire)) {
      nanosleep(&tiny, NULL);
    }
  }
}

static void stop_watchdog(void) {
  if (!g_watchdog_active) return;
  atomic_store_explicit(&g_watchdog_stop, true, memory_order_relaxed);
  pthread_join(g_watchdog_thread, NULL);
  atomic_store_explicit(&g_watchdog_ready, false, memory_order_release);
  g_watchdog_active = false;
}

/* ---------- Async-signal-safe helpers ---------- */

static void write_all_fd(int fd, const char *buf, size_t len) {
  while (len > 0) {
    ssize_t w = write(fd, buf, len);
    if (w <= 0) break;
    buf += (size_t)w;
    len -= (size_t)w;
  }
}

static bool append_str_checked(char *dst, size_t *pos, size_t cap, const char *s) {
  while (*s) {
    if (*pos + 1 >= cap) return false;
    dst[(*pos)++] = *s++;
  }
  dst[*pos] = '\0';
  return true;
}

static bool append_u64_checked(char *dst, size_t *pos, size_t cap, uint64_t v) {
  char tmp[32];
  size_t n = 0;
  do {
    tmp[n++] = (char)('0' + (v % 10u));
    v /= 10u;
  } while (v && n < sizeof tmp);
  while (n > 0) {
    if (*pos + 1 >= cap) return false;
    dst[(*pos)++] = tmp[--n];
  }
  dst[*pos] = '\0';
  return true;
}

static bool append_json_escaped_checked(char *dst, size_t *pos, size_t cap, const char *s) {
  static const char hex[] = "0123456789abcdef";
  while (*s) {
    unsigned char ch = (unsigned char)*s++;
    if (ch == '"' || ch == '\\') {
      if (*pos + 2 >= cap) return false;
      dst[(*pos)++] = '\\';
      dst[(*pos)++] = (char)ch;
    } else if (ch < 0x20u || ch == 0x7fu) {
      if (*pos + 6 >= cap) return false;
      dst[(*pos)++] = '\\';
      dst[(*pos)++] = 'u';
      dst[(*pos)++] = '0';
      dst[(*pos)++] = '0';
      dst[(*pos)++] = hex[ch >> 4];
      dst[(*pos)++] = hex[ch & 0x0fu];
    } else {
      /* Preserve ASCII and UTF-8 bytes verbatim */
      if (*pos + 1 >= cap) return false;
      dst[(*pos)++] = (char)ch;
    }
  }
  dst[*pos] = '\0';
  return true;
}

static uint64_t update_rss_kb(void) {
  struct rusage ru;
  if (getrusage(RUSAGE_SELF, &ru) != 0) {
    return atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed);
  }
#ifdef __APPLE__
  uint64_t kb = (uint64_t)ru.ru_maxrss / 1024u;
#else
  uint64_t kb = (uint64_t)ru.ru_maxrss;
#endif
  atomic_store_explicit(&g_cached_rss_kb, kb, memory_order_relaxed);
  if (g_shared_stats) {
    uint64_t cur = atomic_load_explicit(&g_shared_stats->peak_worker_rss_kb, memory_order_relaxed);
    while (kb > cur &&
           !atomic_compare_exchange_weak_explicit(&g_shared_stats->peak_worker_rss_kb, &cur, kb,
                                                  memory_order_relaxed, memory_order_relaxed)) {
    }
  }
  return kb;
}

static uint64_t count_local_edges(void) {
  if (!g_global_cov || g_total_counters == 0) return 0;
  uint64_t edges = 0;
  for (size_t i = 0; i < g_total_counters; ++i) {
    if (g_global_cov[i] != 0) ++edges;
  }
  g_total_edges = edges;
  return edges;
}

static void count_shared_cov_and_ft(uint64_t *out_edges, uint64_t *out_ft) {
  uint64_t edges = 0;
  uint64_t ft = 0;
  if (g_shared_cov && g_total_counters > 0) {
    size_t n = g_total_counters < g_shared_cov_len ? g_total_counters : g_shared_cov_len;
    for (size_t i = 0; i < n; ++i) {
      uint8_t b = __atomic_load_n(&g_shared_cov[i], __ATOMIC_RELAXED);
      if (b) {
        ++edges;
        ft += (uint64_t)__builtin_popcount((unsigned)b);
      }
    }
  }
  if (g_shared_vp) {
    for (size_t i = 0; i < TF_VP_BYTES; ++i) {
      uint8_t b = __atomic_load_n(&g_shared_vp[i], __ATOMIC_RELAXED);
      if (b) ft += (uint64_t)__builtin_popcount((unsigned)b);
    }
  }
  if (out_edges) *out_edges = edges;
  if (out_ft) *out_ft = ft;
}

/* Async-signal-safe summary writer: never overwrites foreign files or follows symlinks. */
static bool write_summary_impl(const char *status, int exit_code, int sig, bool rewrite_own) {
  if (!g_cfg.summary_path || !g_cfg.summary_path[0]) return true;
  uint64_t now = monotonic_ns();
  uint64_t elapsed = now >= g_start_ns ? (now - g_start_ns) : 0;
  char buf[8192];
  size_t p = 0;
  buf[0] = '\0';
  bool ok = true;
  ok = ok && append_str_checked(buf, &p, sizeof buf, "{\"status\":\"");
  ok = ok && append_str_checked(buf, &p, sizeof buf, status);
  ok = ok && append_str_checked(buf, &p, sizeof buf, "\",\"exit_code\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, (uint64_t)(exit_code < 0 ? 0 : exit_code));
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"signal\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, (uint64_t)(sig < 0 ? 0 : sig));
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"elapsed_ns\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, elapsed);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"init_ns\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_init_ns);
  uint64_t avg_eps = (elapsed > 0u)
      ? (uint64_t)(((unsigned __int128)g_execs * UINT64_C(1000000000)) / elapsed)
      : g_execs;
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"execs\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_execs);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"average_exec_per_sec\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, avg_eps);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"new_units_added\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_new_units_added);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"crashes\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_crash_count);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"corpus_size\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_corpus_len);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"features\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_total_features);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"cov\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_total_edges);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"seed\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_cfg.seed);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"seed_str\":\"");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_cfg.seed);
  ok = ok && append_str_checked(buf, &p, sizeof buf, "\",\"max_rss_kb\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed));
  if (g_merge_has_stats) {
    ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"merge_complete\":");
    ok = ok && append_str_checked(buf, &p, sizeof buf, g_merge_complete ? "true" : "false");
    ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"merge_unprocessed\":");
    ok = ok && append_u64_checked(buf, &p, sizeof buf, g_merge_unprocessed);
  }
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"corpus_save_errors\":");
  ok = ok && append_u64_checked(buf, &p, sizeof buf, g_corpus_save_errors);
  ok = ok && append_str_checked(buf, &p, sizeof buf, ",\"artifact_path\":\"");
  ok = ok && append_json_escaped_checked(buf, &p, sizeof buf, g_saved_artifact);
  ok = ok && append_str_checked(buf, &p, sizeof buf, "\"}\n");
  if (!ok) return false;

  bool rewriting = (rewrite_own && g_summary_created_by_self);
  int fd;
  if (rewriting) {
    fd = open(g_cfg.summary_path, O_WRONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_dev != g_summary_dev || st.st_ino != g_summary_ino) {
      close(fd);
      return false;
    }
    if (ftruncate(fd, 0) != 0) {
      close(fd);
      return false;
    }
  } else {
    fd = open(g_cfg.summary_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) == 0) {
      g_summary_dev = st.st_dev;
      g_summary_ino = st.st_ino;
    }
  }
  size_t rem = p;
  const char *src = buf;
  while (rem > 0) {
    ssize_t w = write(fd, src, rem);
    if (w <= 0) {
      ok = false;
      break;
    }
    src += (size_t)w;
    rem -= (size_t)w;
  }
  if (close(fd) != 0) ok = false;
  if (!ok && !rewriting) {
    unlink(g_cfg.summary_path);
    return false;
  }
  if (ok) {
    g_summary_created_by_self = true;
    g_summary_last_was_ok = (status[0] == 'o' && status[1] == 'k' && status[2] == '\0');
  }
  return ok;
}

static bool write_summary_safe(const char *status, int exit_code, int sig) {
  return write_summary_impl(status, exit_code, sig, false);
}

/* Async-signal-safe exact byte comparison (no malloc). */
static bool file_equals_bytes_safe(const char *path, const uint8_t *data, size_t size) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return false;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (uint64_t)st.st_size != (uint64_t)size) {
    close(fd);
    return false;
  }
  uint8_t buf[512];
  size_t off = 0;
  while (off < size) {
    size_t want = (size - off < sizeof buf) ? (size - off) : sizeof buf;
    ssize_t r = read(fd, buf, want);
    if (r < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return false;
    }
    if (r == 0) {
      close(fd);
      return false;
    }
    if (!bytes_equal(buf, data + off, (size_t)r)) {
      close(fd);
      return false;
    }
    off += (size_t)r;
  }
  close(fd);
  return true;
}

static void report_artifact_save_error_safe(const char *kind, const char *path, int err) {
  char head[128];
  size_t p = 0;
  head[0] = '\0';
  append_str_checked(head, &p, sizeof head, "TF_FUZZER: warning: failed to save ");
  append_str_checked(head, &p, sizeof head, kind);
  append_str_checked(head, &p, sizeof head, " artifact '");
  write_all_fd(STDERR_FILENO, head, p);
  if (path && path[0]) {
    write_all_fd(STDERR_FILENO, path, bounded_strlen(path, 4095u));
  }
  char tail[64];
  size_t tp = 0;
  tail[0] = '\0';
  append_str_checked(tail, &tp, sizeof tail, "' (errno=");
  append_u64_checked(tail, &tp, sizeof tail, (uint64_t)(err < 0 ? 0 : err));
  append_str_checked(tail, &tp, sizeof tail, ")\n");
  write_all_fd(STDERR_FILENO, tail, tp);
}

/* Keep partial writes invisible to other workers on filesystems with hard links. */
static bool write_and_publish_artifact_safe(const char *dst, const uint8_t *data,
                                            size_t size, bool allow_dedup, int *out_errno,
                                            bool *out_created_new) {
  static _Atomic uint64_t seq;
  if (out_created_new) *out_created_new = false;
  if (allow_dedup && file_equals_bytes_safe(dst, data, size)) return true;
  char tmp[4096];
  size_t dst_len = bounded_strlen(dst, 4095u);
  size_t dir = 0;
  for (size_t i = 0; i < dst_len; ++i) if (dst[i] == '/') dir = i + 1;
  if (dir >= sizeof tmp) {
    *out_errno = ENAMETOOLONG;
    return false;
  }
  memcpy(tmp, dst, dir);
  const int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
  int fd = -1;
  uint64_t salt = g_start_ns ^ (uint64_t)getpid();
  for (unsigned attempt = 0; attempt < 32; ++attempt) {
    size_t pos = dir;
    if (!append_str_checked(tmp, &pos, sizeof tmp, ".tf-tmp-") ||
        !append_u64_checked(tmp, &pos, sizeof tmp, (uint64_t)getpid()) ||
        !append_str_checked(tmp, &pos, sizeof tmp, "-") ||
        !append_u64_checked(tmp, &pos, sizeof tmp, salt ^ atomic_fetch_add_explicit(&seq, 1, memory_order_relaxed))) {
      *out_errno = ENAMETOOLONG;
      return false;
    }
    if (pos == dst_len && bytes_equal((const uint8_t *)tmp, (const uint8_t *)dst, pos)) continue;
    fd = open(tmp, flags, 0644);
    if (fd >= 0) break;
    if (errno != EEXIST) {
      *out_errno = errno;
      return false;
    }
  }
  if (fd < 0) {
    *out_errno = EBUSY;
    return false;
  }
  bool direct = false;
  for (;;) {
    int err = 0;
    for (size_t off = 0; off < size;) {
      ssize_t n = write(fd, data + off, size - off);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        err = n < 0 ? errno : EIO;
        break;
      }
      off += (size_t)n;
    }
    if (close(fd) != 0 && !err) err = errno;
    if (err) {
      unlink(direct ? dst : tmp);
      *out_errno = err;
      return false;
    }
    if (direct) {
      if (out_created_new) *out_created_new = true;
      return true;
    }
    if (link(tmp, dst) != 0) err = errno;
    unlink(tmp);
    if (!err) {
      if (out_created_new) *out_created_new = true;
      return true;
    }
    if (err == EEXIST) {
      if (allow_dedup && file_equals_bytes_safe(dst, data, size)) return true;
      *out_errno = EEXIST;
      return false;
    }
    /* Fallback for filesystems that disallow hard links (e.g. FAT/certain FUSE mounts). */
    fd = open(dst, flags, 0644);
    if (fd >= 0) {
      direct = true;
      continue;
    }
    err = errno;
    if (err == EEXIST && allow_dedup && file_equals_bytes_safe(dst, data, size)) return true;
    *out_errno = err;
    return false;
  }
}

static void print_crash_input_dump_safe(const uint8_t *data, size_t size) {
  if (g_suppress_child_io || !data || size > 256u) return;
  static const char hex_digits[] = "0123456789abcdef";
  static const char b64_digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  char buf[2048];
  size_t p = 0;
  buf[0] = '\0';
  if (!append_str_checked(buf, &p, sizeof buf, "TF_FUZZER: crashing input (len=")) return;
  if (!append_u64_checked(buf, &p, sizeof buf, (uint64_t)size)) return;
  if (!append_str_checked(buf, &p, sizeof buf, "): hex=")) return;
  for (size_t i = 0; i < size; ++i) {
    if (i > 0 && p + 1u < sizeof buf) buf[p++] = ',';
    if (p + 4u >= sizeof buf) break;
    buf[p++] = '0';
    buf[p++] = 'x';
    buf[p++] = hex_digits[(data[i] >> 4) & 0xFu];
    buf[p++] = hex_digits[data[i] & 0xFu];
  }
  if (!append_str_checked(buf, &p, sizeof buf, " base64=")) return;
  for (size_t i = 0; i < size; i += 3u) {
    if (p + 4u >= sizeof buf) break;
    uint32_t v = ((uint32_t)data[i]) << 16;
    if (i + 1u < size) v |= ((uint32_t)data[i + 1u]) << 8;
    if (i + 2u < size) v |= (uint32_t)data[i + 2u];
    buf[p++] = b64_digits[(v >> 18) & 0x3Fu];
    buf[p++] = b64_digits[(v >> 12) & 0x3Fu];
    buf[p++] = (i + 1u < size) ? b64_digits[(v >> 6) & 0x3Fu] : '=';
    buf[p++] = (i + 2u < size) ? b64_digits[v & 0x3Fu] : '=';
  }
  if (p + 1u < sizeof buf) buf[p++] = '\n';
  write_all_fd(STDERR_FILENO, buf, p);
}

static volatile sig_atomic_t g_replay_suppress_default_artifact = 0;
static volatile sig_atomic_t g_in_supervisor_recovery = 0;

static bool save_artifact_safe_ex(const char *kind, int *out_errno, char *out_path, size_t out_path_cap) {
  if (out_errno) *out_errno = 0;
  if (out_path && out_path_cap > 0) out_path[0] = '\0';
  if ((!g_in_target && !g_in_supervisor_recovery) || !g_cur_input) return false;
  if (g_replay_suppress_default_artifact) return false;
  char path[4096];
  size_t p = 0;
  path[0] = '\0';
  bool ok = true;
  bool is_exact = (g_cfg.exact_artifact_path && g_cfg.exact_artifact_path[0]);
  if (is_exact) {
    ok = append_str_checked(path, &p, sizeof path, g_cfg.exact_artifact_path);
  } else {
    char hex[17];
    hex16_of_sha256(g_cur_input, g_cur_size, hex);
    const char *prefix = (g_cfg.artifact_prefix && g_cfg.artifact_prefix[0]) ? g_cfg.artifact_prefix : "./";
    ok = ok && append_str_checked(path, &p, sizeof path, prefix);
    ok = ok && append_str_checked(path, &p, sizeof path, kind);
    ok = ok && append_str_checked(path, &p, sizeof path, "-");
    ok = ok && append_str_checked(path, &p, sizeof path, hex);
  }
  if (!ok || p >= sizeof g_saved_artifact) {
    if (out_errno) *out_errno = ENAMETOOLONG;
    return false;
  }
  if (out_path && out_path_cap > 0) {
    size_t cp = (p < out_path_cap - 1u) ? p : (out_path_cap - 1u);
    for (size_t i = 0; i < cp; ++i) out_path[i] = path[i];
    out_path[cp] = '\0';
  }

  /* If an identical content-addressed artifact is already on disk, reuse it without consuming a cap slot. */
  if (!is_exact && file_equals_bytes_safe(path, g_cur_input, g_cur_size)) {
    for (size_t i = 0; i <= p; ++i) g_saved_artifact[i] = path[i];
    publish_shared_artifact_safe(g_saved_artifact);
    return true;
  }

  bool reserved_slot = false;
  if (g_shared_stats && g_shared_stats->max_artifacts > 0) {
    uint32_t cur_saved = atomic_load_explicit(&g_shared_stats->artifacts_saved, memory_order_relaxed);
    for (;;) {
      if (cur_saved >= g_shared_stats->max_artifacts) {
        if (atomic_exchange_explicit(&g_shared_stats->warn_artifact_cap_emitted, 1u, memory_order_acq_rel) == 0u) {
          char cmsg[192];
          size_t cp = 0;
          cmsg[0] = '\0';
          (void)append_str_checked(cmsg, &cp, sizeof cmsg, "WARNING: reached crash artifact cap (");
          (void)append_u64_checked(cmsg, &cp, sizeof cmsg, g_shared_stats->max_artifacts);
          (void)append_str_checked(cmsg, &cp, sizeof cmsg,
                                   "); suppressing additional artifacts (set TF_MAX_ARTIFACTS=N or 0 for unlimited)\n");
          write_all_fd(STDERR_FILENO, cmsg, cp);
        }
        return false;
      }
      if (atomic_compare_exchange_weak_explicit(&g_shared_stats->artifacts_saved, &cur_saved, cur_saved + 1u,
                                                memory_order_acq_rel, memory_order_relaxed)) {
        reserved_slot = true;
        break;
      }
    }
  }

  int err = 0;
  bool created_new = false;
  if (!write_and_publish_artifact_safe(path, g_cur_input, g_cur_size, !is_exact, &err, &created_new)) {
    if (err == EEXIST && is_exact) {
      /* Retry with the normal content-addressed name. */
      char hex[17];
      hex16_of_sha256(g_cur_input, g_cur_size, hex);
      const char *prefix = (g_cfg.artifact_prefix && g_cfg.artifact_prefix[0]) ? g_cfg.artifact_prefix : "./";
      p = 0;
      if (!append_str_checked(path, &p, sizeof path, prefix) ||
          !append_str_checked(path, &p, sizeof path, kind) ||
          !append_str_checked(path, &p, sizeof path, "-") ||
          !append_str_checked(path, &p, sizeof path, hex) || p >= sizeof g_saved_artifact) {
        err = ENAMETOOLONG;
      } else {
        if (out_path && out_path_cap > 0) {
          size_t cp = (p < out_path_cap - 1u) ? p : (out_path_cap - 1u);
          for (size_t i = 0; i < cp; ++i) out_path[i] = path[i];
          out_path[cp] = '\0';
        }
        if (write_and_publish_artifact_safe(path, g_cur_input, g_cur_size, true, &err, &created_new)) {
          err = 0;
          if (!g_suppress_child_io) {
            char wbuf[512];
            size_t wp = 0;
            wbuf[0] = '\0';
            (void)append_str_checked(wbuf, &wp, sizeof wbuf - 1u, "WARNING: -exact_artifact_path '");
            size_t elen = bounded_strlen(g_cfg.exact_artifact_path, sizeof g_saved_artifact);
            size_t ecopy = elen > 180u ? 180u : elen;
            if (wp + ecopy < sizeof wbuf - 4u) {
              memcpy(wbuf + wp, g_cfg.exact_artifact_path, ecopy);
              wp += ecopy;
              wbuf[wp] = '\0';
              if (elen > 180u) (void)append_str_checked(wbuf, &wp, sizeof wbuf - 1u, "...");
            }
            (void)append_str_checked(wbuf, &wp, sizeof wbuf - 1u, "' already exists; saved artifact to '");
            size_t pcopy = p > 180u ? 180u : p;
            if (wp + pcopy < sizeof wbuf - 4u) {
              memcpy(wbuf + wp, path, pcopy);
              wp += pcopy;
              wbuf[wp] = '\0';
              if (p > 180u) (void)append_str_checked(wbuf, &wp, sizeof wbuf - 1u, "...");
            }
            (void)append_str_checked(wbuf, &wp, sizeof wbuf, "' instead\n");
            if (wp > 0 && wbuf[wp - 1u] != '\n') wbuf[wp - 1u] = '\n';
            write_all_fd(STDERR_FILENO, wbuf, wp);
          }
        }
      }
    }
    if (err) {
      if (reserved_slot) {
        atomic_fetch_sub_explicit(&g_shared_stats->artifacts_saved, 1u, memory_order_acq_rel);
      }
      if (out_errno) *out_errno = err;
      return false;
    }
  }
  if (reserved_slot && !created_new) {
    atomic_fetch_sub_explicit(&g_shared_stats->artifacts_saved, 1u, memory_order_acq_rel);
  }
  for (size_t i = 0; i <= p; ++i) g_saved_artifact[i] = path[i];
  publish_shared_artifact_safe(g_saved_artifact);
  return true;
}

static void compute_seed_hash16(const uint8_t *data, size_t sz, uint8_t out[16]);

static void cleanup_lsan_probe_dir(const char *dir) {
  DIR *d = opendir(dir);
  if (d) {
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
      if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
      char p[512];
      int n = snprintf(p, sizeof p, "%s/%s", dir, ent->d_name);
      if (n > 0 && (size_t)n < sizeof p) unlink(p);
    }
    closedir(d);
  }
  rmdir(dir);
}

/* Verify a single candidate in a fresh re-exec'd child process with a clean heap
 * so backoff never misattributes leaks to a subsequent benign input.
 * Returns: 1 = confirmed leak, 0 = clean, -1 = probe failed/timed out/interrupted. */
static int verify_single_leak_in_child(const uint8_t *data, size_t size, uint64_t deadline_ns) {
  if (!g_lsan_check) return -1;
  if (g_interrupted || (deadline_ns && monotonic_ns() >= deadline_ns)) return -1;
  char exe_path[4096];
#if defined(__linux__)
  snprintf(exe_path, sizeof exe_path, "/proc/self/exe");
#elif defined(__APPLE__)
  uint32_t exe_sz = (uint32_t)sizeof exe_path;
  if (_NSGetExecutablePath(exe_path, &exe_sz) != 0) return -1;
#else
  return -1;
#endif
  const char *tmpbase = getenv("TMPDIR");
  if (!tmpbase || !tmpbase[0] || strlen(tmpbase) > 200u) tmpbase = "/tmp";
  char tmpdir[256];
  snprintf(tmpdir, sizeof tmpdir, "%s/tf_lsan_XXXXXX", tmpbase);
  if (!mkdtemp(tmpdir)) return -1;
  char in_path[320], out_path[320], sum_path[320];
  char arg_ap[352], arg_ea[352], arg_sum[352], arg_to[48], arg_rss[48];
  snprintf(in_path, sizeof in_path, "%s/in", tmpdir);
  snprintf(out_path, sizeof out_path, "%s/out", tmpdir);
  snprintf(sum_path, sizeof sum_path, "%s/s.json", tmpdir);
  snprintf(arg_ap, sizeof arg_ap, "-artifact_prefix=%s/", tmpdir);
  snprintf(arg_ea, sizeof arg_ea, "-exact_artifact_path=%s", out_path);
  snprintf(arg_sum, sizeof arg_sum, "-tf_summary=%s", sum_path);
  unsigned probe_to = g_cfg.timeout_sec ? g_cfg.timeout_sec : 5u;
  if (probe_to > 15u) probe_to = 15u;
  snprintf(arg_to, sizeof arg_to, "-timeout=%u", probe_to);
  snprintf(arg_rss, sizeof arg_rss, "-rss_limit_mb=%" PRIu64, g_cfg.rss_limit_mb);

  int fd = open(in_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    cleanup_lsan_probe_dir(tmpdir);
    return -1;
  }
  size_t off = 0;
  bool write_ok = true;
  while (off < size) {
    ssize_t w = write(fd, data + off, size - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      write_ok = false;
      break;
    }
    off += (size_t)w;
  }
  if (close(fd) != 0) write_ok = false;
  if (!write_ok) {
    cleanup_lsan_probe_dir(tmpdir);
    return -1;
  }

  extern char **environ;
  char **env_snap = environ;
  size_t env_count = 0;
  if (env_snap) {
    while (env_snap[env_count]) ++env_count;
  }
  char **child_env = (char **)malloc((env_count + 2u) * sizeof(char *));
  if (!child_env) {
    cleanup_lsan_probe_dir(tmpdir);
    return -1;
  }
  {
    size_t j = 0;
    for (size_t i = 0; i < env_count && env_snap[i]; ++i) {
      if (strncmp(env_snap[i], "TF_LSAN_IN_PROBE=", 17u) == 0) continue;
      child_env[j++] = env_snap[i];
    }
    child_env[j++] = (char *)"TF_LSAN_IN_PROBE=1";
    child_env[j] = NULL;
  }

  pid_t pid = fork();
  if (pid < 0) {
    free(child_env);
    cleanup_lsan_probe_dir(tmpdir);
    return -1;
  }
  if (pid == 0) {
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO) close(devnull);
    }
    char *const argv[] = {
      (char *)(g_orig_argv0 && g_orig_argv0[0] ? g_orig_argv0 : exe_path),
      (char *)"-detect_leaks=1",
      (char *)"-runs=1",
      arg_to,
      arg_rss,
      arg_ap,
      arg_ea,
      arg_sum,
      in_path,
      NULL
    };
    execve(exe_path, argv, child_env);
    _exit(127);
  }
  free(child_env);
  int status = 0;
  bool reaped = false;
  bool killed = false;
  for (;;) {
    pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == pid) {
      reaped = true;
      break;
    }
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (g_interrupted || (deadline_ns && monotonic_ns() >= deadline_ns)) {
      kill(pid, SIGKILL);
      killed = true;
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      reaped = true;
      break;
    }
    struct timespec ts = {0, 5000000};
    nanosleep(&ts, NULL);
  }
  int result = -1;
  if (reaped && !killed && WIFEXITED(status)) {
    int code = WEXITSTATUS(status);
    if (code == 0) {
      result = 0;
    } else if (code == TF_EXIT_CRASH) {
      int sfd = open(sum_path, O_RDONLY);
      if (sfd >= 0) {
        char sbuf[1024];
        ssize_t n = read(sfd, sbuf, sizeof sbuf - 1u);
        close(sfd);
        if (n > 0) {
          sbuf[n] = '\0';
          result = (strstr(sbuf, "\"status\":\"leak\"") != NULL) ? 1 : -1;
        }
      }
    }
  }
  cleanup_lsan_probe_dir(tmpdir);
  return result;
}

static bool save_isolated_leak_candidate(const uint8_t *cur_data, size_t cur_size,
                                         int *out_err, char *failed_path, size_t failed_cap,
                                         size_t *out_probe_failures) {
  if (out_probe_failures) *out_probe_failures = 0;
  /* Keep total isolation well under -fork supervisor's 2s SIGTERM grace period. */
  uint64_t budget_ns = g_shared_stats ? UINT64_C(1400000000) : UINT64_C(10000000000);
  uint64_t deadline_ns = monotonic_ns() + budget_ns;
  const uint8_t *found_data = NULL;
  size_t found_len = 0;
  bool found_from_seed = false;
  bool cur_from_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256 &&
                        atomic_load_explicit(&g_shared_stats->active_seed_valid[g_worker_slot],
                                             memory_order_acquire) != 0u);

  /* Check current input first, then skipped candidates from newest to oldest. */
  if (cur_data) {
    int v = verify_single_leak_in_child(cur_data, cur_size, deadline_ns);
    if (v == 1) {
      found_data = cur_data;
      found_len = cur_size;
      found_from_seed = cur_from_seed;
    } else if (v < 0 && out_probe_failures) {
      ++(*out_probe_failures);
    }
  }
  if (!found_data) {
    for (size_t i = g_lsan_cand_count; i > 0; --i) {
      if (g_interrupted || monotonic_ns() >= deadline_ns) break;
      const lsan_cand *c = &g_lsan_cands[i - 1u];
      int v = verify_single_leak_in_child(c->data, c->len, deadline_ns);
      if (v == 1) {
        found_data = c->data;
        found_len = c->len;
        found_from_seed = c->from_seed;
        break;
      } else if (v < 0 && out_probe_failures) {
        ++(*out_probe_failures);
      }
    }
  }
  if (!found_data) {
    for (size_t i = g_lsan_fallback_count; i > 0; --i) {
      if (g_interrupted || monotonic_ns() >= deadline_ns) break;
      const lsan_cand *c = &g_lsan_fallback_cands[i - 1u];
      int v = verify_single_leak_in_child(c->data, c->len, deadline_ns);
      if (v == 1) {
        found_data = c->data;
        found_len = c->len;
        found_from_seed = c->from_seed;
        break;
      } else if (v < 0 && out_probe_failures) {
        ++(*out_probe_failures);
      }
    }
  }
  if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
    if (found_data && found_from_seed) {
      uint8_t sh[16];
      compute_seed_hash16(found_data, found_len, sh);
      memcpy(g_shared_stats->active_seed_hash[g_worker_slot], sh, 16u);
      atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 1u, memory_order_release);
    } else {
      /* Not a seed or could not isolate: clear active_seed_valid so supervisor never bans a benign seed. */
      atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 0u, memory_order_release);
    }
  }
  if (!found_data) return false;
  g_cur_input = found_data;
  g_cur_size = found_len;
  g_in_target = 1;
  bool ok = save_artifact_safe_ex("leak", out_err, failed_path, failed_cap);
  g_in_target = 0;
  g_cur_input = NULL;
  if (ok) print_crash_input_dump_safe(found_data, found_len);
  return ok;
}

static void handle_stack_trace_alarm(int sig) {
  (void)sig;
  _exit(TF_EXIT_CRASH);
}

static void safe_print_sync_stack_trace(void) {
  if (!g_sanitizer_print_stack_trace) return;
  /* Guard symbolizer against deadlock/fault with a hard exit alarm and unblocked SIGALRM.
   * Keep -fork workers under the supervisor's 2s SIGTERM grace period; allow 5s on standalone macOS for atos. */
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = handle_stack_trace_alarm;
  sigemptyset(&sa.sa_mask);
  (void)sigaction(SIGALRM, &sa, NULL);
  sigset_t unblk;
  sigemptyset(&unblk);
  sigaddset(&unblk, SIGALRM);
  (void)sigprocmask(SIG_UNBLOCK, &unblk, NULL);
#ifdef __APPLE__
  alarm(g_shared_stats ? 1 : 5);
#else
  alarm(g_shared_stats ? 1 : 2);
#endif
  g_sanitizer_print_stack_trace();
  alarm(0);
}

static _Atomic bool g_final_stats_emitted = false;

/* Async-signal-safe final stats output for crash/timeout/OOM/leak exit paths (standalone mode). */
static void write_final_stats_safe(void) {
  if (!g_cfg.print_final_stats || g_shared_stats || g_suppress_child_io) return;
  if (atomic_exchange_explicit(&g_final_stats_emitted, true, memory_order_acq_rel)) return;
  char sbuf[512];
  size_t sp = 0;
  sbuf[0] = '\0';
  uint64_t now_ns = monotonic_ns();
  uint64_t el_ns = now_ns > g_start_ns ? (now_ns - g_start_ns) : 0u;
  uint64_t eps = (el_ns > 0u) ? (uint64_t)(((unsigned __int128)g_execs * UINT64_C(1000000000)) / el_ns) : g_execs;
  (void)append_str_checked(sbuf, &sp, sizeof sbuf, "stat::number_of_executed_units: ");
  (void)append_u64_checked(sbuf, &sp, sizeof sbuf, g_execs);
  (void)append_str_checked(sbuf, &sp, sizeof sbuf, "\nstat::new_units_added: ");
  (void)append_u64_checked(sbuf, &sp, sizeof sbuf, g_new_units_added);
  (void)append_str_checked(sbuf, &sp, sizeof sbuf, "\nstat::slowest_unit_time_sec: ");
  (void)append_u64_checked(sbuf, &sp, sizeof sbuf, g_slowest_unit_ns / UINT64_C(1000000000));
  (void)append_str_checked(sbuf, &sp, sizeof sbuf, "\nstat::average_exec_per_sec: ");
  (void)append_u64_checked(sbuf, &sp, sizeof sbuf, eps);
  (void)append_str_checked(sbuf, &sp, sizeof sbuf, "\nstat::peak_rss_mb: ");
  (void)append_u64_checked(sbuf, &sp, sizeof sbuf,
                           atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed) / 1024u);
  (void)append_str_checked(sbuf, &sp, sizeof sbuf, "\n");
  write_all_fd(STDERR_FILENO, sbuf, sp);
}

static void handle_crash_signal(int sig) {
  if (sig == SIGPIPE) {
    bool is_main = (pthread_equal(pthread_self(), g_main_thread) != 0);
    if (!is_main || !g_in_user_call) {
      /* SIGPIPE outside target execution on main thread (e.g., piped stderr closed by head):
       * write an interrupted summary only on main thread (avoiding races on non-atomic counters),
       * restore SIG_DFL and re-raise without reporting a false crash. */
      if (is_main && !g_suppress_child_io && !g_is_child && g_cfg.summary_path && g_cfg.summary_path[0] &&
          !atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) {
        write_summary_safe("interrupted", 128 + SIGPIPE, SIGPIPE);
      }
      struct sigaction dfl;
      memset(&dfl, 0, sizeof dfl);
      dfl.sa_handler = SIG_DFL;
      sigemptyset(&dfl.sa_mask);
      (void)sigaction(SIGPIPE, &dfl, NULL);
      raise(SIGPIPE);
      return;
    }
  }
  bool is_intr_alarm = (sig == SIGALRM) &&
                       (atomic_load_explicit(&g_interrupted, memory_order_acquire) != 0 ||
                        (atomic_load_explicit(&g_time_expired, memory_order_acquire) &&
                         atomic_load_explicit(&g_in_mutator_atomic, memory_order_acquire)));
  bool is_oom = (sig == SIGALRM) && !is_intr_alarm &&
                atomic_load_explicit(&g_oom_triggered, memory_order_acquire);
  if (sig == SIGALRM && !is_intr_alarm) {
    if (atomic_load_explicit(&g_crash_in_progress, memory_order_acquire)) return;
    if (!g_in_target) return;
    if (g_watchdog_active) {
      uint64_t cur_id = atomic_load_explicit(&g_exec_id, memory_order_acquire);
      uint64_t expected_id = is_oom
                               ? atomic_load_explicit(&g_watchdog_oom_id, memory_order_acquire)
                               : atomic_load_explicit(&g_watchdog_timed_out_id, memory_order_acquire);
      if (cur_id != expected_id) return;
    }
  }
  if (is_intr_alarm) {
    if (!g_in_target && !atomic_load_explicit(&g_in_mutator_atomic, memory_order_acquire)) return;
    if (atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) return;
    alarm(0);
    bool was_deadline = (atomic_load_explicit(&g_interrupted, memory_order_acquire) == 0 &&
                         atomic_load_explicit(&g_time_expired, memory_order_acquire));
  if (g_shared_stats) {
    if (g_worker_slot >= 0 && g_worker_slot < 256) {
      atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
    }
    atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
    if (g_worker_slot >= 0) {
      atomic_store_explicit(&g_shared_stats->worker_clean_exit[g_worker_slot], 1u, memory_order_release);
    }
  }
    if (g_merge_hdr) {
      atomic_store_explicit(&g_merge_hdr->child_interrupt_sig, g_interrupt_sig ? (int)g_interrupt_sig : SIGINT,
                            memory_order_relaxed);
      atomic_store_explicit(&g_merge_hdr->child_interrupted, 1u, memory_order_release);
    }
    if (!g_suppress_child_io) {
      if (was_deadline) {
        write_summary_safe("ok", TF_EXIT_OK, 0);
      } else {
        write_summary_safe("interrupted", TF_EXIT_INTERRUPT, g_interrupt_sig ? (int)g_interrupt_sig : SIGINT);
      }
      write_final_stats_safe();
    }
    _exit(was_deadline ? TF_EXIT_OK : TF_EXIT_INTERRUPT);
  }
  if (g_suppress_child_io) _exit(TF_EXIT_CRASH);
  uintptr_t self_tid = (uintptr_t)pthread_self();
  if (atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) {
    if (sig == SIGALRM) return;
    if (atomic_load_explicit(&g_crash_owner_tid, memory_order_acquire) == self_tid) {
      _exit(TF_EXIT_CRASH);
    }
    /* Another thread is currently writing the artifact and summary; pause until it calls _exit(). */
    for (;;) {
      struct timespec wait_ts = {1, 0};
      nanosleep(&wait_ts, NULL);
    }
  }
  atomic_store_explicit(&g_crash_owner_tid, self_tid, memory_order_release);
  g_crash_handled = 1;
  g_crash_count = 1;
  alarm(0);
  const char *kind = is_oom ? "oom" : ((sig == SIGALRM) ? "timeout" : "crash");
  int save_err = 0;
  char failed_path[512];
  g_pending_artifact_sig = is_oom ? 0 : sig;
  bool saved = save_artifact_safe_ex(kind, &save_err, failed_path, sizeof failed_path);
  g_pending_artifact_sig = 0;
  char msg[512];
  size_t p = 0;
  msg[0] = '\0';
  append_str_checked(msg, &p, sizeof msg, "TF_FUZZER: ");
  append_str_checked(msg, &p, sizeof msg, kind);
  if (is_oom) {
    append_str_checked(msg, &p, sizeof msg, " (rss_kb=");
    append_u64_checked(msg, &p, sizeof msg, atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed));
    append_str_checked(msg, &p, sizeof msg, ", limit_mb=");
    append_u64_checked(msg, &p, sizeof msg, g_cfg.rss_limit_mb);
    append_str_checked(msg, &p, sizeof msg, ", execs=");
    append_u64_checked(msg, &p, sizeof msg, g_execs);
    append_str_checked(msg, &p, sizeof msg, ", source=rss_polling");
  } else {
    append_str_checked(msg, &p, sizeof msg, " (signal=");
    append_u64_checked(msg, &p, sizeof msg, (uint64_t)sig);
    append_str_checked(msg, &p, sizeof msg, ", execs=");
    append_u64_checked(msg, &p, sizeof msg, g_execs);
  }
  if (saved) {
    append_str_checked(msg, &p, sizeof msg, ", artifact=");
    write_all_fd(STDERR_FILENO, msg, p);
    write_all_fd(STDERR_FILENO, g_saved_artifact, bounded_strlen(g_saved_artifact, sizeof g_saved_artifact - 1u));
    write_all_fd(STDERR_FILENO, ")\n", 2u);
  } else {
    append_str_checked(msg, &p, sizeof msg, ")\n");
    write_all_fd(STDERR_FILENO, msg, p);
    if (save_err != 0) report_artifact_save_error_safe(kind, failed_path, save_err);
  }
  if (g_in_target) print_crash_input_dump_safe(g_cur_input, g_cur_size);
  if (g_shared_stats && !is_oom) {
    int expected_sig = 0;
    (void)atomic_compare_exchange_strong_explicit(&g_shared_stats->last_crash_sig, &expected_sig, sig,
                                                  memory_order_release, memory_order_relaxed);
  }
  if (g_shared_stats && !g_shared_stats_flushed) {
    if (g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_handled_crash[g_worker_slot], 1u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
      }
      atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
    g_shared_stats_flushed = true;
  }
  write_summary_safe(kind, TF_EXIT_CRASH, is_oom ? 0 : sig);
  write_final_stats_safe();
  if (!is_oom && sig != SIGALRM && !g_suppress_stack_trace) {
    safe_print_sync_stack_trace();
  }
  _exit(TF_EXIT_CRASH);
}

static volatile sig_atomic_t g_in_lsan_probe = 0;
static volatile sig_atomic_t g_lsan_probe_fd = -1;

static void handle_malloc_oom_safe(size_t alloc_size) {
  if (g_suppress_child_io) {
    int fd = (int)g_lsan_probe_fd;
    if (fd >= 0) {
      char tag = 'O';
      (void)write(fd, &tag, 1u);
    }
    _exit(TF_EXIT_CRASH);
  }
  if (atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) {
    return;
  }
  g_crash_handled = 1;
  g_crash_count = 1;
  alarm(0);
  int save_err = 0;
  char failed_path[512];
  g_pending_artifact_sig = 0;
  bool saved = save_artifact_safe_ex("oom", &save_err, failed_path, sizeof failed_path);
  char msg[512];
  size_t p = 0;
  msg[0] = '\0';
  append_str_checked(msg, &p, sizeof msg, "TF_FUZZER: oom (malloc_bytes=");
  append_u64_checked(msg, &p, sizeof msg, (uint64_t)alloc_size);
  append_str_checked(msg, &p, sizeof msg, ", malloc_limit_mb=");
  append_u64_checked(msg, &p, sizeof msg, g_cfg.malloc_limit_mb);
  append_str_checked(msg, &p, sizeof msg, ", execs=");
  append_u64_checked(msg, &p, sizeof msg, g_execs);
  if (saved) {
    append_str_checked(msg, &p, sizeof msg, ", artifact=");
    write_all_fd(STDERR_FILENO, msg, p);
    write_all_fd(STDERR_FILENO, g_saved_artifact, bounded_strlen(g_saved_artifact, sizeof g_saved_artifact - 1u));
    write_all_fd(STDERR_FILENO, ")\n", 2u);
  } else {
    append_str_checked(msg, &p, sizeof msg, ")\n");
    write_all_fd(STDERR_FILENO, msg, p);
    if (save_err != 0) report_artifact_save_error_safe("oom", failed_path, save_err);
  }
  if (g_in_target) print_crash_input_dump_safe(g_cur_input, g_cur_size);
  if (g_shared_stats && !g_shared_stats_flushed) {
    if (g_worker_slot >= 0 && g_worker_slot < 256) {
      atomic_store_explicit(&g_shared_stats->worker_handled_crash[g_worker_slot], 1u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
    }
    atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
    g_shared_stats_flushed = true;
  }
  write_summary_safe("oom", TF_EXIT_CRASH, 0);
  write_final_stats_safe();
  _exit(TF_EXIT_CRASH);
}

static void handle_interrupt_signal(int sig) {
  if (sig == SIGTERM && g_shared_stats &&
      atomic_load_explicit(&g_shared_stats->deadline_stop, memory_order_acquire) != 0u) {
    /* Fork supervisor signaled a normal -max_total_time deadline stop: exit loop cleanly so LSan runs. */
    atomic_store_explicit(&g_time_expired, true, memory_order_release);
    return;
  }
  g_interrupt_sig = sig;
  int prev = atomic_exchange_explicit(&g_interrupted, 1, memory_order_acq_rel);
  if (atomic_load_explicit(&g_crash_in_progress, memory_order_acquire)) return;
  if (prev != 0) {
    /* Second SIGINT/SIGTERM: mark clean interrupt in shared stats before immediate exit so supervisor
     * never misclassifies Ctrl+C (SIGINT + supervisor SIGTERM) as a crash. */
    if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
      atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->worker_clean_exit[g_worker_slot], 1u, memory_order_release);
    }
    if (g_merge_hdr) {
      atomic_store_explicit(&g_merge_hdr->child_interrupt_sig, sig, memory_order_relaxed);
      atomic_store_explicit(&g_merge_hdr->child_interrupted, 1u, memory_order_release);
    }
    _exit(TF_EXIT_INTERRUPT);
  }
  if ((g_in_target || atomic_load_explicit(&g_in_mutator_atomic, memory_order_acquire)) &&
      !g_watchdog_active && !g_intr_alarm_armed) {
    /* Give fast targets a 1s grace period to return and flush stats cleanly; hung targets exit via SIGALRM. */
    g_intr_alarm_armed = 1;
    alarm(1);
  }
}

static void handle_asan_death(void) {
  if (g_suppress_child_io) {
    if (g_in_lsan_probe) {
      int fd = (int)g_lsan_probe_fd;
      if (fd >= 0) {
        char tag = 'E';
        (void)write(fd, &tag, 1u);
      }
      _exit(79);
    }
    _exit(TF_EXIT_CRASH);
  }
  if (atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) return;
  g_crash_handled = 1;
  g_crash_count = 1;
  g_trace_cmps = false;
  g_vp_enabled = false;
  alarm(0);
  int save_err = 0;
  char failed_path[512];
  g_pending_artifact_sig = SIGABRT;
  bool saved = save_artifact_safe_ex("crash", &save_err, failed_path, sizeof failed_path);
  g_pending_artifact_sig = 0;
  if (g_shared_stats) {
    int expected_sig = 0;
    (void)atomic_compare_exchange_strong_explicit(&g_shared_stats->last_crash_sig, &expected_sig, SIGABRT,
                                                  memory_order_release, memory_order_relaxed);
  }
  char msg[512];
  size_t p = 0;
  msg[0] = '\0';
  append_str_checked(msg, &p, sizeof msg, "TF_FUZZER: sanitizer crash (execs=");
  append_u64_checked(msg, &p, sizeof msg, g_execs);
  if (saved) {
    append_str_checked(msg, &p, sizeof msg, ", artifact=");
    write_all_fd(STDERR_FILENO, msg, p);
    write_all_fd(STDERR_FILENO, g_saved_artifact, bounded_strlen(g_saved_artifact, sizeof g_saved_artifact - 1u));
    write_all_fd(STDERR_FILENO, ")\n", 2u);
  } else {
    append_str_checked(msg, &p, sizeof msg, ")\n");
    write_all_fd(STDERR_FILENO, msg, p);
    if (save_err != 0) report_artifact_save_error_safe("crash", failed_path, save_err);
  }
  if (g_in_target) print_crash_input_dump_safe(g_cur_input, g_cur_size);
  if (g_shared_stats && !g_shared_stats_flushed) {
    if (g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_handled_crash[g_worker_slot], 1u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
      }
      atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
    g_shared_stats_flushed = true;
  }
  /* If main() already wrote our summary as ok/0 (e.g. atexit LeakSanitizer), update our own summary safely. */
  if (g_summary_created_by_self) {
    if (g_summary_last_was_ok) {
      write_summary_impl("leak", TF_EXIT_CRASH, SIGABRT, true);
    }
  } else {
    write_summary_safe("crash", TF_EXIT_CRASH, SIGABRT);
  }
  write_final_stats_safe();
  _exit(TF_EXIT_CRASH);
}

static void handle_target_atexit(void) {
  if (!g_in_target) return;
  if (g_suppress_child_io) {
    int fd = (int)g_lsan_probe_fd;
    if (fd >= 0) {
      char tag = 'X';
      (void)write(fd, &tag, 1u);
    }
    _exit(TF_EXIT_CRASH);
  }
  if (atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) return;
  g_crash_handled = 1;
  g_crash_count = 1;
  g_trace_cmps = false;
  g_vp_enabled = false;
  alarm(0);
  if (g_watchdog_active) {
    atomic_store_explicit(&g_in_target_atomic, false, memory_order_release);
  }
  int save_err = 0;
  char failed_path[512];
  bool saved = save_artifact_safe_ex("crash", &save_err, failed_path, sizeof failed_path);
  g_in_target = 0;
  char msg[512];
  size_t p = 0;
  msg[0] = '\0';
  append_str_checked(msg, &p, sizeof msg, "TF_FUZZER: fuzz target exited (execs=");
  append_u64_checked(msg, &p, sizeof msg, g_execs);
  if (saved) {
    append_str_checked(msg, &p, sizeof msg, ", artifact=");
    write_all_fd(STDERR_FILENO, msg, p);
    write_all_fd(STDERR_FILENO, g_saved_artifact, bounded_strlen(g_saved_artifact, sizeof g_saved_artifact - 1u));
    write_all_fd(STDERR_FILENO, ")\n", 2u);
  } else {
    append_str_checked(msg, &p, sizeof msg, ")\n");
    write_all_fd(STDERR_FILENO, msg, p);
    if (save_err != 0) report_artifact_save_error_safe("crash", failed_path, save_err);
  }
  print_crash_input_dump_safe(g_cur_input, g_cur_size);
  if (g_shared_stats) {
    if (g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_handled_crash[g_worker_slot], 1u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
      }
      atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
  }
  write_summary_safe("crash", TF_EXIT_CRASH, 0);
  write_final_stats_safe();
  _exit(TF_EXIT_CRASH);
}

static bool g_atexit_registered = false;

enum { TF_NUM_MANAGED_SIGS = 10 };
static const int g_managed_sigs[TF_NUM_MANAGED_SIGS] = {
    SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGALRM, SIGINT, SIGTERM, SIGPIPE};
static struct sigaction g_prev_sigactions[TF_NUM_MANAGED_SIGS];
static bool g_installed_sig[TF_NUM_MANAGED_SIGS];

static void install_managed_signal(size_t idx, const struct sigaction *sa, bool preserve_existing) {
  int sig = g_managed_sigs[idx];
  struct sigaction old_sa;
  if (sigaction(sig, NULL, &old_sa) == 0) {
    if (preserve_existing) {
      bool has_custom = (old_sa.sa_flags & SA_SIGINFO)
                          ? (old_sa.sa_sigaction != NULL)
                          : (old_sa.sa_handler != SIG_DFL && old_sa.sa_handler != SIG_IGN);
      if (has_custom) {
        g_installed_sig[idx] = false;
        return;
      }
    }
    if (sigaction(sig, sa, &g_prev_sigactions[idx]) == 0) {
      g_installed_sig[idx] = true;
    }
  } else if (sigaction(sig, sa, NULL) == 0) {
    memset(&g_prev_sigactions[idx], 0, sizeof g_prev_sigactions[idx]);
    g_prev_sigactions[idx].sa_handler = SIG_DFL;
    g_installed_sig[idx] = true;
  }
}

static void setup_altstack(void) {
  if (g_altstack_mem) return;
  size_t ss = 65536u;
#ifdef SIGSTKSZ
  long stksz = (long)SIGSTKSZ;
  if (stksz > 0 && (size_t)stksz * 2u > ss) ss = (size_t)stksz * 2u;
#endif
  stack_t cur_stk;
  memset(&cur_stk, 0, sizeof cur_stk);
  if (sigaltstack(NULL, &cur_stk) == 0 && !(cur_stk.ss_flags & SS_DISABLE) && cur_stk.ss_size >= ss) {
    /* Preserve existing adequate alternate stack (e.g., ASan's 4*SIGSTKSZ altstack). */
    return;
  }
  void *mem = mmap(NULL, ss, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) return;
  stack_t stk;
  memset(&stk, 0, sizeof stk);
  stk.ss_sp = mem;
  stk.ss_size = ss;
  stk.ss_flags = 0;
  memset(&g_prev_altstack, 0, sizeof g_prev_altstack);
  if (sigaltstack(&stk, &g_prev_altstack) == 0) {
    g_altstack_mem = mem;
    g_altstack_size = ss;
    g_has_prev_altstack = true;
  } else {
    munmap(mem, ss);
  }
}

static void teardown_altstack(void) {
  if (!g_altstack_mem) return;
  stack_t restore;
  if (g_has_prev_altstack) {
    restore = g_prev_altstack;
  } else {
    memset(&restore, 0, sizeof restore);
    restore.ss_flags = SS_DISABLE;
  }
  if (sigaltstack(&restore, NULL) == 0) {
    munmap(g_altstack_mem, g_altstack_size);
    g_altstack_mem = NULL;
    g_altstack_size = 0;
    g_has_prev_altstack = false;
  }
}

static void install_signal_handlers(void) {
  if (!atomic_load_explicit(&g_main_thread_set, memory_order_acquire)) {
    g_main_thread = pthread_self();
    atomic_store_explicit(&g_main_thread_set, true, memory_order_release);
  }
  if (!g_atexit_registered) {
    atexit(handle_target_atexit);
    g_atexit_registered = true;
  }
  setup_altstack();

  /* Register ASan death callback first so we know whether sanitizer signal handlers should be preserved. */
  typedef void (*set_death_cb_fn)(void (*)(void));
  void *sym = dlsym(RTLD_DEFAULT, "__sanitizer_set_death_callback");
  bool has_sanitizer_cb = false;
  if (sym) {
    set_death_cb_fn fn;
    memcpy(&fn, &sym, sizeof fn);
    fn(handle_asan_death);
    has_sanitizer_cb = true;
  }

  void *stack_sym = dlsym(RTLD_DEFAULT, "__sanitizer_print_stack_trace");
  if (stack_sym) {
    memcpy(&g_sanitizer_print_stack_trace, &stack_sym, sizeof g_sanitizer_print_stack_trace);
  }
  void *msan_sym = dlsym(RTLD_DEFAULT, "__msan_unpoison");
  if (msan_sym) {
    memcpy(&g_msan_unpoison, &msan_sym, sizeof g_msan_unpoison);
  }

  void *lsan_dis_sym = dlsym(RTLD_DEFAULT, "__lsan_disable");
  if (lsan_dis_sym) {
    memcpy(&g_lsan_disable, &lsan_dis_sym, sizeof g_lsan_disable);
  }
  /* Only activate LSan recoverable checks on Linux (or when ASAN_OPTIONS enables detect_leaks=1). */
  bool lsan_env_off = false;
  const char *asan_opts = getenv("ASAN_OPTIONS");
  if (asan_opts && strstr(asan_opts, "detect_leaks=0") != NULL) lsan_env_off = true;
  const char *lsan_opts = getenv("LSAN_OPTIONS");
  if (lsan_opts && strstr(lsan_opts, "detect_leaks=0") != NULL) lsan_env_off = true;
#if defined(__APPLE__)
  bool lsan_platform_enabled = !lsan_env_off && (asan_opts && strstr(asan_opts, "detect_leaks=1") != NULL);
#else
  bool lsan_platform_enabled = !lsan_env_off;
#endif
  if (g_cfg.detect_leaks && lsan_platform_enabled) {
    void *lsan_sym = dlsym(RTLD_DEFAULT, "__lsan_do_recoverable_leak_check");
    if (lsan_sym) {
      memcpy(&g_lsan_check, &lsan_sym, sizeof g_lsan_check);
    }
  } else if (!g_cfg.detect_leaks && g_lsan_disable) {
    g_lsan_disable();
  }
  if (!g_lsan_hooks_installed && (g_lsan_check != NULL || g_cfg.malloc_limit_mb > 0)) {
    void *hooks_sym = dlsym(RTLD_DEFAULT, "__sanitizer_install_malloc_and_free_hooks");
    if (hooks_sym) {
      sanitizer_install_hooks_fn install_fn;
      memcpy(&install_fn, &hooks_sym, sizeof install_fn);
      if (install_fn(tf_malloc_hook, tf_free_hook)) {
        g_lsan_hooks_installed = true;
      }
    }
    if (!g_lsan_hooks_installed && g_cfg.malloc_limit_mb_set && g_cfg.malloc_limit_mb > 0 && !g_is_child) {
      fprintf(stderr,
              "WARNING: libtf_fuzzer: -malloc_limit_mb=%" PRIu64
              " requested, but sanitizer malloc hooks are unavailable in this build; only -rss_limit_mb polling is active\n",
              g_cfg.malloc_limit_mb);
    }
  }

  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = handle_crash_signal;
  sigfillset(&sa.sa_mask);
  sa.sa_flags = SA_ONSTACK;
  for (size_t i = 0; i < 6u; ++i) {
    install_managed_signal(i, &sa, has_sanitizer_cb);
  }
  install_managed_signal(6u, &sa, false); /* SIGALRM */
  /* Install SIGPIPE handler only if currently SIG_DFL so SIG_IGN or custom handlers are preserved. */
  {
    struct sigaction old_pipe;
    if (sigaction(SIGPIPE, NULL, &old_pipe) == 0 &&
        !(old_pipe.sa_flags & SA_SIGINFO) && old_pipe.sa_handler == SIG_DFL) {
      if (sigaction(SIGPIPE, &sa, &g_prev_sigactions[9u]) == 0) {
        g_installed_sig[9u] = true;
      }
    }
  }

  struct sigaction si;
  memset(&si, 0, sizeof si);
  si.sa_handler = handle_interrupt_signal;
  sigfillset(&si.sa_mask);
  si.sa_flags = SA_ONSTACK;
  install_managed_signal(7u, &si, false); /* SIGINT */
  install_managed_signal(8u, &si, false); /* SIGTERM */
}

static void uninstall_signal_handlers(void) {
  for (size_t i = 0; i < TF_NUM_MANAGED_SIGS; ++i) {
    if (g_installed_sig[i]) {
      (void)sigaction(g_managed_sigs[i], &g_prev_sigactions[i], NULL);
      g_installed_sig[i] = false;
    }
  }
}

/* ---------- PRNG & Mutator ---------- */

static uint64_t rng_next(uint64_t *s) {
  uint64_t x = *s;
  if (!x) x = UINT64_C(0x9e3779b97f4a7c15);
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *s = x;
  return x * UINT64_C(0x2545f4914f6cdd1d);
}

static inline size_t rng_bound(uint64_t *s, size_t n) {
  return n ? (size_t)(((unsigned __int128)rng_next(s) * (unsigned __int128)n) >> 64) : 0;
}

static uint8_t to_printable_ascii(uint8_t b) {
  if ((b >= 0x20u && b <= 0x7eu) || b == '\t' || b == '\n') return b;
  return (uint8_t)(0x20u + (b % 95u));
}

static void enforce_ascii(uint8_t *data, size_t size) {
  for (size_t i = 0; i < size; ++i) data[i] = to_printable_ascii(data[i]);
}

static void encode_le(uint64_t v, uint8_t width, uint8_t out[8]) {
  if (width > 8u) width = 8u;
  for (uint8_t i = 0; i < width; ++i) out[i] = (uint8_t)(v >> (i * 8u));
}

static void encode_be(uint64_t v, uint8_t width, uint8_t out[8]) {
  if (width > 8u) width = 8u;
  for (uint8_t i = 0; i < width; ++i) out[width - 1u - i] = (uint8_t)(v >> (i * 8u));
}

static bool try_cmp_i2s_width(uint8_t *data, size_t size, uint64_t needle_val, uint64_t target,
                              uint8_t width, bool be) {
  if (width == 0 || width > size) return false;
  uint8_t needle[8], repl[8];
  if (be) {
    encode_be(needle_val, width, needle);
    encode_be(target, width, repl);
  } else {
    encode_le(needle_val, width, needle);
    encode_le(target, width, repl);
  }
  if (width == 1u) {
    uint8_t *hit = memchr(data, needle[0], size);
    if (!hit) return false;
    *hit = repl[0];
    return true;
  }
  if (width == 2u) {
    uint16_t n16;
    memcpy(&n16, needle, 2u);
    for (size_t i = 0; i + 2u <= size; ++i) {
      uint16_t cur;
      memcpy(&cur, data + i, 2u);
      if (cur == n16) {
        memcpy(data + i, repl, 2u);
        return true;
      }
    }
    return false;
  }
  if (width == 4u) {
    uint32_t n32;
    memcpy(&n32, needle, 4u);
    for (size_t i = 0; i + 4u <= size; ++i) {
      uint32_t cur;
      memcpy(&cur, data + i, 4u);
      if (cur == n32) {
        memcpy(data + i, repl, 4u);
        return true;
      }
    }
    return false;
  }
  if (width == 8u) {
    uint64_t n64;
    memcpy(&n64, needle, 8u);
    for (size_t i = 0; i + 8u <= size; ++i) {
      uint64_t cur;
      memcpy(&cur, data + i, 8u);
      if (cur == n64) {
        memcpy(data + i, repl, 8u);
        return true;
      }
    }
    return false;
  }
  uint8_t n0 = needle[0];
  for (size_t i = 0; i + width <= size; ++i) {
    if (data[i] == n0 && memcmp(data + i + 1u, needle + 1u, width - 1u) == 0) {
      memcpy(data + i, repl, width);
      return true;
    }
  }
  return false;
}

static size_t fmt_u64_fast(uint64_t v, bool hex_fmt, char out[24]) {
  static const char hex_digits[] = "0123456789abcdef";
  char tmp[24];
  size_t n = 0;
  if (v == 0) {
    out[0] = '0';
    return 1u;
  }
  if (hex_fmt) {
    while (v) {
      tmp[n++] = hex_digits[v & 15u];
      v >>= 4;
    }
  } else {
    while (v) {
      uint64_t q = v / 10u;
      tmp[n++] = (char)('0' + (v - q * 10u));
      v = q;
    }
  }
  for (size_t i = 0; i < n; ++i) out[i] = tmp[n - 1u - i];
  return n;
}

static bool try_cmp_i2s_ascii(uint8_t *data, size_t *size_io, size_t max_size, uint64_t needle_val,
                              uint64_t target, bool hex_fmt) {
  char nbuf[24];
  size_t nl = fmt_u64_fast(needle_val, hex_fmt, nbuf);
  size_t size = *size_io;
  if (nl > size) return false;
  uint8_t n0 = (uint8_t)nbuf[0];
  size_t pos = 0;
  while (pos + nl <= size) {
    uint8_t *hit = memchr(data + pos, n0, (size - nl) - pos + 1u);
    if (!hit) return false;
    size_t i = (size_t)(hit - data);
    if (nl == 1u || memcmp(hit + 1u, nbuf + 1u, nl - 1u) == 0) {
      char tbuf[24];
      size_t tl = fmt_u64_fast(target, hex_fmt, tbuf);
      if ((size - nl + tl) > max_size) return false;
      if (tl != nl) memmove(data + i + tl, data + i + nl, size - (i + nl));
      memcpy(data + i, tbuf, tl);
      *size_io = size - nl + tl;
      return true;
    }
    pos = i + 1u;
  }
  return false;
}

static bool try_cmp_i2s(uint8_t *data, size_t *size_io, size_t max_size, uint64_t *s) {
  size_t size = *size_io;
  if (!g_cmp_count || !size) return false;
  bool recent = (rng_next(s) & 1u) != 0;
  size_t limit = g_cmp_count < 8u ? g_cmp_count : 8u;
  size_t rand_start = rng_bound(s, g_cmp_count);
  for (size_t attempt = 0; attempt < limit; ++attempt) {
    size_t idx;
    if (recent) {
      if (g_cmp_count < TF_CMP_RING) {
        if (attempt >= g_cmp_head) break;
        idx = g_cmp_head - 1u - attempt;
      } else {
        idx = (g_cmp_head + TF_CMP_RING - 1u - attempt) % TF_CMP_RING;
      }
    } else {
      idx = (rand_start + attempt) % g_cmp_count;
    }
    const cmp_entry *e = &g_cmp_ring[idx];
    uint64_t target = e->b;
    uint64_t mode = rng_next(s) % 6u;
    if (mode == 1) target = e->b - 1u;
    else if (mode == 2) target = e->b + 1u;
    else if (mode == 3) target = e->a;
    else if (mode == 4) target = e->a ^ e->b; /* RedQueen XOR transform */

    uint64_t needle_val = (mode == 3) ? e->b : e->a;
    bool be = (rng_next(s) & 1u) != 0;
    if (try_cmp_i2s_width(data, size, needle_val, target, e->width, be)) return true;
    /* Cの整数拡張で1バイト・2バイト比較が4バイト比較として記録される場合に対応する */
    if (e->width > 1 && needle_val <= 0xffu && target <= 0xffu) {
      if (try_cmp_i2s_width(data, size, needle_val, target, 1, false)) return true;
    }
    if (e->width > 2 && needle_val <= 0xffffu && target <= 0xffffu) {
      if (try_cmp_i2s_width(data, size, needle_val, target, 2, be)) return true;
    }
    /* ASCII decimal / hex I2S for text parsers (JSON, TypeScript, HTTP) */
    if (mode == 5 || (rng_next(s) & 3u) == 0) {
      if (try_cmp_i2s_ascii(data, size_io, max_size, needle_val, target, (rng_next(s) & 1u) != 0)) return true;
    }
    /* RedQueen additive delta transform on 1/2/4-byte slot */
    if (mode == 4 && e->width <= size && e->width <= 4) {
      uint64_t delta = e->b - e->a;
      size_t pos = rng_bound(s, size - e->width + 1u);
      uint64_t cur = 0;
      for (uint8_t k = 0; k < e->width; ++k) cur |= ((uint64_t)data[pos + k] << (k * 8u));
      uint64_t next_v = (rng_next(s) & 1u) ? (cur + delta) : (cur ^ delta);
      uint8_t enc[8];
      encode_le(next_v, e->width, enc);
      memcpy(data + pos, enc, e->width);
      return true;
    }
  }
  return false;
}

static bool try_mem_i2s(uint8_t *data, size_t *size_io, size_t max_size, uint64_t *s) {
  size_t size = *size_io;
  if (g_mem_count > 0 && size > 0) {
    bool recent = (rng_next(s) & 1u) != 0;
    size_t limit = g_mem_count < 8u ? g_mem_count : 8u;
    size_t rand_start = rng_bound(s, g_mem_count);
    for (size_t attempt = 0; attempt < limit; ++attempt) {
      size_t idx;
      if (recent) {
        if (g_mem_count < TF_MEM_RING) {
          if (attempt >= g_mem_head) break;
          idx = g_mem_head - 1u - attempt;
        } else {
          idx = (g_mem_head + TF_MEM_RING - 1u - attempt) % TF_MEM_RING;
        }
      } else {
        idx = (rand_start + attempt) % g_mem_count;
      }
      const mem_cmp_entry *e = &g_mem_ring[idx];
      if (e->len == 0 || e->len > size) continue;
      bool swap = (rng_next(s) & 1u) != 0;
      const uint8_t *needle = swap ? e->s2 : e->s1;
      const uint8_t *repl = swap ? e->s1 : e->s2;
      uint8_t n0 = needle[0];
      size_t pos = 0;
      while (pos + e->len <= size) {
        uint8_t *hit = memchr(data + pos, n0, (size - e->len) - pos + 1u);
        if (!hit) break;
        if (e->len == 1u || memcmp(hit + 1u, needle + 1u, e->len - 1u) == 0) {
          memcpy(hit, repl, e->len);
          return true;
        }
        pos = (size_t)(hit - data) + 1u;
      }
    }
  }
  if (g_autodict_len > 0) {
    const autodict_entry *ae = &g_autodict[rng_bound(s, g_autodict_len)];
    if (ae->len > 0 && ae->len <= max_size) {
      if (size + ae->len <= max_size && (rng_next(s) & 1u)) {
        size_t pos = rng_bound(s, size + 1u);
        memmove(data + pos + ae->len, data + pos, size - pos);
        memcpy(data + pos, ae->bytes, ae->len);
        *size_io = size + ae->len;
        return true;
      } else if (ae->len <= size) {
        size_t pos = rng_bound(s, size - ae->len + 1u);
        memcpy(data + pos, ae->bytes, ae->len);
        return true;
      }
    }
  }
  return false;
}

static size_t tf_default_crossover(const uint8_t *d1, size_t s1, const uint8_t *d2, size_t s2,
                                   uint8_t *out, size_t max_out, uint64_t *s) {
  if (!max_out) return 0;
  if (!s1 && !s2) return 0;
  if (!s1) {
    size_t n = s2 < max_out ? s2 : max_out;
    memcpy(out, d2, n);
    return n;
  }
  if (!s2) {
    size_t n = s1 < max_out ? s1 : max_out;
    memcpy(out, d1, n);
    return n;
  }
  if (rng_next(s) & 1u) {
    /* Concatenation mode: preserves complete prefix records while appending suffix records */
    size_t n1 = s1 < max_out ? s1 : max_out;
    size_t n2 = s2 < (max_out - n1) ? s2 : (max_out - n1);
    memcpy(out, d1, n1);
    if (n2) memcpy(out + n1, d2, n2);
    return n1 + n2;
  }
  size_t cut1 = rng_bound(s, s1 + 1);
  size_t cut2 = rng_bound(s, s2);
  size_t tail2 = s2 - cut2;
  if (cut1 > max_out) cut1 = max_out;
  if (cut1 + tail2 > max_out) tail2 = max_out - cut1;
  memcpy(out, d1, cut1);
  if (tail2) memcpy(out + cut1, d2 + cut2, tail2);
  return cut1 + tail2;
}

static bool try_structure_mutate(uint8_t *data, size_t *size_io, size_t max_size, uint64_t *s);

static size_t tf_default_mutate(uint8_t *data, size_t size, size_t max_size, uint64_t *s) {
  if (!max_size) return 0;
  if (size > max_size) size = max_size;

  static const int8_t interesting8[] = {-128, -1, 0, 1, 16, 32, 64, 100, 127};
  static const int16_t interesting16[] = {-32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767};
  static const int32_t interesting32[] = {-2147483648, -100663046, -32769, 32768, 65535, 65536, 100663045, 2147483647};

  if (size == 0) {
    if (g_dict_len > 0 && (rng_next(s) & 1u)) {
      const dict_entry *de = &g_dict[rng_bound(s, g_dict_len)];
      size_t n = de->len <= max_size ? de->len : max_size;
      if (n > 0) {
        memcpy(data, de->bytes, n);
        if (g_cfg.only_ascii) enforce_ascii(data, n);
        return n;
      }
    }
    size_t lim = max_size < 16u ? max_size : 16u;
    size = 1u + rng_bound(s, lim);
    for (size_t i = 0; i < size; ++i) data[i] = (uint8_t)rng_next(s);
    if (g_cfg.only_ascii) enforce_ascii(data, size);
    return size;
  }

  unsigned steps = 1u + (unsigned)(rng_next(s) & 3u);
  for (unsigned step = 0; step < steps; ++step) {
    unsigned op = (unsigned)rng_bound(s, 13u);
    if (op == 0 || op == 11) {
      if ((g_mem_count > 0 || g_autodict_len > 0) && (rng_next(s) & 1u)) {
        if (try_mem_i2s(data, &size, max_size, s)) continue;
      }
      if (g_cmp_count > 0 && try_cmp_i2s(data, &size, max_size, s)) continue;
    }
    switch (op) {
      case 0:
      case 1: { /* bit flip */
        size_t pos = rng_bound(s, size);
        data[pos] ^= (uint8_t)(1u << (rng_next(s) & 7u));
        break;
      }
      case 2: { /* byte replace */
        size_t pos = rng_bound(s, size);
        data[pos] = (uint8_t)rng_next(s);
        break;
      }
      case 3: { /* arithmetic +-1..35 */
        size_t pos = rng_bound(s, size);
        int delta = 1 + (int)rng_bound(s, 35u);
        if (rng_next(s) & 1u) delta = -delta;
        data[pos] = (uint8_t)((int)data[pos] + delta);
        break;
      }
      case 4: { /* insert byte */
        if (size < max_size) {
          size_t pos = rng_bound(s, size + 1);
          memmove(data + pos + 1, data + pos, size - pos);
          data[pos] = (uint8_t)rng_next(s);
          ++size;
        }
        break;
      }
      case 5: { /* erase byte(s) */
        if (size > 1) {
          size_t pos = rng_bound(s, size);
          size_t del = 1u + rng_bound(s, (size - pos < 8u ? size - pos : 8u));
          if (del >= size) del = size - 1u;
          memmove(data + pos, data + pos + del, size - pos - del);
          size -= del;
        }
        break;
      }
      case 6: { /* interesting 8/16/32 */
        unsigned w = (unsigned)rng_bound(s, 3u);
        if (w == 0 || size < 2) {
          size_t pos = rng_bound(s, size);
          data[pos] = (uint8_t)interesting8[rng_bound(s, sizeof interesting8 / sizeof interesting8[0])];
        } else if (w == 1 || size < 4) {
          size_t pos = rng_bound(s, size - 1u);
          uint16_t v = (uint16_t)interesting16[rng_bound(s, sizeof interesting16 / sizeof interesting16[0])];
          data[pos] = (uint8_t)v;
          data[pos + 1] = (uint8_t)(v >> 8);
        } else {
          size_t pos = rng_bound(s, size - 3u);
          uint32_t v = (uint32_t)interesting32[rng_bound(s, sizeof interesting32 / sizeof interesting32[0])];
          memcpy(data + pos, &v, 4);
        }
        break;
      }
      case 7: { /* copy part */
        if (size >= 2) {
          size_t src = rng_bound(s, size);
          size_t len = 1u + rng_bound(s, (size - src < 16u ? size - src : 16u));
          if (size + len <= max_size && (rng_next(s) & 1u)) {
            size_t dst = rng_bound(s, size + 1u);
            memmove(data + dst + len, data + dst, size - dst);
            memmove(data + dst, data + (src >= dst ? src + len : src), len);
            size += len;
          } else if (len <= size) {
            size_t dst = rng_bound(s, size - len + 1u);
            memmove(data + dst, data + src, len);
          }
        }
        break;
      }
      case 8: { /* insert repeated or random chunk (grows structured/TLV inputs rapidly) */
        if (size < max_size) {
          size_t avail = max_size - size;
          size_t rep = 1u + rng_bound(s, avail < 16u ? avail : 16u);
          size_t pos = (rng_next(s) & 1u) ? size : rng_bound(s, size + 1u);
          memmove(data + pos + rep, data + pos, size - pos);
          if (rng_next(s) & 1u) {
            memset(data + pos, (int)(rng_next(s) & 0xffu), rep);
          } else {
            for (size_t k = 0; k < rep; ++k) data[pos + k] = (uint8_t)rng_next(s);
          }
          size += rep;
        }
        break;
      }
      case 9: { /* dictionary + autodict insert/overwrite */
        const uint8_t *tok = NULL;
        size_t tlen = 0;
        if (g_dict_len > 0 && (g_autodict_len == 0 || (rng_next(s) & 1u))) {
          const dict_entry *de = &g_dict[rng_bound(s, g_dict_len)];
          tok = de->bytes;
          tlen = de->len;
        } else if (g_autodict_len > 0) {
          const autodict_entry *ae = &g_autodict[rng_bound(s, g_autodict_len)];
          tok = ae->bytes;
          tlen = ae->len;
        }
        if (tok && tlen > 0 && tlen <= max_size) {
          if (size + tlen <= max_size && (rng_next(s) & 1u)) {
            size_t pos = rng_bound(s, size + 1u);
            memmove(data + pos + tlen, data + pos, size - pos);
            memcpy(data + pos, tok, tlen);
            size += tlen;
          } else if (tlen <= size) {
            size_t pos = rng_bound(s, size - tlen + 1u);
            memcpy(data + pos, tok, tlen);
          }
        }
        break;
      }
      case 10: { /* splice with another corpus entry (reuses g_splice_buf, zero malloc/free) */
        if (g_corpus_len > 1) {
          const corpus_entry *other = &g_corpus[rng_bound(s, g_corpus_len)];
          if (other->size > 0) {
            uint8_t *tmp = NULL;
            bool owned = false;
            if (g_splice_buf && max_size <= g_splice_cap) {
              tmp = g_splice_buf;
            } else {
              tmp = malloc(max_size);
              owned = true;
            }
            if (tmp) {
              size_t n = LLVMFuzzerCustomCrossOver(data, size, other->data, other->size, tmp, max_size,
                                                   (unsigned int)rng_next(s));
              clear_counters();
              if (n > 0 && n <= max_size) {
                memcpy(data, tmp, n);
                size = n;
              }
              if (owned) free(tmp);
            }
          }
        }
        break;
      }
      case 12: { /* auto-token & balanced-span structure mutation */
        if (try_structure_mutate(data, &size, max_size, s)) break;
        /* Fallback to byte arithmetic on purely binary inputs */
        size_t pos = rng_bound(s, size);
        int delta = 1 + (int)(rng_next(s) % 35u);
        if (rng_next(s) & 1u) delta = -delta;
        data[pos] = (uint8_t)((int)data[pos] + delta);
        break;
      }
      default: { /* cmp value injection directly into buffer */
        if (g_cmp_count > 0) {
          const cmp_entry *e = &g_cmp_ring[rng_bound(s, g_cmp_count)];
          uint64_t val = (rng_next(s) & 1u) ? e->b : e->a;
          uint8_t enc[8];
          if (rng_next(s) & 1u) encode_be(val, e->width, enc);
          else encode_le(val, e->width, enc);
          if (e->width <= size) {
            size_t pos = rng_bound(s, size - e->width + 1u);
            memcpy(data + pos, enc, e->width);
          } else if (size + e->width <= max_size) {
            memcpy(data + size, enc, e->width);
            size += e->width;
          }
        }
        break;
      }
    }
  }
  if (g_cfg.only_ascii) enforce_ascii(data, size);
  return size;
}

/* ---------- Corpus & dictionary I/O ---------- */

enum { TF_TOKEN_MAX = 512, TF_TOKEN_MAX_LEN = 64 };
typedef struct {
  uint8_t bytes[TF_TOKEN_MAX_LEN];
  uint8_t len;
  uint32_t hash;
} token_entry;
static token_entry g_tokens[TF_TOKEN_MAX];
static size_t g_token_len = 0;
static size_t g_token_head = 0;

static inline bool is_ident_byte(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

static inline bool is_op_byte(uint8_t c) {
  return c == '=' || c == '!' || c == '<' || c == '>' || c == '&' || c == '|' || c == '+' || c == '-' ||
         c == '*' || c == '/' || c == ':';
}

static inline uint8_t closing_delim(uint8_t open_c) {
  if (open_c == '(') return ')';
  if (open_c == '[') return ']';
  if (open_c == '{') return '}';
  if (open_c == '"') return '"';
  return 0;
}

static uint32_t token_fnv1a(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 16777619u;
  return h;
}

static void token_add(const uint8_t *p, size_t n) {
  if (n < 2u || n > TF_TOKEN_MAX_LEN) return;
  uint32_t h = token_fnv1a(p, n);
  for (size_t i = 0; i < g_token_len; ++i) {
    if (g_tokens[i].hash == h && g_tokens[i].len == n && memcmp(g_tokens[i].bytes, p, n) == 0) return;
  }
  size_t slot = (g_token_len < TF_TOKEN_MAX) ? g_token_len++ : (g_token_head++ % TF_TOKEN_MAX);
  memcpy(g_tokens[slot].bytes, p, n);
  g_tokens[slot].len = (uint8_t)n;
  g_tokens[slot].hash = h;
}

static bool find_balanced_span(const uint8_t *data, size_t size, size_t start, size_t *out_end) {
  if (start >= size) return false;
  uint8_t open_c = data[start];
  uint8_t close_c = closing_delim(open_c);
  if (!close_c) return false;
  size_t lim = start + TF_TOKEN_MAX_LEN;
  if (lim > size) lim = size;
  if (open_c == '"') {
    for (size_t j = start + 1u; j < lim; ++j) {
      if (data[j] == '\\' && j + 1u < lim) {
        ++j;
        continue;
      }
      if (data[j] == '"') {
        *out_end = j + 1u;
        return true;
      }
    }
    return false;
  }
  unsigned depth = 1u;
  for (size_t j = start + 1u; j < lim; ++j) {
    if (data[j] == open_c) {
      if (depth >= 16u) return false;
      ++depth;
    } else if (data[j] == close_c) {
      if (--depth == 0u) {
        *out_end = j + 1u;
        return true;
      }
    }
  }
  return false;
}

static void token_harvest(const uint8_t *data, size_t size) {
  size_t lim = size < 1024u ? size : 1024u;
  unsigned added = 0;
  for (size_t i = 0; i < lim && added < 24u;) {
    uint8_t c = data[i];
    if (is_ident_byte(c)) {
      size_t j = i + 1u;
      while (j < lim && is_ident_byte(data[j]) && j - i < 24u) ++j;
      if (j - i >= 2u) {
        token_add(data + i, j - i);
        ++added;
      }
      i = j;
    } else if (is_op_byte(c)) {
      size_t j = i + 1u;
      while (j < lim && is_op_byte(data[j]) && j - i < 3u) ++j;
      if (j - i >= 2u) {
        token_add(data + i, j - i);
        ++added;
      }
      i = j;
    } else if (closing_delim(c) != 0) {
      size_t end = 0;
      if (find_balanced_span(data, lim, i, &end) && end - i >= 2u && end - i <= TF_TOKEN_MAX_LEN) {
        token_add(data + i, end - i);
        ++added;
      }
      ++i;
    } else {
      ++i;
    }
  }
}

static bool try_structure_mutate(uint8_t *data, size_t *size_io, size_t max_size, uint64_t *s) {
  size_t size = *size_io;
  if (g_token_len == 0 || size < 2u) return false;
  unsigned mode = (unsigned)(rng_next(s) % 3u);
  if (mode == 0u) {
    /* Replace an identifier/number or balanced span with a harvested token */
    size_t probe = rng_bound(s, size);
    size_t st = size, en = size;
    for (size_t off = 0; off < size; ++off) {
      size_t idx = (probe + off) % size;
      if (is_ident_byte(data[idx])) {
        st = idx;
        while (st > 0 && is_ident_byte(data[st - 1u])) --st;
        en = idx + 1u;
        while (en < size && is_ident_byte(data[en]) && en - st < 32u) ++en;
        break;
      }
      if (closing_delim(data[idx]) != 0 && find_balanced_span(data, size, idx, &en)) {
        st = idx;
        break;
      }
    }
    if (st < en) {
      const token_entry *te = &g_tokens[rng_bound(s, g_token_len)];
      size_t old_len = en - st;
      size_t new_len = te->len;
      if (size - old_len + new_len <= max_size) {
        memmove(data + st + new_len, data + en, size - en);
        memcpy(data + st, te->bytes, new_len);
        *size_io = size - old_len + new_len;
        return true;
      }
    }
    return false;
  }
  if (mode == 1u) {
    /* Insert a harvested token at a token boundary */
    const token_entry *te = &g_tokens[rng_bound(s, g_token_len)];
    if (size + te->len > max_size) return false;
    size_t pos = rng_bound(s, size + 1u);
    for (size_t off = 0; off < size; ++off) {
      size_t idx = (pos + off) % size;
      if (!is_ident_byte(data[idx])) {
        pos = idx + 1u;
        break;
      }
    }
    if (pos > size) pos = size;
    memmove(data + pos + te->len, data + pos, size - pos);
    memcpy(data + pos, te->bytes, te->len);
    *size_io = size + te->len;
    return true;
  }
  /* mode == 2: Duplicate or delete a balanced bracket/quote span */
  size_t probe = rng_bound(s, size);
  for (size_t off = 0; off < size; ++off) {
    size_t idx = (probe + off) % size;
    size_t en = 0;
    if (closing_delim(data[idx]) != 0 && find_balanced_span(data, size, idx, &en)) {
      size_t slen = en - idx;
      if ((rng_next(s) & 1u) && size + slen <= max_size) {
        memmove(data + en + slen, data + en, size - en);
        memcpy(data + en, data + idx, slen);
        *size_io = size + slen;
        return true;
      }
      if (size > slen) {
        memmove(data + idx, data + en, size - en);
        *size_io = size - slen;
        return true;
      }
      return false;
    }
  }
  return false;
}

static uint32_t compute_entry_rarity(const corpus_entry *ce) {
  if (g_edge_freq && ce->num_rare_edges > 0) {
    uint32_t r = 16u;
    for (uint8_t ei = 0; ei < ce->num_rare_edges; ++ei) {
      uint32_t eidx = ce->rare_edges[ei];
      if (eidx < g_global_cov_cap) {
        uint16_t f = g_edge_freq[eidx];
        if (f > 0) r += 512u / (uint32_t)f;
      }
    }
    return r;
  }
  uint64_t w = ce->weight ? ce->weight : 1u;
  return w > UINT32_MAX / 16u ? UINT32_MAX : (uint32_t)(w * 16u);
}

static uint64_t corpus_hash64(const uint8_t *data, size_t size) {
  uint64_t h = UINT64_C(14695981039346656037);
  for (size_t i = 0; i < size; ++i) {
    h ^= (uint64_t)data[i];
    h *= UINT64_C(1099511628211);
  }
  return h;
}

static bool corpus_has_input(const uint8_t *data, size_t size) {
  uint64_t h = corpus_hash64(data, size);
  for (size_t i = 0; i < g_corpus_len; ++i) {
    if (g_corpus[i].size == size && g_corpus[i].hash64 == h &&
        (size == 0 || memcmp(g_corpus[i].data, data, size) == 0)) {
      return true;
    }
  }
  return false;
}

static bool corpus_add_mem(const uint8_t *data, size_t size, uint64_t weight) {
  if (g_corpus_len >= TF_MAX_CORPUS) {
    if (!g_corpus_cap_warned) {
      g_corpus_cap_warned = true;
      fprintf(stderr,
              "WARNING: libtf_fuzzer: corpus reached TF_MAX_CORPUS limit (%u); evicting low-weight entries\n",
              (unsigned)TF_MAX_CORPUS);
    }
    uint8_t *copy = malloc(size ? size : 1u);
    if (!copy) return false;
    if (size) memcpy(copy, data, size);
    /* Sample up to 32 existing entries and evict the lowest-value / highest-penalty entry. */
    size_t victim = (size_t)rng_bound(&g_rng, g_corpus_len);
    uint64_t worst_score = UINT64_MAX;
    size_t samples = g_corpus_len < 32u ? g_corpus_len : 32u;
    for (size_t k = 0; k < samples; ++k) {
      size_t idx = (size_t)rng_bound(&g_rng, g_corpus_len);
      corpus_entry *cand = &g_corpus[idx];
      uint64_t sp = cand->slow_penalty ? (uint64_t)cand->slow_penalty : 1u;
      uint64_t w = cand->weight ? cand->weight : 1u;
      uint64_t score = w / sp;
      if (score < worst_score) {
        worst_score = score;
        victim = idx;
      }
    }
    free(g_corpus[victim].data);
    corpus_entry *ce = &g_corpus[victim];
    ce->data = copy;
    ce->size = size;
    ce->hash64 = corpus_hash64(data, size);
    ce->weight = weight ? weight : 1u;
    ce->exec_count = 0;
    ce->num_rare_edges = g_last_rare_count;
    for (uint8_t i = 0; i < g_last_rare_count; ++i) ce->rare_edges[i] = g_last_rare_edges[i];
    ce->cached_rarity = compute_entry_rarity(ce);
    ce->slow_penalty = 1u;
    token_harvest(data, size);
    return true;
  }
  if (g_corpus_len == g_corpus_cap) {
    size_t ncap = g_corpus_cap ? g_corpus_cap * 2u : 64u;
    corpus_entry *grown = realloc(g_corpus, ncap * sizeof *grown);
    if (!grown) return false;
    g_corpus = grown;
    g_corpus_cap = ncap;
  }
  uint8_t *copy = malloc(size ? size : 1u);
  if (!copy) return false;
  if (size) memcpy(copy, data, size);
  corpus_entry *ce = &g_corpus[g_corpus_len];
  ce->data = copy;
  ce->size = size;
  ce->hash64 = corpus_hash64(data, size);
  ce->weight = weight ? weight : 1u;
  ce->exec_count = 0;
  ce->num_rare_edges = g_last_rare_count;
  for (uint8_t i = 0; i < g_last_rare_count; ++i) ce->rare_edges[i] = g_last_rare_edges[i];
  ce->cached_rarity = compute_entry_rarity(ce);
  ce->slow_penalty = 1u;
  ++g_corpus_len;
  token_harvest(data, size);
  return true;
}

static void record_corpus_save_error(const char *dir, int err) {
  ++g_corpus_save_errors;
  if (g_shared_stats) {
    atomic_fetch_add_explicit(&g_shared_stats->corpus_save_errors, 1u, memory_order_relaxed);
  }
  if (!g_corpus_save_warned) {
    g_corpus_save_warned = true;
    fprintf(stderr, "WARNING: libtf_fuzzer: failed to save new corpus unit in '%s' (errno=%d: %s)\n",
            dir, err, strerror(err));
  }
}

static void corpus_save_new_file(const char *dir, const uint8_t *data, size_t size) {
  if (!dir || !dir[0]) return;
  char hex[17];
  hex16_of_sha256(data, size, hex);
  char path[4096];
  int n = snprintf(path, sizeof path, "%s/%s", dir, hex);
  if (n <= 0 || (size_t)n >= sizeof path) {
    record_corpus_save_error(dir, ENAMETOOLONG);
    return;
  }
  /* Write to a hidden dot-temp file (ignored by load_corpus_dir) and publish atomically via link(). */
  char tmp[4096];
  int tn = snprintf(tmp, sizeof tmp, "%s/.tf.tmp.XXXXXX", dir);
  if (tn <= 0 || (size_t)tn >= sizeof tmp) {
    record_corpus_save_error(dir, ENAMETOOLONG);
    return;
  }
  int fd = mkstemp(tmp);
  if (fd < 0) {
    record_corpus_save_error(dir, errno);
    return;
  }
  size_t rem = size;
  const uint8_t *src = data;
  bool ok = true;
  int save_err = 0;
  while (rem > 0) {
    ssize_t w = write(fd, src, rem);
    if (w <= 0) {
      ok = false;
      save_err = errno;
      break;
    }
    src += (size_t)w;
    rem -= (size_t)w;
  }
  if (ok) (void)fchmod(fd, umask_file_mode());
  if (close(fd) != 0) {
    ok = false;
    if (!save_err) save_err = errno;
  }
  if (ok) {
    if (link(tmp, path) != 0 && errno != EEXIST) {
      int dfd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, umask_file_mode());
      if (dfd >= 0) {
        size_t r2 = size;
        const uint8_t *s2 = data;
        bool ok2 = true;
        while (r2 > 0) {
          ssize_t w = write(dfd, s2, r2);
          if (w <= 0) {
            ok2 = false;
            save_err = errno;
            break;
          }
          s2 += (size_t)w;
          r2 -= (size_t)w;
        }
        if (close(dfd) != 0 || !ok2) {
          if (!save_err) save_err = errno;
          unlink(path);
          record_corpus_save_error(dir, save_err);
        }
      } else if (errno != EEXIST) {
        record_corpus_save_error(dir, errno);
      }
    }
  } else {
    record_corpus_save_error(dir, save_err ? save_err : EIO);
  }
  unlink(tmp);
}

static bool read_fd_bounded(int fd, size_t max_len, uint8_t **out_data, size_t *out_size) {
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
  uint8_t *buf = malloc(max_len ? max_len : 1u);
  if (!buf) return false;
  size_t total = 0;
  while (total < max_len) {
    ssize_t r = read(fd, buf + total, max_len - total);
    if (r == 0) break;
    if (r < 0) {
      if (errno == EINTR) continue;
      free(buf);
      return false;
    }
    total += (size_t)r;
  }
  if (total > 0 && total < max_len) {
    uint8_t *shrunk = realloc(buf, total);
    if (shrunk) buf = shrunk;
  }
  *out_data = buf;
  *out_size = total;
  return true;
}

static bool read_file_exact_limit(const char *path, size_t max_len, uint8_t **out_data, size_t *out_size) {
  int fd = open(path, O_RDONLY | O_NONBLOCK);
  if (fd < 0) return false;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    close(fd);
    return false;
  }
  if ((uint64_t)st.st_size > (uint64_t)max_len) {
    close(fd);
    return false;
  }
  size_t cap = (st.st_size > 0) ? ((size_t)st.st_size + 1u) : 4096u;
  if (cap > max_len + 1u) cap = max_len + 1u;
  uint8_t *buf = malloc(cap);
  if (!buf) {
    close(fd);
    return false;
  }
  size_t total = 0;
  for (;;) {
    if (total == cap) {
      if (cap > max_len) {
        free(buf);
        close(fd);
        return false;
      }
      size_t ncap = (cap < (max_len + 1u) / 2u) ? (cap * 2u) : (max_len + 1u);
      uint8_t *grown = realloc(buf, ncap);
      if (!grown) {
        free(buf);
        close(fd);
        return false;
      }
      buf = grown;
      cap = ncap;
    }
    ssize_t r = read(fd, buf + total, cap - total);
    if (r == 0) break;
    if (r < 0) {
      if (errno == EINTR) continue;
      free(buf);
      close(fd);
      return false;
    }
    total += (size_t)r;
    if (total > max_len) {
      free(buf);
      close(fd);
      return false;
    }
  }
  close(fd);
  if (total < cap) {
    uint8_t *shrunk = realloc(buf, total ? total : 1u);
    if (shrunk) buf = shrunk;
  }
  *out_data = buf;
  *out_size = total;
  return true;
}

static bool read_fd_with_policy(int fd, int mode, uint8_t **out_data, size_t *out_size,
                                int *out_action) {
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
    if (out_action) *out_action = TF_LEN_REJECT;
    return false;
  }
  uint64_t fsize = (uint64_t)st.st_size;
  uint64_t hard_cap = (uint64_t)(g_cfg.max_len > TF_REPLAY_HARD_LIMIT ? g_cfg.max_len : TF_REPLAY_HARD_LIMIT);
  int action = tf_input_len_action(mode, fsize, (uint64_t)g_cfg.max_len, g_cfg.max_len_set ? 1 : 0, hard_cap);
  if (out_action) *out_action = action;
  if (action == TF_LEN_REJECT || action == TF_LEN_SKIP) {
    return false;
  }
  size_t limit = (size_t)tf_input_effective_len(action, fsize, (uint64_t)g_cfg.max_len);
  bool ok = false;
  if (action == TF_LEN_ACCEPT) {
    /* Read full file without silent truncation; allocate limit+1 to detect EOF without 2x realloc. */
    size_t cap = (limit < (size_t)hard_cap) ? (size_t)hard_cap : limit;
    size_t alloc_sz = (limit < cap) ? (limit + 1u) : (cap + 1u);
    if (alloc_sz == 0) alloc_sz = 1u;
    uint8_t *buf = malloc(alloc_sz);
    if (buf) {
      size_t total = 0;
      size_t cur_cap = alloc_sz;
      ok = true;
      for (;;) {
        if (total == cur_cap) {
          if (cur_cap > cap) {
            ok = false;
            break;
          }
          size_t ncap = cur_cap < cap ? (cur_cap * 2u) : (cap + 1u);
          if (ncap > cap + 1u) ncap = cap + 1u;
          uint8_t *grown = realloc(buf, ncap);
          if (!grown) {
            ok = false;
            break;
          }
          buf = grown;
          cur_cap = ncap;
        }
        ssize_t r = read(fd, buf + total, cur_cap - total);
        if (r == 0) break;
        if (r < 0) {
          if (errno == EINTR) continue;
          ok = false;
          break;
        }
        total += (size_t)r;
        if (total > cap) {
          ok = false;
          break;
        }
      }
      if (ok && mode == TF_LEN_MODE_MERGE && g_cfg.max_len_set && total > g_cfg.max_len) {
        ok = false;
        if (out_action) *out_action = TF_LEN_SKIP;
      }
      if (ok) {
        *out_data = buf;
        *out_size = total;
      } else {
        free(buf);
      }
    }
  } else {
    ok = read_fd_bounded(fd, limit, out_data, out_size);
  }
  return ok;
}

static bool read_file_with_policy(const char *path, int mode, uint8_t **out_data, size_t *out_size,
                                  int *out_action) {
  int flags = O_RDONLY | O_NONBLOCK;
  if (mode == TF_LEN_MODE_MERGE) flags |= O_NOFOLLOW;
  int fd = open(path, flags);
  if (fd < 0) {
    if (out_action) *out_action = TF_LEN_REJECT;
    return false;
  }
  bool ok = read_fd_with_policy(fd, mode, out_data, out_size, out_action);
  close(fd);
  return ok;
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static bool load_dict(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "TF_FUZZER: cannot open dictionary: %s\n", path);
    return false;
  }
  char line[4096];
  size_t lineno = 0;
  size_t loaded = 0;
  for (;;) {
    size_t llen = 0;
    int ch = EOF;
    bool has_nul = false;
    bool too_long = false;
    while ((ch = fgetc(f)) != EOF) {
      if (ch == '\0') has_nul = true;
      if (llen < sizeof line - 1u) {
        line[llen++] = (char)ch;
      } else {
        too_long = true;
      }
      if (ch == '\n') break;
    }
    if (llen == 0 && ch == EOF) break;
    line[llen] = '\0';
    ++lineno;
    if (has_nul) {
      fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: embedded NUL byte is not allowed\n", path, lineno);
      fclose(f);
      return false;
    }
    if (too_long) {
      fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: line too long\n", path, lineno);
      fclose(f);
      return false;
    }
    char *p = line;
    while (*p == ' ' || *p == '\t' || *p == '\r') ++p;
    if (*p == '\0' || *p == '\n' || *p == '#') continue;
    /* Optional key = prefix before opening quote (non-empty identifier; spaces around '=' allowed) */
    char *q = p;
    if (*q != '"') {
      char *key_start = q;
      while (*q && *q != '=' && *q != '"' && *q != '\n' && *q != '\r' && *q != ' ' && *q != '\t') ++q;
      char *key_end = q;
      while (*q == ' ' || *q == '\t') ++q;
      if (key_end == key_start || *q != '=') {
        fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: expected quoted string or key=\"value\"\n", path, lineno);
        fclose(f);
        return false;
      }
      ++q;
      while (*q == ' ' || *q == '\t') ++q;
      if (*q != '"') {
        fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: expected opening '\"' after '='\n", path, lineno);
        fclose(f);
        return false;
      }
    }
    ++q; /* past opening quote */
    dict_entry tmp;
    tmp.len = 0;
    bool closed = false;
    bool entry_oversize = false;
    while (*q && *q != '\n' && *q != '\r') {
      if (*q == '"') {
        closed = true;
        ++q;
        break;
      }
      uint8_t byte_val = 0;
      if (*q == '\\') {
        ++q;
        if (*q == '\0' || *q == '\n' || *q == '\r') {
          fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: trailing backslash\n", path, lineno);
          fclose(f);
          return false;
        }
        if (*q == 'x') {
          int h1 = q[1] ? hex_val(q[1]) : -1;
          int h2 = (h1 >= 0 && q[2]) ? hex_val(q[2]) : -1;
          if (h1 < 0 || h2 < 0) {
            fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: invalid \\xHH hex escape\n", path, lineno);
            fclose(f);
            return false;
          }
          byte_val = (uint8_t)((h1 << 4) | h2);
          q += 3;
        } else if (*q == '\\' || *q == '"') {
          byte_val = (uint8_t)*q++;
        } else if (*q == 'n') {
          byte_val = (uint8_t)'\n';
          ++q;
        } else if (*q == 'r') {
          byte_val = (uint8_t)'\r';
          ++q;
        } else if (*q == 't') {
          byte_val = (uint8_t)'\t';
          ++q;
        } else {
          fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: unsupported escape '\\%c'\n", path, lineno, *q);
          fclose(f);
          return false;
        }
      } else {
        byte_val = (uint8_t)*q++;
      }
      if (tmp.len >= TF_DICT_ENTRY_MAX) {
        entry_oversize = true;
      } else {
        tmp.bytes[tmp.len++] = byte_val;
      }
    }
    if (!closed) {
      fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: unterminated quoted string\n", path, lineno);
      fclose(f);
      return false;
    }
    while (*q == ' ' || *q == '\t' || *q == '\r') ++q;
    if (*q != '\0' && *q != '\n' && *q != '#') {
      fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: unexpected trailing characters after closing '\"'\n",
              path, lineno);
      fclose(f);
      return false;
    }
    if (entry_oversize) {
      fprintf(stderr, "WARNING: dictionary %s:%zu: skipping entry exceeding %d bytes\n",
              path, lineno, TF_DICT_ENTRY_MAX);
      continue;
    }
    if (tmp.len == 0) {
      fprintf(stderr, "TF_FUZZER: dictionary %s:%zu: empty dictionary entry\n", path, lineno);
      fclose(f);
      return false;
    }
    if (g_dict_len == g_dict_cap) {
      enum { TF_DICT_HARD_CAP = 1u << 20 };
      if (g_dict_cap >= TF_DICT_HARD_CAP) {
        fprintf(stderr, "TF_FUZZER: dictionary exceeds maximum capacity (%u entries): %s\n",
                (unsigned)TF_DICT_HARD_CAP, path);
        fclose(f);
        return false;
      }
      size_t ncap = g_dict_cap ? (g_dict_cap * 2u) : 256u;
      if (ncap > TF_DICT_HARD_CAP) ncap = TF_DICT_HARD_CAP;
      dict_entry *grown = realloc(g_dict, ncap * sizeof *grown);
      if (!grown) {
        fprintf(stderr, "TF_FUZZER: out of memory loading dictionary: %s\n", path);
        fclose(f);
        return false;
      }
      g_dict = grown;
      g_dict_cap = ncap;
    }
    g_dict[g_dict_len++] = tmp;
    ++loaded;
  }
  bool read_err = ferror(f) != 0;
  fclose(f);
  if (read_err) {
    fprintf(stderr, "TF_FUZZER: I/O error reading dictionary: %s\n", path);
    return false;
  }
  if (loaded == 0) {
    fprintf(stderr, "TF_FUZZER: dictionary contains no entries: %s\n", path);
    return false;
  }
  fprintf(stderr, "INFO: loaded %zu dictionary entries from %s\n", loaded, path);
  return true;
}

/* ---------- Execute one input ---------- */

static bool execute_one_ex(const uint8_t *data, size_t size, bool track_cmp, bool commit_cov,
                           bool clamp_to_max_len, uint64_t *out_gained) {
  if (clamp_to_max_len && size > g_cfg.max_len) size = g_cfg.max_len;
  /* Caller's `data` stays alive & untouched while target runs on `exact` -> zero extra memcpy! */
  g_cur_input = data;
  g_cur_size = size;

  /* Place input 16-byte aligned before PROT_NONE guard page (UBSan-safe alignment + OOB guard). */
  uint8_t *exact = NULL;
  bool used_malloc = false;
  if (g_guard_end && size <= g_guard_data_bytes) {
    size_t off = (size_t)tf_aligned_guard_offset((uint64_t)size, (uint64_t)g_guard_data_bytes);
    exact = g_guard_end - off;
    if (off > size) memset(exact + size, 0, off - size);
  } else {
    exact = size ? malloc(size) : malloc(1u);
    if (!exact) {
      g_cur_input = NULL;
      *out_gained = 0;
      return false;
    }
    used_malloc = true;
  }
  if (size) memcpy(exact, data, size);
  if (g_msan_unpoison && exact) {
    g_msan_unpoison(exact, size ? size : 1u);
  }

  if (!commit_cov) clear_counters();
  g_trace_cmps = track_cmp;
  g_vp_enabled = track_cmp && commit_cov && g_cfg.use_value_profile;
  g_vp_pending_len = 0;
  ++g_execs;
  if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
    atomic_store_explicit(&g_shared_stats->worker_execs[g_worker_slot], g_execs, memory_order_relaxed);
  }
  if (g_watchdog_active) {
    atomic_fetch_add_explicit(&g_exec_id, 1u, memory_order_release);
  }
  atomic_signal_fence(memory_order_seq_cst);
  g_in_target = 1;
  if (g_watchdog_active) {
    atomic_store_explicit(&g_in_target_atomic, true, memory_order_release);
  } else if (g_cfg.timeout_sec > 0) {
    alarm(g_cfg.timeout_sec);
  }
  bool track_allocs = (g_lsan_check != NULL && g_lsan_hooks_installed && !g_suppress_child_io);
  if (track_allocs) {
    atomic_store_explicit(&g_target_allocs, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_target_frees, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_in_target_alloc_track, true, memory_order_release);
  }
  uint64_t unit_start = g_track_unit_time ? monotonic_ns() : 0u;
  if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
    atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 1u, memory_order_release);
    if (size <= 65536u) {
      uint64_t s = atomic_load_explicit(&g_shared_stats->active_input_seq[g_worker_slot], memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->active_input_seq[g_worker_slot], s + 1u, memory_order_release);
      g_shared_stats->active_input_len[g_worker_slot] = (uint32_t)size;
      if (size > 0) memcpy(g_shared_stats->active_input_buf[g_worker_slot], exact, size);
      atomic_store_explicit(&g_shared_stats->active_input_seq[g_worker_slot], s + 2u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 1u, memory_order_release);
    } else {
      atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
      atomic_store_explicit(&g_shared_stats->active_input_seq[g_worker_slot], 0u, memory_order_release);
    }
  }
  atomic_store_explicit(&g_in_user_call, 1, memory_order_release);
  atomic_signal_fence(memory_order_seq_cst);
  int ret = LLVMFuzzerTestOneInput(exact, size);
  atomic_signal_fence(memory_order_seq_cst);
  atomic_store_explicit(&g_in_user_call, 0, memory_order_release);
  if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
    atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
    atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
  }
  if (g_track_unit_time) {
    uint64_t t_end = monotonic_ns();
    uint64_t unit_ns = (t_end >= unit_start) ? (t_end - unit_start) : 0u;
    if (unit_ns > g_slowest_unit_ns) {
      g_slowest_unit_ns = unit_ns;
      if (g_shared_stats) {
        uint64_t prev = atomic_load_explicit(&g_shared_stats->slowest_unit_ns, memory_order_relaxed);
        while (prev < unit_ns &&
               !atomic_compare_exchange_weak_explicit(&g_shared_stats->slowest_unit_ns, &prev, unit_ns,
                                                      memory_order_relaxed, memory_order_relaxed)) {}
      }
    }
  }
  uint64_t allocs_now = 0, frees_now = 0;
  if (track_allocs) {
    atomic_store_explicit(&g_in_target_alloc_track, false, memory_order_release);
    allocs_now = atomic_load_explicit(&g_target_allocs, memory_order_relaxed);
    frees_now = atomic_load_explicit(&g_target_frees, memory_order_relaxed);
  }
  if (g_watchdog_active) {
    atomic_store_explicit(&g_in_target_atomic, false, memory_order_relaxed);
  } else if (g_cfg.timeout_sec > 0 || atomic_load_explicit(&g_interrupted, memory_order_relaxed)) {
    alarm(0);
    g_intr_alarm_armed = 0;
  }
  g_trace_cmps = false;
  g_vp_enabled = false;

  /* Check RSS limit BEFORE merging coverage so OOM-rejected inputs never pollute shared -merge=1 bitmaps. */
  if (g_cfg.rss_limit_mb > 0 &&
      (atomic_load_explicit(&g_oom_triggered, memory_order_acquire) || g_execs <= 64u || (g_execs & 63u) == 0)) {
    if (update_rss_kb() > g_cfg.rss_limit_mb * 1024u) {
      if (!g_suppress_child_io &&
          !atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) {
        g_crash_handled = 1;
        g_crash_count = 1;
        int save_err = 0;
        char failed_path[512];
        bool saved = save_artifact_safe_ex("oom", &save_err, failed_path, sizeof failed_path);
        {
          char obuf[sizeof g_saved_artifact + 256u];
          size_t op = 0;
          obuf[0] = '\0';
          (void)append_str_checked(obuf, &op, sizeof obuf - 3u, "TF_FUZZER: oom (rss_kb=");
          (void)append_u64_checked(obuf, &op, sizeof obuf - 3u,
                                   atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed));
          (void)append_str_checked(obuf, &op, sizeof obuf - 3u, ", limit_mb=");
          (void)append_u64_checked(obuf, &op, sizeof obuf - 3u, g_cfg.rss_limit_mb);
          (void)append_str_checked(obuf, &op, sizeof obuf - 3u, ", execs=");
          (void)append_u64_checked(obuf, &op, sizeof obuf - 3u, g_execs);
          (void)append_str_checked(obuf, &op, sizeof obuf - 3u, ", source=rss_polling");
          if (saved) {
            (void)append_str_checked(obuf, &op, sizeof obuf - 3u, ", artifact=");
            (void)append_str_checked(obuf, &op, sizeof obuf - 3u, g_saved_artifact);
          }
          (void)append_str_checked(obuf, &op, sizeof obuf, ")\n");
          write_all_fd(STDERR_FILENO, obuf, op);
        }
        if (!saved && save_err != 0) {
          fprintf(stderr, "TF_FUZZER: warning: failed to save oom artifact '%s' (errno=%d)\n",
                  failed_path, save_err);
        }
        if (g_in_target) print_crash_input_dump_safe(g_cur_input, g_cur_size);
        if (g_shared_stats && !g_shared_stats_flushed) {
          if (g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
      }
      atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
          atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
          g_shared_stats_flushed = true;
        }
        write_summary_safe("oom", TF_EXIT_CRASH, 0);
        write_final_stats_safe();
        _exit(TF_EXIT_CRASH);
      } else if (g_suppress_child_io) {
        _exit(TF_EXIT_CRASH);
      }
    }
  }

  /* Finalize call-1 coverage before any LSan confirmation re-run so counters/VP are never double-counted. */
  uint64_t call1_gained = 0;
  if (ret == -1) {
    g_vp_pending_len = 0;
    if (commit_cov) clear_counters();
  } else {
    call1_gained = commit_cov ? merge_coverage() : count_new_coverage();
  }

  if (track_allocs && allocs_now > frees_now) {
    /* Re-run once (under full timeout/SIGINT watchdog) to filter one-time lazy global caches. */
    bool confirmed_on_rerun = false;
    bool is_replay = !clamp_to_max_len;
    bool should_check = is_replay; /* always check immediately in single-file replay */
    if (!should_check) {
      atomic_store_explicit(&g_target_allocs, 0u, memory_order_relaxed);
      atomic_store_explicit(&g_target_frees, 0u, memory_order_relaxed);
      atomic_store_explicit(&g_in_target_alloc_track, true, memory_order_release);
      if (g_watchdog_active) {
        atomic_fetch_add_explicit(&g_exec_id, 1u, memory_order_release);
        atomic_store_explicit(&g_in_target_atomic, true, memory_order_release);
      } else if (g_cfg.timeout_sec > 0) {
        alarm(g_cfg.timeout_sec);
      }
      if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 1u, memory_order_release);
        if (size <= 65536u) {
          atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 1u, memory_order_release);
        }
      }
      atomic_store_explicit(&g_in_user_call, 1, memory_order_release);
      atomic_signal_fence(memory_order_seq_cst);
      (void)LLVMFuzzerTestOneInput(exact, size);
      atomic_signal_fence(memory_order_seq_cst);
      atomic_store_explicit(&g_in_user_call, 0, memory_order_release);
      if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
      }
      if (g_watchdog_active) {
        atomic_store_explicit(&g_in_target_atomic, false, memory_order_relaxed);
      } else if (g_cfg.timeout_sec > 0 || atomic_load_explicit(&g_interrupted, memory_order_relaxed)) {
        alarm(0);
        g_intr_alarm_armed = 0;
      }
      atomic_store_explicit(&g_in_target_alloc_track, false, memory_order_release);
      clear_counters();
      uint64_t a2 = atomic_load_explicit(&g_target_allocs, memory_order_relaxed);
      uint64_t f2 = atomic_load_explicit(&g_target_frees, memory_order_relaxed);
      if (a2 > f2) {
        confirmed_on_rerun = true;
        should_check = true;
      }
    }
    if (should_check) {
      bool run_lsan_now = is_replay || (g_lsan_checks_done < TF_LSAN_MAX_PER_INPUT_CHECKS);
      if (!run_lsan_now) {
        if (++g_lsan_backoff_skip >= g_lsan_backoff_stride) {
          g_lsan_backoff_skip = 0;
          run_lsan_now = true;
        }
      }
      if (!run_lsan_now) {
        push_lsan_candidate(data, size);
      } else {
        ++g_lsan_checks_done;
        if (g_lsan_check() != 0) {
          if (!atomic_exchange_explicit(&g_crash_in_progress, true, memory_order_acq_rel)) {
            g_crash_handled = 1;
            g_crash_count = 1;
            if (g_shared_stats) {
              atomic_store_explicit(&g_shared_stats->saw_leak, 1u, memory_order_release);
            }
            int save_err = 0;
            char failed_path[512];
            failed_path[0] = '\0';
            bool saved = false;
            bool direct_attr = (g_lsan_skipped_since_clean == 0 &&
                                g_lsan_fallback_count == 0 &&
                                g_lsan_fallback_dropped == 0);
            size_t probe_failures = 0;
            bool unverified_fallback = false;
            if (direct_attr) {
              saved = save_artifact_safe_ex("leak", &save_err, failed_path, sizeof failed_path);
            } else {
              bool prev_seed_valid = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256 &&
                                      atomic_load_explicit(&g_shared_stats->active_seed_valid[g_worker_slot],
                                                           memory_order_acquire) != 0u);
              saved = save_isolated_leak_candidate(data, size, &save_err, failed_path, sizeof failed_path,
                                                   &probe_failures);
              if (!saved && save_err == 0 && g_lsan_skipped_since_clean == 0) {
                /* No backoff inputs were skipped; preserve artifact for stateful/multi-run leaks when single-run probe cannot reproduce. */
                if (prev_seed_valid && g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
                  atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 1u, memory_order_release);
                }
                g_cur_input = data;
                g_cur_size = size;
                g_in_target = 1;
                saved = save_artifact_safe_ex("leak", &save_err, failed_path, sizeof failed_path);
                unverified_fallback = saved;
              }
            }
            fprintf(stderr, "TF_FUZZER: leak (execs=%" PRIu64 "%s%s%s%s)\n",
                    g_execs, (confirmed_on_rerun && direct_attr) ? ", confirmed_on_rerun=1" : "",
                    unverified_fallback ? ", unverified_attr=1" : "",
                    saved ? ", artifact=" : "", saved ? g_saved_artifact : "");
            if (direct_attr || unverified_fallback) print_crash_input_dump_safe(data, size);
            if (!saved && save_err != 0) {
              fprintf(stderr, "TF_FUZZER: warning: failed to save leak artifact '%s' (errno=%d)\n",
                      failed_path, save_err);
            } else if (!saved && !direct_attr) {
              fprintf(stderr,
                      "TF_FUZZER: warning: leak detected during backoff but could not be isolated to a single input (skipped=%zu, dropped=%zu, probe_failures=%zu)\n",
                      g_lsan_skipped_since_clean, g_lsan_dropped_since_clean, probe_failures);
            }
            if (g_shared_stats && !g_shared_stats_flushed) {
              if (g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
      }
      atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
              atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
              g_shared_stats_flushed = true;
            }
            update_rss_kb();
            write_summary_safe("leak", TF_EXIT_CRASH, 0);
            write_final_stats_safe();
            _exit(TF_EXIT_CRASH);
          }
        } else {
          /* Retain recent alloc-imbalanced inputs in the exit-time fallback ring in case
           * per-input conservative LSan scanning missed a leak that exit-time LSan catches. */
          for (size_t ci = 0; ci < g_lsan_cand_count; ++ci) {
            push_lsan_fallback_candidate(g_lsan_cands[ci].data, g_lsan_cands[ci].len, g_lsan_cands[ci].from_seed);
          }
          bool cur_from_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256 &&
                                atomic_load_explicit(&g_shared_stats->active_seed_valid[g_worker_slot],
                                                     memory_order_acquire) != 0u);
          push_lsan_fallback_candidate(data, size, cur_from_seed);
          g_lsan_fallback_dropped += g_lsan_dropped_since_clean;
          clear_lsan_candidates();
          if (!is_replay && g_lsan_checks_done == TF_LSAN_MAX_PER_INPUT_CHECKS) {
            fprintf(stderr, "WARNING: reached per-input LSan check cap (%u); throttling per-input leak checks with exponential backoff\n",
                    (unsigned)TF_LSAN_MAX_PER_INPUT_CHECKS);
          } else if (!is_replay && g_lsan_checks_done > TF_LSAN_MAX_PER_INPUT_CHECKS &&
                     g_lsan_backoff_stride < TF_LSAN_BACKOFF_MAX) {
            g_lsan_backoff_stride *= 2u;
          }
        }
      }
    }
  }
  g_in_target = 0;
  atomic_signal_fence(memory_order_seq_cst);
  g_cur_input = NULL;
  if (used_malloc) free(exact);

  *out_gained = call1_gained;
  return true;
}

static bool execute_one(const uint8_t *data, size_t size, bool track_cmp, uint64_t *out_gained) {
  return execute_one_ex(data, size, track_cmp, true, true, out_gained);
}

/* ---------- Strict CLI parsing (never silently ignore unknown flags) ---------- */

static bool parse_u64(const char *s, uint64_t max_val, uint64_t *out) {
  if (!s || *s < '0' || *s > '9') return false;
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno || !end || *end != '\0' || (uint64_t)v > max_val) return false;
  *out = (uint64_t)v;
  return true;
}

static bool parse_i64(const char *s, int64_t *out) {
  if (!s || (*s != '-' && (*s < '0' || *s > '9'))) return false;
  if (*s == '-' && (s[1] < '0' || s[1] > '9')) return false;
  char *end = NULL;
  errno = 0;
  long long v = strtoll(s, &end, 10);
  if (errno || !end || *end != '\0') return false;
  *out = (int64_t)v;
  return true;
}

static bool parse_bool_flag(const char *s, bool *out) {
  if (strcmp(s, "0") == 0) {
    *out = false;
    return true;
  }
  if (strcmp(s, "1") == 0) {
    *out = true;
    return true;
  }
  return false;
}

static void print_help(const char *prog) {
  fprintf(stderr,
          "libtf_fuzzer %s — Usage: %s [options] [corpus_dir ... | input_file ...]\n"
          "Supported libFuzzer-compatible options:\n"
          "  -runs=N                 Max total executions incl. seeds (-1=unlimited, 0=seeds only; per-worker in -fork)\n"
          "  -max_total_time=N       Max wall-clock seconds (0=unlimited)\n"
          "  -max_len=N              Max input length in bytes (1..%d, default auto >= %d)\n"
          "  -seed=N                 PRNG seed (use 'setarch -R' if target hashes raw pointers)\n"
          "  -timeout=N              Per-input timeout in seconds (0=disable, default 1200)\n"
          "  -reload=N               Reload corpus dir every N seconds (0=disable, default 1)\n"
          "  -rss_limit_mb=N         RSS limit in MiB (0=disable, default 2048)\n"
          "  -malloc_limit_mb=N      Single allocation limit in MiB (0=disable, default=rss_limit_mb)\n"
          "  -artifact_prefix=PATH   Prefix for crash/timeout/leak files (default ./; replay saves only if explicit)\n"
          "  -exact_artifact_path=P  Exact output path for crash/timeout/leak artifact\n"
          "  -print_final_stats=0|1  Print summary stats on exit\n"
          "  -only_ascii=0|1         Restrict generated inputs to printable ASCII\n"
          "  -use_value_profile=0|1  Enable Value Profile feedback (default adaptive: off until 1024 stalled runs)\n"
          "  -strict_flags=0|1       Reject known harmless libFuzzer tuning flags instead of ignoring with warning\n"
          "  -detect_leaks=0|1       Enable per-input LeakSanitizer checks when LSan is linked (default 1)\n"
          "  -merge=0|1              Merge src corpus dirs into first dir without overwriting\n"
          "  -minimize_crash=0|1     Minimize a single crashing input using forked child runs\n"
          "  -cleanse_crash=0|1      Neutralize irrelevant bytes in a crashing input\n"
          "  -ignore_crashes=0|1     Continue fuzzing after crashes (env TF_MAX_RESPAWNS, default 1000)\n"
          "  -fork=N                 Run N parallel workers sharing coverage via mmap\n"
          "  -dict=PATH              Load libFuzzer dictionary file\n"
          "  -tf_summary=PATH        Write structured JSON run summary (O_EXCL, or env TF_SUMMARY_PATH)\n"
          "  -version=1              Print version and exit\n"
          "  -help=1 / -h            Show this help\n"
          "Unknown options are rejected with exit code %d.\n",
          TF_FUZZER_VERSION, prog, TF_MAX_INPUT_LIMIT, TF_DEFAULT_MAX_LEN, TF_EXIT_CONFIG);
}

static bool parse_args(int argc, char **argv) {
  memset(&g_cfg, 0, sizeof g_cfg);
  g_cfg.runs = -1;
  g_cfg.max_total_time = 0;
  g_cfg.max_len = TF_DEFAULT_MAX_LEN;
  g_cfg.timeout_sec = 1200;
  g_cfg.reload_sec = 1;
  g_cfg.rss_limit_mb = 2048;
  g_cfg.malloc_limit_mb = 2048;
  g_cfg.malloc_limit_mb_set = false;
  g_cfg.use_value_profile = false;
  g_cfg.use_value_profile_set = false;
  g_cfg.strict_flags = false;
  g_cfg.detect_leaks = true;
  g_cfg.artifact_prefix = "./";
  g_cfg.summary_path = getenv("TF_SUMMARY_PATH");

  /* Pre-scan -strict_flags so flag ordering does not change strict-mode rejection. */
  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "--") == 0) break;
    if (strncmp(argv[i], "-strict_flags=", 14) == 0) {
      bool sf = false;
      if (parse_bool_flag(argv[i] + 14, &sf)) g_cfg.strict_flags = sf;
    }
  }

  g_cfg.positionals = calloc((size_t)(argc > 0 ? argc : 1), sizeof(const char *));
  if (!g_cfg.positionals) return false;

  bool end_of_flags = false;
  char ignored_buf[512];
  size_t ignored_pos = 0;
  size_t ignored_count = 0;
  bool ignored_trunc = false;
  ignored_buf[0] = '\0';
  for (int i = 1; i < argc; ++i) {
    const char *arg = argv[i];
    if (!end_of_flags && strcmp(arg, "--") == 0) {
      end_of_flags = true;
      continue;
    }
    if (!end_of_flags && arg[0] == '-') {
      const char *eq = strchr(arg, '=');
      if (strcmp(arg, "-h") == 0 || strcmp(arg, "-help") == 0 || strcmp(arg, "--help") == 0) {
        g_cfg.show_help = true;
        continue;
      }
      if (strcmp(arg, "-version") == 0 || strcmp(arg, "--version") == 0) {
        g_cfg.show_version = true;
        continue;
      }
      if (!eq) {
        fprintf(stderr, "TF_FUZZER: unsupported or malformed option: %s (run with -help=1)\n", arg);
        return false;
      }
      size_t klen = (size_t)(eq - (arg + 1));
      const char *key = arg + 1;
      const char *val = eq + 1;
      if (klen == 4 && memcmp(key, "runs", 4) == 0) {
        if (!parse_i64(val, &g_cfg.runs) || g_cfg.runs < -1) {
          fprintf(stderr, "TF_FUZZER: invalid -runs: %s (expected integer >= -1)\n", val);
          return false;
        }
      } else if (klen == 14 && memcmp(key, "max_total_time", 14) == 0) {
        if (!parse_u64(val, UINT64_MAX / UINT64_C(1000000000), &g_cfg.max_total_time)) {
          fprintf(stderr, "TF_FUZZER: invalid -max_total_time: %s (expected integer seconds >= 0)\n", val);
          return false;
        }
      } else if (klen == 7 && memcmp(key, "max_len", 7) == 0) {
        uint64_t ml = 0;
        if (!parse_u64(val, TF_MAX_INPUT_LIMIT, &ml) || ml == 0) {
          fprintf(stderr, "TF_FUZZER: invalid -max_len: %s (valid range 1..%d; omit -max_len for auto sizing)\n",
                  val, TF_MAX_INPUT_LIMIT);
          return false;
        }
        g_cfg.max_len = (size_t)ml;
        g_cfg.max_len_set = true;
      } else if (klen == 4 && memcmp(key, "seed", 4) == 0) {
        if (!parse_u64(val, UINT64_MAX, &g_cfg.seed)) {
          fprintf(stderr, "TF_FUZZER: invalid -seed: %s\n", val);
          return false;
        }
        /* libFuzzer contract: -seed=0 means pick a random seed. */
        g_cfg.seed_set = (g_cfg.seed != 0u);
      } else if (klen == 7 && memcmp(key, "timeout", 7) == 0) {
        uint64_t t = 0;
        if (!parse_u64(val, 86400u, &t)) {
          fprintf(stderr, "TF_FUZZER: invalid -timeout: %s (expected integer seconds 0..86400)\n", val);
          return false;
        }
        g_cfg.timeout_sec = (unsigned)t;
      } else if (klen == 6 && memcmp(key, "reload", 6) == 0) {
        uint64_t rl = 0;
        if (!parse_u64(val, 86400u, &rl)) {
          fprintf(stderr, "TF_FUZZER: invalid -reload: %s (expected integer seconds 0..86400)\n", val);
          return false;
        }
        g_cfg.reload_sec = (unsigned)rl;
      } else if (klen == 12 && memcmp(key, "rss_limit_mb", 12) == 0) {
        if (!parse_u64(val, 1024u * 1024u, &g_cfg.rss_limit_mb)) {
          fprintf(stderr, "TF_FUZZER: invalid -rss_limit_mb: %s\n", val);
          return false;
        }
      } else if (klen == 15 && memcmp(key, "malloc_limit_mb", 15) == 0) {
        if (!parse_u64(val, 1024u * 1024u, &g_cfg.malloc_limit_mb)) {
          fprintf(stderr, "TF_FUZZER: invalid -malloc_limit_mb: %s\n", val);
          return false;
        }
        g_cfg.malloc_limit_mb_set = true;
      } else if (klen == 15 && memcmp(key, "artifact_prefix", 15) == 0) {
        g_cfg.artifact_prefix = val;
        g_cfg.artifact_prefix_set = true;
      } else if (klen == 19 && memcmp(key, "exact_artifact_path", 19) == 0) {
        if (!val[0]) {
          fprintf(stderr, "TF_FUZZER: invalid -exact_artifact_path: empty path\n");
          return false;
        }
        g_cfg.exact_artifact_path = val;
      } else if (klen == 17 && memcmp(key, "print_final_stats", 17) == 0) {
        if (!parse_bool_flag(val, &g_cfg.print_final_stats)) {
          fprintf(stderr, "TF_FUZZER: invalid -print_final_stats: %s\n", val);
          return false;
        }
      } else if (klen == 10 && memcmp(key, "only_ascii", 10) == 0) {
        if (!parse_bool_flag(val, &g_cfg.only_ascii)) {
          fprintf(stderr, "TF_FUZZER: invalid -only_ascii: %s\n", val);
          return false;
        }
      } else if (klen == 17 && memcmp(key, "use_value_profile", 17) == 0) {
        if (!parse_bool_flag(val, &g_cfg.use_value_profile)) {
          fprintf(stderr, "TF_FUZZER: invalid -use_value_profile: %s\n", val);
          return false;
        }
        g_cfg.use_value_profile_set = true;
      } else if (klen == 12 && memcmp(key, "strict_flags", 12) == 0) {
        bool parsed_sf = false;
        if (!parse_bool_flag(val, &parsed_sf)) {
          fprintf(stderr, "TF_FUZZER: invalid -strict_flags: %s\n", val);
          return false;
        }
        /* Keep final value from pre-scan so flag ordering never changes strict rejection. */
      } else if (klen == 19 && memcmp(key, "create_missing_dirs", 19) == 0) {
        if (!parse_bool_flag(val, &g_cfg.create_missing_dirs)) {
          fprintf(stderr, "TF_FUZZER: invalid -create_missing_dirs: %s\n", val);
          return false;
        }
      } else if (klen == 12 && memcmp(key, "detect_leaks", 12) == 0) {
        if (!parse_bool_flag(val, &g_cfg.detect_leaks)) {
          fprintf(stderr, "TF_FUZZER: invalid -detect_leaks: %s\n", val);
          return false;
        }
      } else if (klen == 5 && memcmp(key, "merge", 5) == 0) {
        if (!parse_bool_flag(val, &g_cfg.merge)) {
          fprintf(stderr, "TF_FUZZER: invalid -merge: %s\n", val);
          return false;
        }
      } else if (klen == 14 && memcmp(key, "minimize_crash", 14) == 0) {
        if (!parse_bool_flag(val, &g_cfg.minimize_crash)) {
          fprintf(stderr, "TF_FUZZER: invalid -minimize_crash: %s\n", val);
          return false;
        }
      } else if (klen == 13 && memcmp(key, "cleanse_crash", 13) == 0) {
        if (!parse_bool_flag(val, &g_cfg.cleanse_crash)) {
          fprintf(stderr, "TF_FUZZER: invalid -cleanse_crash: %s\n", val);
          return false;
        }
      } else if (klen == 14 && memcmp(key, "ignore_crashes", 14) == 0) {
        if (!parse_bool_flag(val, &g_cfg.ignore_crashes)) {
          fprintf(stderr, "TF_FUZZER: invalid -ignore_crashes: %s\n", val);
          return false;
        }
      } else if (klen == 4 && memcmp(key, "fork", 4) == 0) {
        uint64_t fw = 0;
        if (!parse_u64(val, 256u, &fw)) {
          fprintf(stderr, "TF_FUZZER: invalid -fork: %s (valid range 0..256)\n", val);
          return false;
        }
        g_cfg.fork_workers = (unsigned)fw;
      } else if (klen == 4 && memcmp(key, "dict", 4) == 0) {
        if (!val[0]) {
          fprintf(stderr, "TF_FUZZER: invalid -dict: empty path\n");
          return false;
        }
        g_cfg.dict_path = val;
      } else if (klen == 10 && memcmp(key, "tf_summary", 10) == 0) {
        if (!val[0]) {
          fprintf(stderr, "TF_FUZZER: invalid -tf_summary: empty path\n");
          return false;
        }
        g_cfg.summary_path = val;
      } else if (klen == 7 && memcmp(key, "version", 7) == 0) {
        if (!parse_bool_flag(val, &g_cfg.show_version)) {
          fprintf(stderr, "TF_FUZZER: invalid -version: %s\n", val);
          return false;
        }
      } else if (klen == 4 && memcmp(key, "help", 4) == 0) {
        if (!parse_bool_flag(val, &g_cfg.show_help)) {
          fprintf(stderr, "TF_FUZZER: invalid -help: %s\n", val);
          return false;
        }
      } else {
        if ((klen == 4 && memcmp(key, "jobs", 4) == 0) ||
            (klen == 7 && memcmp(key, "workers", 7) == 0)) {
          fprintf(stderr, "TF_FUZZER: unsupported option: %s (hint: use -fork=N for parallel fuzzing)\n", arg);
        } else {
          static const char *const harmless_lf[] = {
            "len_control", "reduce_inputs", "verbosity", "entropic",
            "close_fd_mask", "shuffle", "print_pcs", "print_coverage",
            "report_slow_units",
            "entropic_feature_frequency_threshold", "entropic_number_of_rarest_features"
          };
          for (size_t j = 0; j < sizeof harmless_lf / sizeof harmless_lf[0]; ++j) {
            if (klen == strlen(harmless_lf[j]) && !memcmp(key, harmless_lf[j], klen)) {
              if (!g_cfg.strict_flags) {
                size_t alen = strlen(arg);
                size_t sep = (ignored_count > 0) ? 2u : 0u;
                if (!ignored_trunc && ignored_pos + sep + alen + 6u < sizeof ignored_buf) {
                  if (sep) {
                    ignored_buf[ignored_pos++] = ',';
                    ignored_buf[ignored_pos++] = ' ';
                  }
                  memcpy(ignored_buf + ignored_pos, arg, alen);
                  ignored_pos += alen;
                  ignored_buf[ignored_pos] = '\0';
                } else if (!ignored_trunc) {
                  if (ignored_count > 0 && ignored_pos + 5u < sizeof ignored_buf) {
                    memcpy(ignored_buf + ignored_pos, ", ...", 5u);
                    ignored_pos += 5u;
                  } else if (ignored_pos + 3u < sizeof ignored_buf) {
                    memcpy(ignored_buf + ignored_pos, "...", 3u);
                    ignored_pos += 3u;
                  }
                  ignored_buf[ignored_pos] = '\0';
                  ignored_trunc = true;
                }
                ++ignored_count;
                goto next_arg;
              }
              fprintf(stderr, "TF_FUZZER: unsupported option: %s (rejected by -strict_flags=1)\n", arg);
              return false;
            }
          }
          fprintf(stderr, "TF_FUZZER: unsupported option: %s (run with -help=1)\n", arg);
        }
        return false;
      }
next_arg:;
    } else {
      g_cfg.positionals[g_cfg.num_positionals++] = arg;
    }
  }
  if (!g_cfg.malloc_limit_mb_set) {
    g_cfg.malloc_limit_mb = g_cfg.rss_limit_mb;
  }
  if (ignored_count == 1u) {
    fprintf(stderr, "WARNING: ignoring libFuzzer compatibility option: %s (pass -strict_flags=1 to reject)\n",
            ignored_buf);
  } else if (ignored_count > 1u) {
    fprintf(stderr, "WARNING: ignoring libFuzzer compatibility options (%zu): %s (pass -strict_flags=1 to reject)\n",
            ignored_count, ignored_buf);
  }
  return true;
}

static bool is_dir_path(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool is_reg_path(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int cmp_str_ptr(const void *a, const void *b) {
  const char *sa = *(const char *const *)a;
  const char *sb = *(const char *const *)b;
  return strcmp(sa, sb);
}

static bool is_bad_seed_hash(const uint8_t h[16]) {
  if (!g_shared_stats) return false;
  uint32_t cnt = atomic_load_explicit(&g_shared_stats->bad_seed_count, memory_order_acquire);
  if (cnt > TF_BAD_SEED_MAX) cnt = TF_BAD_SEED_MAX;
  for (uint32_t i = 0; i < cnt; ++i) {
    if (memcmp(g_shared_stats->bad_seed_hashes[i], h, 16u) == 0) return true;
  }
  return false;
}

static bool is_done_seed_hash(const uint8_t h[16]) {
  if (!g_shared_stats) return false;
  uint32_t cnt = atomic_load_explicit(&g_shared_stats->done_seed_count, memory_order_acquire);
  if (cnt > TF_BAD_SEED_MAX) cnt = TF_BAD_SEED_MAX;
  for (uint32_t i = 0; i < cnt; ++i) {
    if (atomic_load_explicit(&g_shared_stats->done_seed_ready[i], memory_order_acquire) != 0u &&
        memcmp(g_shared_stats->done_seed_hashes[i], h, 16u) == 0) {
      return true;
    }
  }
  return false;
}

static void record_done_seed_hash(const uint8_t h[16]) {
  if (!g_shared_stats) return;
  if (is_done_seed_hash(h)) return;
  uint32_t idx = atomic_fetch_add_explicit(&g_shared_stats->done_seed_count, 1u, memory_order_acq_rel);
  if (idx < TF_BAD_SEED_MAX) {
    memcpy(g_shared_stats->done_seed_hashes[idx], h, 16u);
    atomic_store_explicit(&g_shared_stats->done_seed_ready[idx], 1u, memory_order_release);
  }
}

static bool record_bad_seed_hash(const uint8_t h[16]) {
  if (!g_shared_stats) return false;
  uint32_t cnt = atomic_load_explicit(&g_shared_stats->bad_seed_count, memory_order_acquire);
  if (cnt > TF_BAD_SEED_MAX) cnt = TF_BAD_SEED_MAX;
  for (uint32_t i = 0; i < cnt; ++i) {
    if (memcmp(g_shared_stats->bad_seed_hashes[i], h, 16u) == 0) return true;
  }
  if (cnt < TF_BAD_SEED_MAX) {
    memcpy(g_shared_stats->bad_seed_hashes[cnt], h, 16u);
    atomic_store_explicit(&g_shared_stats->bad_seed_count, cnt + 1u, memory_order_release);
    return true;
  }
  return false;
}

static void compute_seed_hash16(const uint8_t *data, size_t sz, uint8_t out[16]) {
  uint8_t full[32];
  sha256_bytes(data, sz, full);
  memcpy(out, full, 16u);
}

static void extract_parent_dir(const char *path, char *out, size_t cap) {
  const char *slash = strrchr(path, '/');
  if (!slash) {
    snprintf(out, cap, ".");
  } else if (slash == path) {
    snprintf(out, cap, "/");
  } else {
    size_t len = (size_t)(slash - path);
    if (len >= cap) len = cap - 1u;
    memcpy(out, path, len);
    out[len] = '\0';
  }
}

static bool check_parent_dir_writable(const char *opt_name, const char *path) {
  char parent[4096];
  extract_parent_dir(path, parent, sizeof parent);
  struct stat pst;
  if (stat(parent, &pst) != 0) {
    fprintf(stderr, "TF_FUZZER: %s parent directory does not exist: %s (errno=%d)\n", opt_name, parent, errno);
    return false;
  }
  if (!S_ISDIR(pst.st_mode)) {
    fprintf(stderr, "TF_FUZZER: %s parent path is not a directory: %s\n", opt_name, parent);
    return false;
  }
  if (access(parent, W_OK | X_OK) != 0) {
    fprintf(stderr, "TF_FUZZER: %s parent directory is not writable: %s (errno=%d)\n", opt_name, parent, errno);
    return false;
  }
  return true;
}

static bool paths_resolve_same_target(const char *p1, const char *p2) {
  if (strcmp(p1, p2) == 0) return true;
  char d1[4096], d2[4096];
  extract_parent_dir(p1, d1, sizeof d1);
  extract_parent_dir(p2, d2, sizeof d2);
  char r1[4096], r2[4096];
  if (!realpath(d1, r1) || !realpath(d2, r2)) return false;
  if (strcmp(r1, r2) != 0) return false;
  const char *b1 = strrchr(p1, '/');
  const char *b2 = strrchr(p2, '/');
  b1 = b1 ? (b1 + 1) : p1;
  b2 = b2 ? (b2 + 1) : p2;
  return strcmp(b1, b2) == 0;
}

/* Returns 0 on success, 1 if -tf_summary itself is invalid, 2 if artifact path is invalid. */
static int preflight_output_paths(void) {
  if (g_cfg.summary_path && g_cfg.summary_path[0]) {
    size_t slen = strlen(g_cfg.summary_path);
    if (slen >= 4096u || g_cfg.summary_path[slen - 1u] == '/') {
      fprintf(stderr, "TF_FUZZER: invalid -tf_summary path: %s\n", g_cfg.summary_path);
      return 1;
    }
    struct stat st;
    if (lstat(g_cfg.summary_path, &st) == 0) {
      const char *reason = S_ISLNK(st.st_mode) ? "symlink" : S_ISDIR(st.st_mode) ? "directory" : "already exists";
      fprintf(stderr, "TF_FUZZER: -tf_summary path %s (refusing to overwrite): %s\n", reason, g_cfg.summary_path);
      return 1;
    } else if (errno != ENOENT) {
      fprintf(stderr, "TF_FUZZER: cannot access -tf_summary path: %s (errno=%d)\n", g_cfg.summary_path, errno);
      return 1;
    }
    if (!check_parent_dir_writable("-tf_summary", g_cfg.summary_path)) return 1;
  }

  if (g_cfg.exact_artifact_path && g_cfg.exact_artifact_path[0]) {
    size_t elen = strlen(g_cfg.exact_artifact_path);
    if (elen >= sizeof g_saved_artifact || g_cfg.exact_artifact_path[elen - 1u] == '/') {
      fprintf(stderr, "TF_FUZZER: invalid -exact_artifact_path: %s\n", g_cfg.exact_artifact_path);
      return 2;
    }
    struct stat st;
    if (lstat(g_cfg.exact_artifact_path, &st) == 0) {
      if (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode)) {
        fprintf(stderr, "TF_FUZZER: -exact_artifact_path is a %s: %s\n",
                S_ISLNK(st.st_mode) ? "symlink" : "directory", g_cfg.exact_artifact_path);
        return 2;
      }
    } else if (errno != ENOENT) {
      fprintf(stderr, "TF_FUZZER: cannot access -exact_artifact_path: %s (errno=%d)\n",
              g_cfg.exact_artifact_path, errno);
      return 2;
    }
    if (!check_parent_dir_writable("-exact_artifact_path", g_cfg.exact_artifact_path)) return 2;
    if (g_cfg.summary_path && g_cfg.summary_path[0] &&
        paths_resolve_same_target(g_cfg.summary_path, g_cfg.exact_artifact_path)) {
      fprintf(stderr, "TF_FUZZER: -tf_summary and -exact_artifact_path must not refer to the same file: %s\n",
              g_cfg.exact_artifact_path);
      return 1;
    }
  }
  if (g_cfg.artifact_prefix_set && !g_cfg.merge) {
    const char *prefix = (g_cfg.artifact_prefix && g_cfg.artifact_prefix[0]) ? g_cfg.artifact_prefix : "./";
    if (strlen(prefix) + 36u >= sizeof g_saved_artifact) {
      fprintf(stderr, "TF_FUZZER: -artifact_prefix too long: %s\n", prefix);
      return 2;
    }
    if (!check_parent_dir_writable("-artifact_prefix", prefix)) return 2;
  }
  return 0;
}

enum { TF_MAX_CORPUS_DEPTH = 32 };

static void scan_corpus_max_seed_size_fd(int dfd, unsigned depth, uint64_t *max_sz) {
  if (depth >= TF_MAX_CORPUS_DEPTH) {
    close(dfd);
    return;
  }
  DIR *dp = fdopendir(dfd);
  if (!dp) {
    close(dfd);
    return;
  }
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) {
    if (de->d_name[0] == '.') continue;
    struct stat fst;
    if (fstatat(dfd, de->d_name, &fst, AT_SYMLINK_NOFOLLOW) != 0) continue;
    if (S_ISREG(fst.st_mode)) {
      if (fst.st_size > 0 && (uint64_t)fst.st_size > *max_sz) *max_sz = (uint64_t)fst.st_size;
    } else if (S_ISDIR(fst.st_mode)) {
      int subfd = openat(dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (subfd >= 0) scan_corpus_max_seed_size_fd(subfd, depth + 1u, max_sz);
    }
  }
  closedir(dp);
}

static uint64_t scan_corpus_max_seed_size(void) {
  uint64_t max_sz = 0;
  for (size_t i = 0; i < g_cfg.num_positionals; ++i) {
    const char *p = g_cfg.positionals[i];
    struct stat st;
    if (stat(p, &st) != 0) continue;
    if (S_ISREG(st.st_mode)) {
      if (st.st_size > 0 && (uint64_t)st.st_size > max_sz) max_sz = (uint64_t)st.st_size;
    } else if (S_ISDIR(st.st_mode)) {
      int dfd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (dfd >= 0) scan_corpus_max_seed_size_fd(dfd, 0u, &max_sz);
    }
  }
  return max_sz;
}

static size_t count_corpus_dir_files_fd(int dfd, unsigned depth) {
  if (depth >= TF_MAX_CORPUS_DEPTH) {
    close(dfd);
    return 0;
  }
  DIR *dp = fdopendir(dfd);
  if (!dp) {
    close(dfd);
    return 0;
  }
  size_t n = 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) {
    if (de->d_name[0] == '.') continue;
    struct stat st;
    if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
    if (S_ISREG(st.st_mode)) {
      ++n;
    } else if (S_ISDIR(st.st_mode)) {
      int subfd = openat(dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (subfd >= 0) n += count_corpus_dir_files_fd(subfd, depth + 1u);
    }
  }
  closedir(dp);
  return n;
}

static size_t count_corpus_dir_files(const char *dir) {
  if (!dir || !dir[0]) return 0;
  int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return 0;
  return count_corpus_dir_files_fd(dfd, 0u);
}

static size_t g_seeds_total_loaded = 0;
static uint64_t g_seeds_total_bytes = 0;
static size_t g_seeds_gained_cov = 0;
static size_t g_seeds_clamped = 0;
static size_t g_seeds_skipped = 0;
static size_t g_seeds_bad_skipped = 0;

typedef struct {
  size_t total;
  size_t hidden;
  size_t symlink;
  size_t nonreg;
  size_t unreadable;
  size_t too_deep;
  char sample[128];
} corpus_skip_stats;

static void record_corpus_skip(corpus_skip_stats *st, size_t *field, const char *name) {
  ++st->total;
  ++(*field);
  if (!st->sample[0] && name && name[0]) {
    size_t n = strlen(name);
    if (n >= sizeof st->sample) n = sizeof st->sample - 1u;
    for (size_t i = 0; i < n; ++i) {
      unsigned char ch = (unsigned char)name[i];
      st->sample[i] = (ch < 0x20u || ch == 0x7fu) ? '?' : (char)ch;
    }
    st->sample[n] = '\0';
  }
}

static void emit_corpus_skip_warning(const char *dir, const corpus_skip_stats *st) {
  if (!st || st->total == 0) return;
  fprintf(stderr,
          "WARNING: corpus '%s': skipped %zu symlink/non-regular/unreadable/too-deep/hidden entries"
          " (hidden=%zu, symlink=%zu, nonreg=%zu, unreadable=%zu, too_deep=%zu%s%s%s)\n",
          dir, st->total, st->hidden, st->symlink, st->nonreg, st->unreadable, st->too_deep,
          st->sample[0] ? ", e.g. '" : "", st->sample[0] ? st->sample : "", st->sample[0] ? "'" : "");
}

static bool load_corpus_dir_fd(int dfd, uint64_t deadline_ns, unsigned depth, corpus_skip_stats *sk) {
  if (depth >= TF_MAX_CORPUS_DEPTH) {
    close(dfd);
    record_corpus_skip(sk, &sk->too_deep, "<max-depth>");
    return true;
  }
  DIR *dp = fdopendir(dfd);
  if (!dp) {
    close(dfd);
    record_corpus_skip(sk, &sk->unreadable, "<dir>");
    return true;
  }
  char **names = NULL;
  size_t count = 0, cap = 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL && !g_interrupted) {
    if (deadline_ns && monotonic_ns() >= deadline_ns) break;
    if (de->d_name[0] == '.') {
      if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0 &&
          strncmp(de->d_name, ".tf.tmp.", 8u) != 0 &&
          strncmp(de->d_name, ".tf-tmp-", 8u) != 0) {
        record_corpus_skip(sk, &sk->hidden, de->d_name);
      }
      continue;
    }
    if (count == cap) {
      size_t ncap = cap ? cap * 2u : 64u;
      char **grown = realloc(names, ncap * sizeof *grown);
      if (!grown) {
        closedir(dp);
        for (size_t i = 0; i < count; ++i) free(names[i]);
        free(names);
        return false;
      }
      names = grown;
      cap = ncap;
    }
    size_t nlen = strlen(de->d_name);
    names[count] = malloc(nlen + 1u);
    if (!names[count]) {
      closedir(dp);
      for (size_t i = 0; i < count; ++i) free(names[i]);
      free(names);
      return false;
    }
    memcpy(names[count], de->d_name, nlen + 1u);
    ++count;
  }
  if (count > 1) qsort(names, count, sizeof *names, cmp_str_ptr);

  for (size_t i = 0; i < count && !g_interrupted; ++i) {
    if (g_is_respawned_worker && g_cfg.runs > 0 && g_execs >= (uint64_t)g_cfg.runs) break;
    if (deadline_ns && monotonic_ns() >= deadline_ns) break;
    struct stat st;
    if (fstatat(dfd, names[i], &st, AT_SYMLINK_NOFOLLOW) != 0) {
      record_corpus_skip(sk, &sk->unreadable, names[i]);
      continue;
    }
    if (S_ISLNK(st.st_mode)) {
      record_corpus_skip(sk, &sk->symlink, names[i]);
      continue;
    }
    if (S_ISDIR(st.st_mode)) {
      int subfd = openat(dfd, names[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (subfd < 0) {
        record_corpus_skip(sk, &sk->unreadable, names[i]);
        continue;
      }
      bool rok = load_corpus_dir_fd(subfd, deadline_ns, depth + 1u, sk);
      if (!rok) {
        for (size_t j = 0; j < count; ++j) free(names[j]);
        free(names);
        closedir(dp);
        return false;
      }
      continue;
    }
    if (!S_ISREG(st.st_mode)) {
      record_corpus_skip(sk, &sk->nonreg, names[i]);
      continue;
    }
    bool track_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256);
    int fd = openat(dfd, names[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
      uint8_t *data = NULL;
      size_t sz = 0;
      int action = 0;
      if (read_fd_with_policy(fd, TF_LEN_MODE_CORPUS, &data, &sz, &action)) {
        if (action == TF_LEN_CLAMP) ++g_seeds_clamped;
        uint8_t sh[16];
        if (track_seed) {
          compute_seed_hash16(data, sz, sh);
          if (is_bad_seed_hash(sh)) {
            ++g_seeds_bad_skipped;
            free(data);
            close(fd);
            continue;
          }
          if (g_is_respawned_worker && is_done_seed_hash(sh)) {
            /* Restore already-executed healthy seed into local corpus without spending -runs budget. */
            ++g_seeds_total_loaded;
            g_seeds_total_bytes += (uint64_t)sz;
            corpus_add_mem(data, sz, 1u);
            free(data);
            close(fd);
            continue;
          }
          memcpy(g_shared_stats->active_seed_hash[g_worker_slot], sh, 16u);
          atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 1u, memory_order_release);
        }
        uint64_t gained = 0;
        bool ok = execute_one(data, sz, true, &gained);
        if (track_seed) {
          atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 0u, memory_order_release);
          if (ok) record_done_seed_hash(sh);
        }
        if (ok) {
          ++g_seeds_total_loaded;
          g_seeds_total_bytes += (uint64_t)sz;
          if (gained > 0) ++g_seeds_gained_cov;
          corpus_add_mem(data, sz, gained ? gained + 1u : 1u);
        }
        free(data);
      } else if (action == TF_LEN_SKIP) {
        ++g_seeds_skipped;
      } else {
        record_corpus_skip(sk, &sk->unreadable, names[i]);
      }
      close(fd);
    } else {
      record_corpus_skip(sk, &sk->unreadable, names[i]);
    }
  }
  for (size_t i = 0; i < count; ++i) free(names[i]);
  free(names);
  closedir(dp);
  return true;
}

static bool load_corpus_dir(const char *dir, uint64_t deadline_ns) {
  int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    fprintf(stderr, "TF_FUZZER: cannot open corpus dir: %s\n", dir);
    return false;
  }
  corpus_skip_stats sk;
  memset(&sk, 0, sizeof sk);
  bool ok = load_corpus_dir_fd(dfd, deadline_ns, 0u, &sk);
  if (ok && sk.total > 0 && !g_is_child) {
    emit_corpus_skip_warning(dir, &sk);
  }
  return ok;
}

static void reload_corpus_dir(const char *dir, uint64_t deadline_ns,
                              time_t *last_mtime_sec, long *last_mtime_nsec, bool *has_mtime) {
  if (!dir || !dir[0]) return;
  struct stat dst;
  if (stat(dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) return;
#if defined(__APPLE__)
  time_t cur_sec = dst.st_mtimespec.tv_sec;
  long cur_nsec = dst.st_mtimespec.tv_nsec;
#else
  time_t cur_sec = dst.st_mtim.tv_sec;
  long cur_nsec = dst.st_mtim.tv_nsec;
#endif
  if (*has_mtime && cur_sec == *last_mtime_sec && cur_nsec == *last_mtime_nsec) return;
  *last_mtime_sec = cur_sec;
  *last_mtime_nsec = cur_nsec;
  *has_mtime = true;

  int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return;
  DIR *dp = fdopendir(dfd);
  if (!dp) {
    close(dfd);
    return;
  }
  struct dirent *de;
  while (!g_interrupted && (de = readdir(dp)) != NULL) {
    if (g_cfg.runs >= 0 && g_execs >= (uint64_t)g_cfg.runs) break;
    if (deadline_ns && monotonic_ns() >= deadline_ns) break;
    if (de->d_name[0] == '.') continue;
    struct stat est;
    if (fstatat(dfd, de->d_name, &est, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(est.st_mode)) continue;
    int fd = openat(dfd, de->d_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) continue;
    uint8_t *data = NULL;
    size_t sz = 0;
    int action = 0;
    bool read_ok = read_fd_with_policy(fd, TF_LEN_MODE_CORPUS, &data, &sz, &action);
    close(fd);
    if (!read_ok) continue;
    if (corpus_has_input(data, sz)) {
      free(data);
      continue;
    }
    uint8_t sh[16];
    bool track_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256);
    if (track_seed) {
      compute_seed_hash16(data, sz, sh);
      if (is_bad_seed_hash(sh)) {
        free(data);
        continue;
      }
      memcpy(g_shared_stats->active_seed_hash[g_worker_slot], sh, 16u);
      atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 1u, memory_order_release);
    }
    uint64_t gained = 0;
    bool ok = execute_one(data, sz, true, &gained);
    if (track_seed) {
      atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 0u, memory_order_release);
    }
    if (ok && gained > 0) {
      corpus_add_mem(data, sz, g_last_rarity_score ? g_last_rarity_score : (gained + 1u));
    }
    free(data);
  }
  closedir(dp);
}

/* Sanitize a path for stderr logging by replacing control characters / newlines with '?'. */
static void sanitize_log_path(const char *src, char *dst, size_t dst_cap) {
  if (!dst || dst_cap == 0) return;
  if (!src) {
    dst[0] = '\0';
    return;
  }
  size_t j = 0;
  for (size_t i = 0; src[i] != '\0' && j + 1u < dst_cap; ++i) {
    unsigned char c = (unsigned char)src[i];
    dst[j++] = (c < 0x20u || c == 0x7fu) ? '?' : (char)c;
  }
  dst[j] = '\0';
}

/* Write fully to a hidden dot-temp sibling file and publish atomically via link() without replacing existing path. */
static bool save_file_excl(const char *path, const uint8_t *data, size_t size, int *out_errno) {
  const char *slash = strrchr(path, '/');
  size_t plen = strlen(path);
  char *tmp = malloc(plen + 32u);
  if (!tmp) {
    if (out_errno) *out_errno = ENOMEM;
    return false;
  }
  if (slash) {
    size_t dlen = (size_t)(slash - path + 1);
    snprintf(tmp, plen + 32u, "%.*s.tf.tmp.XXXXXX", (int)dlen, path);
  } else {
    snprintf(tmp, plen + 32u, ".tf.tmp.XXXXXX");
  }
  int fd = mkstemp(tmp);
  if (fd < 0) {
    if (out_errno) *out_errno = errno;
    free(tmp);
    return false;
  }
  size_t rem = size;
  const uint8_t *src = data;
  bool ok = true;
  while (rem > 0) {
    ssize_t w = write(fd, src, rem);
    if (w <= 0) {
      ok = false;
      if (out_errno) *out_errno = errno;
      break;
    }
    src += (size_t)w;
    rem -= (size_t)w;
  }
  if (ok) (void)fchmod(fd, umask_file_mode());
  if (close(fd) != 0) {
    ok = false;
    if (out_errno) *out_errno = errno;
  }
  if (ok) {
    if (link(tmp, path) != 0) {
      int lerr = errno;
      if (lerr == EXDEV || lerr == EPERM || lerr == EOPNOTSUPP || lerr == ENOSYS || lerr == EMLINK) {
        int dfd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, umask_file_mode());
        if (dfd >= 0) {
          size_t r2 = size;
          const uint8_t *s2 = data;
          bool ok2 = true;
          while (r2 > 0) {
            ssize_t w = write(dfd, s2, r2);
            if (w <= 0) {
              ok2 = false;
              if (out_errno) *out_errno = errno;
              break;
            }
            s2 += (size_t)w;
            r2 -= (size_t)w;
          }
          if (close(dfd) != 0) {
            ok2 = false;
            if (out_errno) *out_errno = errno;
          }
          if (!ok2) {
            unlink(path);
            ok = false;
          }
        } else {
          ok = false;
          if (out_errno) *out_errno = errno;
        }
      } else {
        ok = false;
        if (out_errno) *out_errno = lerr;
      }
    }
  }
  unlink(tmp);
  free(tmp);
  return ok;
}

static bool file_equals_bytes(const char *path, const uint8_t *data, size_t size) {
  uint8_t *existing = NULL;
  size_t esz = 0;
  if (!read_file_exact_limit(path, size, &existing, &esz)) return false;
  bool eq = (esz == size) && (size == 0 || memcmp(existing, data, size) == 0);
  free(existing);
  return eq;
}

typedef struct {
  size_t size;
  char *path;
} merge_item;

static int cmp_merge_item(const void *a, const void *b) {
  const merge_item *ia = (const merge_item *)a;
  const merge_item *ib = (const merge_item *)b;
  if (ia->size < ib->size) return -1;
  if (ia->size > ib->size) return 1;
  return strcmp(ia->path, ib->path);
}

static bool collect_dir_items_fd(int dfd, const char *dir, uint64_t deadline_ns, unsigned depth,
                                 merge_item **items, size_t *len, size_t *cap, corpus_skip_stats *sk,
                                 bool *out_timed_out) {
  if (deadline_ns && monotonic_ns() >= deadline_ns) {
    close(dfd);
    if (out_timed_out) *out_timed_out = true;
    return true;
  }
  if (depth >= TF_MAX_CORPUS_DEPTH) {
    close(dfd);
    record_corpus_skip(sk, &sk->too_deep, "<max-depth>");
    return true;
  }
  DIR *dp = fdopendir(dfd);
  if (!dp) {
    close(dfd);
    record_corpus_skip(sk, &sk->unreadable, "<dir>");
    return true;
  }
  struct dirent *de;
  while ((de = readdir(dp)) != NULL && !g_interrupted) {
    if (deadline_ns && monotonic_ns() >= deadline_ns) {
      if (out_timed_out) *out_timed_out = true;
      break;
    }
    if (de->d_name[0] == '.') {
      if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0 &&
          strncmp(de->d_name, ".tf.tmp.", 8u) != 0 &&
          strncmp(de->d_name, ".tf-tmp-", 8u) != 0) {
        record_corpus_skip(sk, &sk->hidden, de->d_name);
      }
      continue;
    }
    struct stat st;
    if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
      record_corpus_skip(sk, &sk->unreadable, de->d_name);
      continue;
    }
    if (S_ISLNK(st.st_mode)) {
      record_corpus_skip(sk, &sk->symlink, de->d_name);
      continue;
    }
    if (S_ISDIR(st.st_mode)) {
      int subfd = openat(dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (subfd < 0) {
        record_corpus_skip(sk, &sk->unreadable, de->d_name);
        continue;
      }
      size_t slen = strlen(dir) + 1u + strlen(de->d_name) + 1u;
      char *sub = malloc(slen);
      if (!sub) {
        close(subfd);
        closedir(dp);
        return false;
      }
      snprintf(sub, slen, "%s/%s", dir, de->d_name);
      bool rok = collect_dir_items_fd(subfd, sub, deadline_ns, depth + 1u, items, len, cap, sk, out_timed_out);
      free(sub);
      if (!rok) {
        closedir(dp);
        return false;
      }
      continue;
    }
    if (!S_ISREG(st.st_mode)) {
      record_corpus_skip(sk, &sk->nonreg, de->d_name);
      continue;
    }
    if (*len == *cap) {
      size_t ncap = *cap ? (*cap * 2u) : 64u;
      merge_item *grown = realloc(*items, ncap * sizeof *grown);
      if (!grown) {
        closedir(dp);
        return false;
      }
      *items = grown;
      *cap = ncap;
    }
    size_t plen = strlen(dir) + 1u + strlen(de->d_name) + 1u;
    char *full = malloc(plen);
    if (!full) {
      closedir(dp);
      return false;
    }
    snprintf(full, plen, "%s/%s", dir, de->d_name);
    (*items)[*len].size = (size_t)st.st_size;
    (*items)[*len].path = full;
    ++(*len);
  }
  closedir(dp);
  return true;
}

static bool collect_dir_items(const char *dir, uint64_t deadline_ns, merge_item **items, size_t *len, size_t *cap,
                              bool *out_timed_out) {
  if (deadline_ns && monotonic_ns() >= deadline_ns) {
    if (out_timed_out) *out_timed_out = true;
    return true;
  }
  int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    fprintf(stderr, "TF_FUZZER: cannot open merge dir: %s\n", dir);
    return false;
  }
  corpus_skip_stats sk;
  memset(&sk, 0, sizeof sk);
  bool ok = collect_dir_items_fd(dfd, dir, deadline_ns, 0u, items, len, cap, &sk, out_timed_out);
  if (ok && sk.total > 0) {
    emit_corpus_skip_warning(dir, &sk);
  }
  return ok;
}

static bool run_merge_isolated(const merge_item *items, size_t len, uint8_t *keep_flags,
                               bool record_keep, uint64_t deadline_ns, size_t *out_skipped_crashes,
                               size_t *out_unprocessed, bool *out_timed_out) {
  if (out_unprocessed) *out_unprocessed = 0;
  if (out_timed_out) *out_timed_out = false;
  if (len == 0) return true;
  if (deadline_ns && monotonic_ns() >= deadline_ns) {
    if (out_timed_out) *out_timed_out = true;
    if (out_unprocessed) *out_unprocessed = len;
    return true;
  }
  size_t shm_sz = sizeof(merge_shared_hdr) + (record_keep ? len : 0u);
  void *shm = mmap(NULL, shm_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (shm == MAP_FAILED) return false;
  merge_shared_hdr *hdr = (merge_shared_hdr *)shm;
  uint8_t *shm_keep = record_keep ? ((uint8_t *)shm + sizeof(merge_shared_hdr)) : NULL;
  if (shm_keep) memset(shm_keep, 0, len);
  atomic_store_explicit(&hdr->cur_idx, 0u, memory_order_relaxed);
  atomic_store_explicit(&hdr->execs, 0u, memory_order_relaxed);
  atomic_store_explicit(&hdr->features, 0u, memory_order_relaxed);
  atomic_store_explicit(&hdr->completed, 0u, memory_order_relaxed);
  atomic_store_explicit(&hdr->infra_error, 0u, memory_order_relaxed);

  size_t next_idx = 0;
  bool ok = true;
  while (next_idx < len && !g_interrupted) {
    if (deadline_ns && monotonic_ns() >= deadline_ns) {
      if (out_timed_out) *out_timed_out = true;
      if (out_unprocessed) *out_unprocessed = len - next_idx;
      break;
    }
    atomic_store_explicit(&hdr->cur_idx, next_idx, memory_order_release);
    atomic_store_explicit(&hdr->processed_count, 0u, memory_order_release);
    atomic_store_explicit(&hdr->completed, 0u, memory_order_release);
    atomic_store_explicit(&hdr->child_interrupted, 0u, memory_order_release);
    atomic_store_explicit(&hdr->child_interrupt_sig, 0, memory_order_release);
    atomic_store_explicit(&hdr->infra_error, 0u, memory_order_release);
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
      ok = false;
      break;
    }
    if (pid == 0) {
      g_is_child = 1;
      g_suppress_child_io = 1;
      g_merge_hdr = hdr;
      g_cfg.summary_path = NULL;
      g_cfg.exact_artifact_path = NULL;
      clear_counters();
      for (size_t i = next_idx; i < len && !g_interrupted; ++i) {
        if (deadline_ns && monotonic_ns() >= deadline_ns) break;
        atomic_store_explicit(&hdr->cur_idx, i, memory_order_release);
        uint8_t *data = NULL;
        size_t sz = 0;
        int action = 0;
        if (!read_file_with_policy(items[i].path, TF_LEN_MODE_MERGE, &data, &sz, &action)) {
          if (action != TF_LEN_SKIP) {
            char spath[512];
            sanitize_log_path(items[i].path, spath, sizeof spath);
            fprintf(stderr, "MERGE: warning: skipping unreadable input: %s\n", spath);
          }
          atomic_fetch_add_explicit(&hdr->processed_count, 1u, memory_order_release);
          continue;
        }
        uint64_t gained = 0;
        if (!execute_one_ex(data, sz, false, true, false, &gained)) {
          free(data);
          atomic_store_explicit(&hdr->infra_error, 1u, memory_order_release);
          _exit(TF_EXIT_CONFIG);
        }
        atomic_fetch_add_explicit(&hdr->execs, 1u, memory_order_relaxed);
        atomic_fetch_add_explicit(&hdr->processed_count, 1u, memory_order_release);
        if (gained > 0) {
          atomic_fetch_add_explicit(&hdr->features, gained, memory_order_relaxed);
          if (shm_keep) shm_keep[i] = 1u;
        }
        free(data);
      }
      if (g_interrupted) {
        atomic_store_explicit(&hdr->child_interrupt_sig, g_interrupt_sig ? (int)g_interrupt_sig : SIGINT,
                              memory_order_relaxed);
        atomic_store_explicit(&hdr->child_interrupted, 1u, memory_order_release);
      }
      atomic_store_explicit(&hdr->completed, 1u, memory_order_release);
      _exit(0);
    }

    int status = 0;
    struct timespec nap = {0, 2000000L}; /* 2 ms */
    bool killed_for_stop = false;
    for (;;) {
      pid_t r = waitpid(pid, &status, WNOHANG);
      if (r == pid) break;
      if (r < 0) {
        if (errno == EINTR) continue;
        ok = false;
        break;
      }
      if (g_interrupted || (deadline_ns && monotonic_ns() >= deadline_ns)) {
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        killed_for_stop = true;
        break;
      }
      nanosleep(&nap, NULL);
    }
    if (!ok || killed_for_stop) {
      if (killed_for_stop && !g_interrupted && deadline_ns && monotonic_ns() >= deadline_ns) {
        if (out_timed_out) *out_timed_out = true;
      }
      size_t cur = atomic_load_explicit(&hdr->cur_idx, memory_order_acquire);
      if (cur < next_idx) cur = next_idx;
      if (out_unprocessed && cur < len) *out_unprocessed = len - cur;
      break;
    }
    if (atomic_load_explicit(&hdr->infra_error, memory_order_acquire) != 0u) {
      ok = false;
      break;
    }
    if (atomic_load_explicit(&hdr->child_interrupted, memory_order_acquire) != 0u) {
      int csig = atomic_load_explicit(&hdr->child_interrupt_sig, memory_order_relaxed);
      atomic_store_explicit(&g_interrupted, 1, memory_order_release);
      if (!g_interrupt_sig) g_interrupt_sig = csig ? csig : SIGINT;
      size_t proc = atomic_load_explicit(&hdr->processed_count, memory_order_acquire);
      if (out_unprocessed && next_idx + proc < len) *out_unprocessed = len - (next_idx + proc);
      break;
    }
    bool child_completed = atomic_load_explicit(&hdr->completed, memory_order_acquire) != 0u;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && child_completed) {
      size_t proc = atomic_load_explicit(&hdr->processed_count, memory_order_acquire);
      if (!g_interrupted && next_idx + proc < len) {
        if (out_timed_out) *out_timed_out = true;
        if (out_unprocessed) *out_unprocessed = len - (next_idx + proc);
      }
      break;
    }
    size_t failed_idx = atomic_load_explicit(&hdr->cur_idx, memory_order_acquire);
    if (failed_idx < next_idx) failed_idx = next_idx;
    if (failed_idx < len) {
      char spath[512];
      sanitize_log_path(items[failed_idx].path, spath, sizeof spath);
      fprintf(stderr, "MERGE: skipping crashing/failing input: %s\n", spath);
      if (out_skipped_crashes) ++(*out_skipped_crashes);
      next_idx = failed_idx + 1u;
    } else {
      break;
    }
  }

  g_execs += atomic_load_explicit(&hdr->execs, memory_order_relaxed);
  g_total_features += atomic_load_explicit(&hdr->features, memory_order_relaxed);
  if (record_keep && keep_flags && shm_keep) {
    memcpy(keep_flags, shm_keep, len);
  }
  munmap(shm, shm_sz);
  return ok;
}

static int run_merge_mode(uint64_t deadline_ns) {
  g_merge_cov_mode = true;
  if (g_cfg.num_positionals < 2) {
    fprintf(stderr, "TF_FUZZER: -merge=1 requires at least 2 corpus directories (<dest> <src...>)\n");
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  for (size_t i = 0; i < g_cfg.num_positionals; ++i) {
    if (!is_dir_path(g_cfg.positionals[i])) {
      fprintf(stderr, "TF_FUZZER: -merge=1 requires directories, invalid path: %s\n", g_cfg.positionals[i]);
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      return TF_EXIT_CONFIG;
    }
  }
  const char *dest_dir = g_cfg.positionals[0];

  size_t cov_sz = g_total_counters ? g_total_counters : 1u;
  void *scov = mmap(NULL, cov_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (scov == MAP_FAILED) {
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  g_shared_cov = (uint8_t *)scov;
  g_shared_cov_len = cov_sz;

  merge_item *dest_items = NULL;
  size_t dest_len = 0, dest_cap = 0;
  bool collect_timed_out = false;
  if (!collect_dir_items(dest_dir, deadline_ns, &dest_items, &dest_len, &dest_cap, &collect_timed_out)) {
    munmap(scov, cov_sz);
    g_shared_cov = NULL;
    g_shared_cov_len = 0;
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  size_t skipped_crashes = 0;
  size_t dest_unprocessed = 0;
  bool dest_timed_out = false;
  if (!run_merge_isolated(dest_items, dest_len, NULL, false, deadline_ns, &skipped_crashes,
                          &dest_unprocessed, &dest_timed_out)) {
    for (size_t j = 0; j < dest_len; ++j) free(dest_items[j].path);
    free(dest_items);
    munmap(scov, cov_sz);
    g_shared_cov = NULL;
    g_shared_cov_len = 0;
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  for (size_t j = 0; j < dest_len; ++j) free(dest_items[j].path);
  free(dest_items);

  merge_item *items = NULL;
  size_t len = 0, cap = 0;
  for (size_t i = 1; i < g_cfg.num_positionals && !g_interrupted; ++i) {
    if (!collect_dir_items(g_cfg.positionals[i], deadline_ns, &items, &len, &cap, &collect_timed_out)) {
      for (size_t j = 0; j < len; ++j) free(items[j].path);
      free(items);
      munmap(scov, cov_sz);
      g_shared_cov = NULL;
      g_shared_cov_len = 0;
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      return TF_EXIT_CONFIG;
    }
  }
  if (len > 1) qsort(items, len, sizeof *items, cmp_merge_item);

  uint8_t *keep_flags = len ? calloc(len, 1u) : NULL;
  if (len && !keep_flags) {
    for (size_t j = 0; j < len; ++j) free(items[j].path);
    free(items);
    munmap(scov, cov_sz);
    g_shared_cov = NULL;
    g_shared_cov_len = 0;
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }

  uint64_t dest_edges = 0, dest_ft = 0;
  count_shared_cov_and_ft(&dest_edges, &dest_ft);
  size_t src_unprocessed = 0;
  bool src_timed_out = false;
  bool iso_ok = run_merge_isolated(items, len, keep_flags, true, deadline_ns, &skipped_crashes,
                                   &src_unprocessed, &src_timed_out);
  size_t merged = 0;
  bool save_failed = !iso_ok;
  /* Always flush already-selected inputs even if the evaluation phase hit deadline or SIGINT. */
  for (size_t i = 0; i < len && !save_failed; ++i) {
    if (!keep_flags[i]) continue;
    uint8_t *data = NULL;
    size_t sz = 0;
    int action = 0;
    if (!read_file_with_policy(items[i].path, TF_LEN_MODE_MERGE, &data, &sz, &action)) {
      char spath[512];
      sanitize_log_path(items[i].path, spath, sizeof spath);
      fprintf(stderr, "TF_FUZZER: failed to re-read selected merge input: %s\n", spath);
      save_failed = true;
      break;
    }

    char hex[17];
    hex16_of_sha256(data, sz, hex);
    char out_path[4096];
    bool saved = false;
    bool already_identical = false;
    for (unsigned suffix = 0; suffix < 64 && !saved && !already_identical; ++suffix) {
      int n = suffix == 0 ? snprintf(out_path, sizeof out_path, "%s/%s", dest_dir, hex)
                          : snprintf(out_path, sizeof out_path, "%s/%s-%u", dest_dir, hex, suffix);
      if (n <= 0 || (size_t)n >= sizeof out_path) {
        save_failed = true;
        break;
      }
      int err = 0;
      if (save_file_excl(out_path, data, sz, &err)) {
        saved = true;
      } else if (err == EEXIST) {
        if (file_equals_bytes(out_path, data, sz)) {
          already_identical = true;
        }
      } else {
        fprintf(stderr, "TF_FUZZER: failed to save merged file %s (errno=%d)\n", out_path, err);
        save_failed = true;
        break;
      }
    }
    if (saved) {
      ++merged;
    } else if (!already_identical && !save_failed) {
      save_failed = true;
    }
    free(data);
  }
  free(keep_flags);
  uint64_t added_ft = 0;
  {
    uint64_t m_edges = 0, m_ft = 0;
    count_shared_cov_and_ft(&m_edges, &m_ft);
    g_total_edges = m_edges;
    g_total_features = m_ft;
    added_ft = (m_ft >= dest_ft) ? (m_ft - dest_ft) : 0u;
  }
  munmap(scov, cov_sz);
  g_shared_cov = NULL;
  g_shared_cov_len = 0;
  for (size_t j = 0; j < len; ++j) free(items[j].path);
  free(items);

  update_rss_kb();
  g_crash_count = skipped_crashes;
  g_new_units_added = merged;
  if (save_failed) {
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  size_t total_unprocessed = dest_unprocessed + src_unprocessed;
  bool merge_timed_out = collect_timed_out || dest_timed_out || src_timed_out || (total_unprocessed > 0 && !g_interrupted);
  g_merge_has_stats = true;
  g_merge_unprocessed = (uint64_t)total_unprocessed;
  g_merge_complete = (!g_interrupted && !merge_timed_out && total_unprocessed == 0);
  fprintf(stderr, "MERGE-OUTER: %zu new files with %" PRIu64 " new features added to %s (skipped_crashes=%zu)%s\n",
          merged, added_ft, dest_dir, skipped_crashes,
          g_interrupted ? " (interrupted)" : (merge_timed_out ? " (incomplete: max_total_time)" : ""));
  if (merge_timed_out && !g_interrupted) {
    fprintf(stderr, "MERGE-INCOMPLETE: unprocessed=%zu (stopped early due to -max_total_time)\n",
            total_unprocessed);
  }
  int rc = g_interrupted ? TF_EXIT_INTERRUPT : TF_EXIT_OK;
  const char *mstatus = g_interrupted ? "interrupted" : (merge_timed_out ? "incomplete" : "ok");
  if (!write_summary_safe(mstatus, rc, g_interrupted ? g_interrupt_sig : 0)) {
    fprintf(stderr, "TF_FUZZER: failed to write summary: %s\n", g_cfg.summary_path);
    return TF_EXIT_CONFIG;
  }
  return rc;
}

typedef struct {
  bool crashed;
  bool is_signal;
  bool is_leak;
  bool is_oom;
  bool is_exit0;
  int code;
  bool infra_error;
} crash_outcome;

static crash_outcome run_child_crash_check(const uint8_t *data, size_t size, uint64_t deadline_ns, bool check_leaks) {
  crash_outcome res = {false, false, false, false, false, 0, false};
  if (g_interrupted || (deadline_ns && monotonic_ns() >= deadline_ns)) {
    res.infra_error = true;
    return res;
  }
  int lpipe[2] = {-1, -1};
  bool use_lsan = check_leaks && g_cfg.detect_leaks && (g_lsan_check != NULL);
  if (pipe(lpipe) != 0) {
    res.infra_error = true;
    return res;
  }
  int rfl = fcntl(lpipe[0], F_GETFL, 0);
  if (rfl >= 0) (void)fcntl(lpipe[0], F_SETFL, rfl | O_NONBLOCK);
  (void)fcntl(lpipe[0], F_SETFD, FD_CLOEXEC);
  (void)fcntl(lpipe[1], F_SETFD, FD_CLOEXEC);
  if (lpipe[1] <= STDERR_FILENO) {
    int nfd = fcntl(lpipe[1], F_DUPFD_CLOEXEC, 3);
    if (nfd >= 0) {
      close(lpipe[1]);
      lpipe[1] = nfd;
    }
  }
  fflush(NULL);
  pid_t pid = fork();
  if (pid < 0) {
    if (lpipe[0] >= 0) close(lpipe[0]);
    if (lpipe[1] >= 0) close(lpipe[1]);
    res.infra_error = true;
    return res;
  }
  if (pid == 0) {
    if (lpipe[0] >= 0) close(lpipe[0]);
    g_is_child = 1;
    g_suppress_child_io = 1;
    g_in_target = 0;
    g_crash_handled = 1;
    g_cfg.summary_path = NULL;
    g_cfg.exact_artifact_path = NULL;
    g_cur_input = NULL;
    uninstall_signal_handlers();
    /* Redirect child output to /dev/null so repeated expected crashes do not flood logs. */
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO) close(devnull);
    }
    if (g_cfg.timeout_sec > 0) alarm(g_cfg.timeout_sec);
    uint8_t *exact = NULL;
    bool used_malloc = false;
    if (g_guard_end && size <= g_guard_data_bytes) {
      size_t off = (size_t)tf_aligned_guard_offset((uint64_t)size, (uint64_t)g_guard_data_bytes);
      exact = g_guard_end - off;
      if (off > size) memset(exact + size, 0, off - size);
    } else {
      exact = size ? malloc(size) : malloc(1u);
      if (!exact) _exit(0);
      used_malloc = true;
    }
    if (size) memcpy(exact, data, size);
  if (g_msan_unpoison && exact) {
    g_msan_unpoison(exact, size ? size : 1u);
  }
    g_lsan_probe_fd = lpipe[1];
    g_in_target = 1;
    atomic_store_explicit(&g_in_user_call, 1, memory_order_release);
    (void)LLVMFuzzerTestOneInput(exact, size);
    atomic_store_explicit(&g_in_user_call, 0, memory_order_release);
    g_in_target = 0;
    if (g_cfg.timeout_sec > 0) alarm(0);
    {
      char done_tag = 'D';
      (void)write(lpipe[1], &done_tag, 1u);
    }
    if (g_cfg.rss_limit_mb > 0 && update_rss_kb() > g_cfg.rss_limit_mb * 1024u) {
      char tag = 'O';
      (void)write(lpipe[1], &tag, 1u);
      close(lpipe[1]);
      _exit(TF_EXIT_CRASH);
    }
    if (used_malloc) free(exact);
    exact = NULL;
    if (use_lsan) {
      g_in_lsan_probe = 1;
      int leaked = (g_lsan_check() != 0);
      g_in_lsan_probe = 0;
      g_lsan_probe_fd = -1;
      if (leaked) {
        char tag = 'L';
        (void)write(lpipe[1], &tag, 1u);
        close(lpipe[1]);
        _exit(TF_EXIT_CRASH);
      }
    }
    g_lsan_probe_fd = -1;
    close(lpipe[1]);
    _exit(0);
  }
  if (lpipe[1] >= 0) close(lpipe[1]);
  ++g_execs;
  if (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256) {
    atomic_store_explicit(&g_shared_stats->worker_execs[g_worker_slot], g_execs, memory_order_relaxed);
  }

  int status = 0;
  struct timespec nap = {0, 1000000L}; /* 1 ms */
  uint64_t input_deadline_ns = 0;
  if (g_cfg.timeout_sec > 0) {
    uint64_t t_now = monotonic_ns();
    input_deadline_ns = t_now + (uint64_t)g_cfg.timeout_sec * UINT64_C(1000000000) + UINT64_C(200000000);
  }
  bool killed_by_input_timeout = false;
  for (;;) {
    pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == pid) break;
    if (r < 0) {
      if (errno == EINTR) continue;
      if (lpipe[0] >= 0) close(lpipe[0]);
      res.infra_error = true;
      return res;
    }
    uint64_t now_wait = monotonic_ns();
    if (g_interrupted || (deadline_ns && now_wait >= deadline_ns)) {
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      if (lpipe[0] >= 0) close(lpipe[0]);
      res.infra_error = true;
      return res;
    }
    if (input_deadline_ns && now_wait >= input_deadline_ns) {
      /* Parent-enforced per-input timeout even if target blocked SIGALRM. */
      kill(pid, SIGKILL);
      while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      killed_by_input_timeout = true;
      break;
    }
    nanosleep(&nap, NULL);
  }

  if (killed_by_input_timeout) {
    bool target_finished = false;
    if (lpipe[0] >= 0) {
      char tags[8];
      ssize_t rn;
      do {
        rn = read(lpipe[0], tags, sizeof tags);
      } while (rn < 0 && errno == EINTR);
      close(lpipe[0]);
      for (ssize_t k = 0; k < rn; ++k) {
        if (tags[k] == 'D') target_finished = true;
      }
    }
    if (target_finished) {
      /* Target already returned; timeout occurred during post-target LSan check, not a target hang. */
      res.crashed = false;
      res.infra_error = true;
      return res;
    }
    res.crashed = true;
    res.is_signal = true;
    res.code = SIGALRM;
    return res;
  }

  bool saw_leak_tag = false;
  bool saw_lsan_err_tag = false;
  bool saw_oom_tag = false;
  bool saw_exit0_tag = false;
  if (lpipe[0] >= 0) {
    char tags[8];
    ssize_t rn;
    do {
      rn = read(lpipe[0], tags, sizeof tags);
    } while (rn < 0 && errno == EINTR);
    close(lpipe[0]);
    for (ssize_t k = 0; k < rn; ++k) {
      if (tags[k] == 'L') saw_leak_tag = true;
      else if (tags[k] == 'E') saw_lsan_err_tag = true;
      else if (tags[k] == 'O') saw_oom_tag = true;
      else if (tags[k] == 'X') saw_exit0_tag = true;
    }
  }

  if (WIFSIGNALED(status)) {
    res.crashed = true;
    res.is_signal = true;
    res.code = WTERMSIG(status);
  } else if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
    int code = WEXITSTATUS(status);
    if (saw_lsan_err_tag) {
      /* LSan fatal error (e.g. ptrace blocked): never treat as an ASan crash or collide with target exit(79). */
      res.crashed = false;
    } else {
      res.crashed = true;
      res.is_signal = false;
      res.is_leak = saw_leak_tag;
      res.is_oom = saw_oom_tag;
      res.is_exit0 = saw_exit0_tag;
      res.code = code;
    }
  }
  return res;
}

static bool same_crash_kind(crash_outcome orig, crash_outcome cand) {
  if (!cand.crashed || cand.infra_error) return false;
  if (orig.is_signal != cand.is_signal) return false;
  if (orig.is_leak != cand.is_leak) return false;
  if (orig.is_oom != cand.is_oom) return false;
  if (orig.is_exit0 != cand.is_exit0) return false;
  return orig.code == cand.code;
}

static int run_minimize_mode(uint64_t deadline_ns) {
  if (g_cfg.num_positionals != 1 || !is_reg_path(g_cfg.positionals[0])) {
    fprintf(stderr, "TF_FUZZER: -minimize_crash=1 requires exactly one input file\n");
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  uint8_t *orig = NULL;
  size_t orig_len = 0;
  size_t read_limit = (size_t)tf_minimize_read_limit((uint64_t)g_cfg.max_len, g_cfg.max_len_set ? 1 : 0,
                                                     (uint64_t)TF_REPLAY_HARD_LIMIT);
  if (!read_file_exact_limit(g_cfg.positionals[0], read_limit, &orig, &orig_len)) {
    fprintf(stderr, "TF_FUZZER: failed to read crash input within limit (%zu): %s\n",
            read_limit, g_cfg.positionals[0]);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  ensure_guard_buffer(orig_len);

  char out_path[4096];
  size_t op = 0;
  out_path[0] = '\0';
  bool path_ok = true;
  if (g_cfg.exact_artifact_path && g_cfg.exact_artifact_path[0]) {
    path_ok = append_str_checked(out_path, &op, sizeof out_path, g_cfg.exact_artifact_path);
  } else {
    char hex[17];
    hex16_of_sha256(orig, orig_len, hex);
    const char *prefix = (g_cfg.artifact_prefix && g_cfg.artifact_prefix[0]) ? g_cfg.artifact_prefix : "./";
    path_ok = path_ok && append_str_checked(out_path, &op, sizeof out_path, prefix);
    path_ok = path_ok && append_str_checked(out_path, &op, sizeof out_path, "minimized-from-");
    path_ok = path_ok && append_str_checked(out_path, &op, sizeof out_path, hex);
  }
  struct stat st;
  if (!path_ok || op >= sizeof g_saved_artifact || lstat(out_path, &st) == 0) {
    fprintf(stderr, "TF_FUZZER: minimize output path invalid or already exists: %s\n", path_ok ? out_path : "(too long)");
    free(orig);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }

  crash_outcome orig_crash = run_child_crash_check(orig, orig_len, deadline_ns, g_cfg.detect_leaks);
  if (g_interrupted) {
    free(orig);
    write_summary_safe("interrupted", TF_EXIT_INTERRUPT, g_interrupt_sig);
    return TF_EXIT_INTERRUPT;
  }
  if (!orig_crash.crashed || orig_crash.infra_error) {
    if (orig_crash.infra_error) {
      fprintf(stderr, "TF_FUZZER: initial reproduction failed in -minimize_crash=1 (deadline or fork/pipe error): %s\n",
              g_cfg.positionals[0]);
    } else {
      fprintf(stderr, "TF_FUZZER: input did not crash in -minimize_crash=1: %s\n", g_cfg.positionals[0]);
    }
    free(orig);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }

  uint8_t *best = orig;
  size_t best_len = orig_len;
  uint8_t *cand = malloc(best_len ? best_len : 1u);
  if (!cand) {
    free(best);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }

  uint64_t max_runs = (g_cfg.runs >= 0) ? (uint64_t)g_cfg.runs : 1000u;
  uint64_t tries = 0;

  /* Phase 1: full ddmin-style chunk deletion (zero regression vs baseline on large inputs) */
  for (size_t gran = 2; gran <= best_len && tries < max_runs && !g_interrupted; ) {
    if (deadline_ns && monotonic_ns() >= deadline_ns) break;
    size_t chunk = best_len / gran;
    if (chunk == 0) break;
    bool reduced = false;
    for (size_t off = 0; off < best_len && tries < max_runs && !g_interrupted; off += chunk) {
      if (deadline_ns && monotonic_ns() >= deadline_ns) break;
      size_t del = (off + chunk <= best_len) ? chunk : (best_len - off);
      size_t nlen = best_len - del;
      if (off) memcpy(cand, best, off);
      if (off + del < best_len) memcpy(cand + off, best + off + del, best_len - (off + del));
      ++tries;
      crash_outcome co = run_child_crash_check(cand, nlen, deadline_ns, orig_crash.is_leak);
      if (same_crash_kind(orig_crash, co)) {
        if (nlen) memcpy(best, cand, nlen);
        best_len = nlen;
        reduced = true;
        break;
      }
    }
    if (reduced) {
      gran = 2;
    } else {
      gran *= 2;
    }
  }

  /* Phase 2 & 3: single-byte deletion to convergence, then structured span & budgeted sliding-window passes */
  bool outer_progress = true;
  while (outer_progress && best_len > 0 && tries < max_runs && !g_interrupted) {
    outer_progress = false;
    if (deadline_ns && monotonic_ns() >= deadline_ns) break;

    /* Phase 2: single-byte deletion to convergence (runs first so small budgets never regress) */
    bool byte_progress = true;
    while (byte_progress && best_len > 0 && tries < max_runs && !g_interrupted) {
      byte_progress = false;
      for (size_t i = best_len; i > 0 && tries < max_runs && !g_interrupted; --i) {
        if (deadline_ns && monotonic_ns() >= deadline_ns) break;
        size_t pos = i - 1u;
        size_t nlen = best_len - 1u;
        if (pos) memcpy(cand, best, pos);
        if (pos + 1u < best_len) memcpy(cand + pos, best + pos + 1u, best_len - pos - 1u);
        ++tries;
        crash_outcome co = run_child_crash_check(cand, nlen, deadline_ns, orig_crash.is_leak);
        if (same_crash_kind(orig_crash, co)) {
          if (nlen) memcpy(best, cand, nlen);
          best_len = nlen;
          byte_progress = true;
          outer_progress = true;
          break;
        }
      }
    }

    /* Phase 3a: balanced bracket / quote / JSON pair span deletion (linear scan budget prevents O(n^2)) */
    if (best_len >= 3 && best_len <= 16384 && tries < max_runs && !g_interrupted) {
      size_t scan_budget = 65536u;
      for (size_t i = 0; i < best_len && scan_budget > 0 && tries < max_runs && !g_interrupted; ) {
        if (deadline_ns && monotonic_ns() >= deadline_ns) break;
        uint8_t op_ch = best[i];
        uint8_t cl_ch = 0;
        if (op_ch == '{') cl_ch = '}';
        else if (op_ch == '[') cl_ch = ']';
        else if (op_ch == '(') cl_ch = ')';
        else if (op_ch == '<') cl_ch = '>';
        else if (op_ch == '"' || op_ch == '\'') cl_ch = op_ch;
        else { ++i; continue; }

        size_t end_pos = 0;
        if (op_ch == '"' || op_ch == '\'') {
          for (size_t j = i + 1u; j < best_len && scan_budget > 0; ++j, --scan_budget) {
            if (best[j] == '\\' && j + 1u < best_len) { ++j; continue; }
            if (best[j] == cl_ch) { end_pos = j + 1u; break; }
          }
        } else {
          size_t depth = 1;
          uint8_t in_q = 0;
          for (size_t j = i + 1u; j < best_len && scan_budget > 0; ++j, --scan_budget) {
            uint8_t c = best[j];
            if (in_q) {
              if (c == '\\' && j + 1u < best_len) { ++j; continue; }
              if (c == in_q) in_q = 0;
              continue;
            }
            if (c == '"' || c == '\'') { in_q = c; continue; }
            if (c == op_ch) ++depth;
            else if (c == cl_ch && --depth == 0) { end_pos = j + 1u; break; }
          }
        }
        if (end_pos <= i + 1u || (i == 0 && end_pos == best_len)) { ++i; continue; }

        size_t ws_after = end_pos;
        while (ws_after < best_len && (best[ws_after] == ' ' || best[ws_after] == '\t' ||
                                       best[ws_after] == '\r' || best[ws_after] == '\n')) ++ws_after;
        size_t ws_before = i;
        while (ws_before > 0 && (best[ws_before - 1u] == ' ' || best[ws_before - 1u] == '\t' ||
                                 best[ws_before - 1u] == '\r' || best[ws_before - 1u] == '\n')) --ws_before;

        size_t spans[4][2];
        size_t nspans = 0;
        /* Prefer full JSON key:value pair + comma first when applicable */
        if ((op_ch == '"' || op_ch == '\'') && ws_after < best_len && best[ws_after] == ':') {
          size_t v = ws_after + 1u;
          while (v < best_len && (best[v] == ' ' || best[v] == '\t' || best[v] == '\r' || best[v] == '\n')) ++v;
          size_t vend = v;
          if (v < best_len) {
            uint8_t vc = best[v];
            if (vc == '{' || vc == '[') {
              uint8_t vcl = (vc == '{') ? '}' : ']';
              size_t d = 1;
              uint8_t in_q = 0;
              for (size_t j = v + 1u; j < best_len && scan_budget > 0; ++j, --scan_budget) {
                uint8_t c = best[j];
                if (in_q) {
                  if (c == '\\' && j + 1u < best_len) { ++j; continue; }
                  if (c == in_q) in_q = 0;
                  continue;
                }
                if (c == '"' || c == '\'') { in_q = c; continue; }
                if (c == vc) ++d;
                else if (c == vcl && --d == 0) { vend = j + 1u; break; }
              }
            } else if (vc == '"' || vc == '\'') {
              for (size_t j = v + 1u; j < best_len && scan_budget > 0; ++j, --scan_budget) {
                if (best[j] == '\\' && j + 1u < best_len) { ++j; continue; }
                if (best[j] == vc) { vend = j + 1u; break; }
              }
            } else {
              while (vend < best_len && best[vend] != ',' && best[vend] != '}' && best[vend] != ']' &&
                     best[vend] != '\r' && best[vend] != '\n') ++vend;
            }
          }
          if (vend > v) {
            size_t s0 = ws_before, s1 = vend;
            size_t va = s1;
            while (va < best_len && (best[va] == ' ' || best[va] == '\t' || best[va] == '\r' || best[va] == '\n')) ++va;
            if (va < best_len && best[va] == ',') s1 = va + 1u;
            else if (s0 > 0 && best[s0 - 1u] == ',') --s0;
            if (!(s0 == 0 && s1 == best_len)) {
              spans[nspans][0] = s0; spans[nspans][1] = s1; ++nspans;
            }
          }
        }
        spans[nspans][0] = i; spans[nspans][1] = end_pos; ++nspans;
        if (ws_after < best_len && (best[ws_after] == ',' || best[ws_after] == ';' || best[ws_after] == ':')) {
          spans[nspans][0] = i; spans[nspans][1] = ws_after + 1u; ++nspans;
        }
        if (ws_before > 0 && (best[ws_before - 1u] == ',' || best[ws_before - 1u] == ';' || best[ws_before - 1u] == ':')) {
          spans[nspans][0] = ws_before - 1u; spans[nspans][1] = end_pos; ++nspans;
        }

        bool hit = false;
        for (size_t si = 0; si < nspans && tries < max_runs && !g_interrupted; ++si) {
          size_t s0 = spans[si][0], s1 = spans[si][1];
          if (s1 <= s0 || s1 > best_len) continue;
          size_t nlen = best_len - (s1 - s0);
          if (s0) memcpy(cand, best, s0);
          if (s1 < best_len) memcpy(cand + s0, best + s1, best_len - s1);
          ++tries;
          crash_outcome co = run_child_crash_check(cand, nlen, deadline_ns, orig_crash.is_leak);
          if (same_crash_kind(orig_crash, co)) {
            if (nlen) memcpy(best, cand, nlen);
            best_len = nlen;
            outer_progress = true;
            i = s0; /* continue from deletion point instead of restarting at 0 */
            hit = true;
            break;
          }
        }
        if (!hit) ++i;
      }
    }
    if (outer_progress) continue;

    /* Phase 3b: budgeted sliding-window substring deletion for unaligned multi-byte chunks */
    if (best_len >= 3 && best_len <= 512 && tries < max_runs && !g_interrupted) {
      uint64_t slide_limit = tries + 256u;
      if (slide_limit > max_runs) slide_limit = max_runs;
      bool hit = false;
      for (size_t del = best_len / 2u; del >= 2u && !hit && tries < slide_limit && !g_interrupted; ) {
        if (deadline_ns && monotonic_ns() >= deadline_ns) break;
        for (size_t off = 0; off + del <= best_len && tries < slide_limit && !g_interrupted; ++off) {
          if (deadline_ns && monotonic_ns() >= deadline_ns) break;
          size_t nlen = best_len - del;
          if (off) memcpy(cand, best, off);
          if (off + del < best_len) memcpy(cand + off, best + off + del, best_len - (off + del));
          ++tries;
          crash_outcome co = run_child_crash_check(cand, nlen, deadline_ns, orig_crash.is_leak);
          if (same_crash_kind(orig_crash, co)) {
            if (nlen) memcpy(best, cand, nlen);
            best_len = nlen;
            outer_progress = true;
            hit = true;
            break;
          }
        }
        if (del <= 8u) --del;
        else del = (del * 3u) / 4u;
      }
    }
  }

  free(cand);
  update_rss_kb();

  if (g_interrupted) {
    if (best_len < orig_len) {
      int save_err = 0;
      if (save_file_excl(out_path, best, best_len, &save_err)) {
        memcpy(g_saved_artifact, out_path, op + 1u);
        fprintf(stderr, "CRASH_MIN: interrupted; saved partial %zu -> %zu bytes in %" PRIu64 " runs: %s\n",
                orig_len, best_len, g_execs, g_saved_artifact);
      } else {
        fprintf(stderr, "TF_FUZZER: warning: failed to save partial minimized artifact (errno=%d): %s\n",
                save_err, out_path);
      }
    }
    free(best);
    write_summary_safe("interrupted", TF_EXIT_INTERRUPT, g_interrupt_sig);
    return TF_EXIT_INTERRUPT;
  }

  int save_err = 0;
  if (!save_file_excl(out_path, best, best_len, &save_err)) {
    fprintf(stderr, "TF_FUZZER: failed to save minimized artifact (errno=%d): %s\n", save_err, out_path);
    free(best);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  free(best);

  memcpy(g_saved_artifact, out_path, op + 1u);
  if (tries >= max_runs && !g_interrupted) {
    fprintf(stderr, "WARNING: CRASH_MIN reached -runs limit (%" PRIu64 "); result may not be fully minimal\n",
            max_runs);
  }
  fprintf(stderr, "CRASH_MIN: minimized %zu -> %zu bytes in %" PRIu64 " runs: %s\n",
          orig_len, best_len, g_execs, g_saved_artifact);
  if (!write_summary_safe("ok", TF_EXIT_OK, 0)) {
    fprintf(stderr, "TF_FUZZER: failed to write summary: %s\n", g_cfg.summary_path);
    return TF_EXIT_CONFIG;
  }
  return TF_EXIT_OK;
}

static int run_cleanse_mode(uint64_t deadline_ns) {
  if (g_cfg.num_positionals != 1 || !is_reg_path(g_cfg.positionals[0])) {
    fprintf(stderr, "TF_FUZZER: -cleanse_crash=1 requires exactly one input file\n");
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  uint8_t *orig = NULL;
  size_t len = 0;
  size_t read_limit = (size_t)tf_minimize_read_limit((uint64_t)g_cfg.max_len, g_cfg.max_len_set ? 1 : 0,
                                                     (uint64_t)TF_REPLAY_HARD_LIMIT);
  if (!read_file_exact_limit(g_cfg.positionals[0], read_limit, &orig, &len)) {
    fprintf(stderr, "TF_FUZZER: failed to read crash input within limit (%zu): %s\n",
            read_limit, g_cfg.positionals[0]);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  ensure_guard_buffer(len);
  char out_path[4096];
  size_t op = 0;
  out_path[0] = '\0';
  bool path_ok = true;
  if (g_cfg.exact_artifact_path && g_cfg.exact_artifact_path[0]) {
    path_ok = append_str_checked(out_path, &op, sizeof out_path, g_cfg.exact_artifact_path);
  } else {
    char hex[17];
    hex16_of_sha256(orig, len, hex);
    const char *prefix = (g_cfg.artifact_prefix && g_cfg.artifact_prefix[0]) ? g_cfg.artifact_prefix : "./";
    path_ok = path_ok && append_str_checked(out_path, &op, sizeof out_path, prefix);
    path_ok = path_ok && append_str_checked(out_path, &op, sizeof out_path, "cleansed-from-");
    path_ok = path_ok && append_str_checked(out_path, &op, sizeof out_path, hex);
  }
  struct stat st;
  if (!path_ok || op >= sizeof g_saved_artifact || lstat(out_path, &st) == 0) {
    fprintf(stderr, "TF_FUZZER: cleanse output path invalid or already exists\n");
    free(orig);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  crash_outcome orig_crash = run_child_crash_check(orig, len, deadline_ns, g_cfg.detect_leaks);
  if (g_interrupted) {
    free(orig);
    write_summary_safe("interrupted", TF_EXIT_INTERRUPT, g_interrupt_sig);
    return TF_EXIT_INTERRUPT;
  }
  if (!orig_crash.crashed || orig_crash.infra_error) {
    fprintf(stderr, "TF_FUZZER: input did not crash in -cleanse_crash=1: %s\n", g_cfg.positionals[0]);
    free(orig);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }

  uint64_t max_runs = (g_cfg.runs >= 0) ? (uint64_t)g_cfg.runs : 1000u;
  uint64_t tries = 0;
  static const uint8_t neutrals[2] = {' ', 0x00u};
  size_t processed_bytes = 0;
  size_t cleansed_bytes = 0;
  bool hit_deadline = false;
  for (size_t i = 0; i < len && tries < max_runs && !g_interrupted; ++i) {
    if (deadline_ns && monotonic_ns() >= deadline_ns) {
      hit_deadline = true;
      break;
    }
    uint8_t saved_b = orig[i];
    for (int k = 0; k < 2 && tries < max_runs && !g_interrupted; ++k) {
      if (saved_b == neutrals[k]) continue;
      orig[i] = neutrals[k];
      ++tries;
      crash_outcome co = run_child_crash_check(orig, len, deadline_ns, orig_crash.is_leak);
      if (same_crash_kind(orig_crash, co)) {
        saved_b = neutrals[k];
        ++cleansed_bytes;
        break;
      }
      orig[i] = saved_b;
    }
    processed_bytes = i + 1u;
  }
  if (!g_interrupted && processed_bytes < len) {
    fprintf(stderr,
            "WARNING: cleanse stopped early at byte %zu/%zu (%s; pass -runs=N to process more)\n",
            processed_bytes, len, hit_deadline ? "time limit reached" : "run limit reached");
  }

  update_rss_kb();
  if (g_interrupted) {
    if (cleansed_bytes > 0) {
      int save_err = 0;
      if (save_file_excl(out_path, orig, len, &save_err)) {
        memcpy(g_saved_artifact, out_path, op + 1u);
        fprintf(stderr, "CLEANSE: interrupted; saved partial (%zu bytes neutralized) in %" PRIu64 " runs: %s\n",
                cleansed_bytes, g_execs, g_saved_artifact);
      } else {
        fprintf(stderr, "TF_FUZZER: warning: failed to save partial cleansed artifact (errno=%d): %s\n",
                save_err, out_path);
      }
    }
    free(orig);
    write_summary_safe("interrupted", TF_EXIT_INTERRUPT, g_interrupt_sig);
    return TF_EXIT_INTERRUPT;
  }
  int save_err = 0;
  if (!save_file_excl(out_path, orig, len, &save_err)) {
    fprintf(stderr, "TF_FUZZER: failed to save cleansed artifact (errno=%d): %s\n", save_err, out_path);
    free(orig);
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    return TF_EXIT_CONFIG;
  }
  free(orig);
  memcpy(g_saved_artifact, out_path, op + 1u);
  fprintf(stderr, "CLEANSE: cleansed %zu/%zu bytes in %" PRIu64 " runs: %s\n",
          cleansed_bytes, len, g_execs, g_saved_artifact);
  if (!write_summary_safe("ok", TF_EXIT_OK, 0)) {
    fprintf(stderr, "TF_FUZZER: failed to write summary: %s\n", g_cfg.summary_path);
    return TF_EXIT_CONFIG;
  }
  return TF_EXIT_OK;
}

static void cleanup_temp_dir(const char *dir) {
  if (!dir || !dir[0]) return;
  DIR *dp = opendir(dir);
  if (dp) {
    int dfd = dirfd(dp);
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
      if (dfd >= 0) {
        unlinkat(dfd, de->d_name, 0);
      }
    }
    closedir(dp);
  }
  rmdir(dir);
}

static void cleanup_state(void) {
  stop_watchdog();
  alarm(0);
  g_in_target = 0;
  uninstall_signal_handlers();
  teardown_altstack();
  if (g_corpus) {
    for (size_t i = 0; i < g_corpus_len; ++i) free(g_corpus[i].data);
    free(g_corpus);
    g_corpus = NULL;
  }
  g_corpus_len = 0;
  g_corpus_cap = 0;
  free(g_global_cov);
  free(g_edge_freq);
  free(g_dict);
  g_dict = NULL;
  g_dict_len = 0;
  g_dict_cap = 0;
  if (g_shared_cov && !g_is_child) munmap(g_shared_cov, g_shared_cov_len);
  if (g_shared_stats && !g_is_child) munmap(g_shared_stats, sizeof *g_shared_stats);
  g_shared_cov = NULL;
  g_shared_cov_len = 0;
  g_shared_stats = NULL;
  g_shared_vp = NULL;
  g_cur_input = NULL;
  g_cur_size = 0;
  free(g_splice_buf);
  g_splice_buf = NULL;
  g_splice_cap = 0;
  clear_lsan_candidates();
  clear_lsan_fallback_candidates();
  free_guard_buffer();
  free(g_cfg.positionals);
}

#ifndef TF_FUZZER_NO_MAIN
static bool replay_time_expired(uint64_t deadline_ns) {
  return atomic_load_explicit(&g_time_expired, memory_order_relaxed) ||
         (deadline_ns && monotonic_ns() >= deadline_ns);
}

/* Exported sentinel verified by bin/tf-cc post-link check to detect silent user main() overrides. */
__attribute__((noinline, used)) void __tf_fuzzer_engine_present(void) {}

static bool append_env_symbolize0(const char *var) {
  const char *cur = getenv(var);
  if (cur && (strstr(cur, "symbolize=") != NULL || strstr(cur, "suppressions=") != NULL)) return false;
  size_t len = cur ? strlen(cur) : 0u;
  char *buf = malloc(len + 32u);
  if (!buf) return false;
  if (len > 0) snprintf(buf, len + 32u, "%s:symbolize=0", cur);
  else snprintf(buf, 32u, "symbolize=0");
  bool ok = (setenv(var, buf, 1) == 0);
  free(buf);
  return ok;
}

/* Disable ASan/UBSan symbolizer for -minimize_crash / -cleanse_crash probe children via one-time re-exec
 * BEFORE LLVMFuzzerInitialize so target initialization side effects never execute twice. */
static void maybe_reexec_without_symbolizer(int argc, char **argv) {
  if (getenv("TF_NO_REEXEC_SYM") != NULL) return;
  bool want_min = false;
  bool want_cleanse = false;
  for (int i = 1; i < argc; ++i) {
    const char *a = argv[i];
    if (!a) continue;
    if (strcmp(a, "--") == 0) break;
    if (strcmp(a, "-h") == 0 || strcmp(a, "-help") == 0 || strcmp(a, "--help") == 0 ||
        (strncmp(a, "-help=", 6) == 0 && strcmp(a + 6, "0") != 0) ||
        strcmp(a, "-version") == 0 || strcmp(a, "--version") == 0 ||
        (strncmp(a, "-version=", 9) == 0 && strcmp(a + 9, "0") != 0)) {
      return;
    }
    if (strncmp(a, "-minimize_crash=", 16) == 0) want_min = (strcmp(a + 16, "0") != 0);
    if (strncmp(a, "-cleanse_crash=", 15) == 0) want_cleanse = (strcmp(a + 15, "0") != 0);
  }
  if (!want_min && !want_cleanse) return;
  bool has_asan = (dlsym(RTLD_DEFAULT, "__asan_init") != NULL);
  bool has_ubsan = (dlsym(RTLD_DEFAULT, "__ubsan_handle_type_mismatch_v1") != NULL);
  if (!has_asan && !has_ubsan) return;
  const char *ao = getenv("ASAN_OPTIONS");
  const char *uo = getenv("UBSAN_OPTIONS");
  if ((ao && strstr(ao, "suppressions=") != NULL) || (uo && strstr(uo, "suppressions=") != NULL)) return;
  bool need_asan = has_asan && (!ao || strstr(ao, "symbolize=") == NULL);
  bool need_ubsan = has_ubsan && (!uo || strstr(uo, "symbolize=") == NULL);
  if (!need_asan && !need_ubsan) return;
  char exe_path[4096];
#if defined(__linux__)
  snprintf(exe_path, sizeof exe_path, "/proc/self/exe");
#elif defined(__APPLE__)
  uint32_t exe_sz = (uint32_t)sizeof exe_path;
  if (_NSGetExecutablePath(exe_path, &exe_sz) != 0) return;
#else
  return;
#endif
  bool updated = false;
  if (need_asan && append_env_symbolize0("ASAN_OPTIONS")) updated = true;
  if (need_ubsan && append_env_symbolize0("UBSAN_OPTIONS")) updated = true;
  if (updated && setenv("TF_NO_REEXEC_SYM", "1", 1) == 0) {
    execv(exe_path, argv);
  }
}

static bool process_has_multiple_threads(void) {
#if defined(__APPLE__)
  thread_act_array_t list = NULL;
  mach_msg_type_number_t count = 0;
  if (task_threads(mach_task_self(), &list, &count) == KERN_SUCCESS) {
    if (list) {
      for (mach_msg_type_number_t i = 0; i < count; ++i) {
        (void)mach_port_deallocate(mach_task_self(), list[i]);
      }
      (void)vm_deallocate(mach_task_self(), (vm_address_t)list, (vm_size_t)count * sizeof(thread_act_t));
    }
    return count > 1u;
  }
  return false;
#elif defined(__linux__)
  FILE *f = fopen("/proc/self/status", "rb");
  if (!f) return false;
  char line[256];
  unsigned threads = 1u;
  while (fgets(line, sizeof line, f)) {
    if (strncmp(line, "Threads:", 8) == 0) {
      unsigned long v = strtoul(line + 8, NULL, 10);
      if (v > 0) threads = (unsigned)v;
      break;
    }
  }
  fclose(f);
  return threads > 1u;
#else
  return false;
#endif
}

static bool mkdir_p_path(const char *path) {
  if (!path || !path[0]) return false;
  char buf[4096];
  size_t len = strlen(path);
  if (len >= sizeof buf) return false;
  memcpy(buf, path, len + 1u);
  for (size_t i = 1; i < len; ++i) {
    if (buf[i] == '/') {
      buf[i] = '\0';
      if (buf[0] != '\0' && mkdir(buf, 0755) != 0 && errno != EEXIST) return false;
      buf[i] = '/';
    }
  }
  if (mkdir(buf, 0755) != 0 && errno != EEXIST) return false;
  return is_dir_path(path);
}

int main(int argc, char **argv) {
  __tf_fuzzer_engine_present();
  g_main_thread = pthread_self();
  atomic_store_explicit(&g_main_thread_set, true, memory_order_release);
  if (argc > 0 && argv && argv[0]) g_orig_argv0 = argv[0];
  maybe_reexec_without_symbolizer(argc, argv);
  {
    mode_t m = umask(0);
    umask(m);
    g_file_mode = (mode_t)(0666u & ~(unsigned)m);
  }
  g_start_ns = monotonic_ns();
  update_rss_kb();

  /* libFuzzer contract: invoke LLVMFuzzerInitialize before flag parsing; ignore non-zero return with a warning. */
  int init_argc = argc;
  char **init_argv = argv;
  int init_rc = LLVMFuzzerInitialize(&init_argc, &init_argv);
  if (init_rc != 0) {
    fprintf(stderr, "WARNING: libtf_fuzzer: LLVMFuzzerInitialize returned non-zero (%d); continuing per libFuzzer contract\n",
            init_rc);
  }
  g_init_ns = monotonic_ns() - g_start_ns;

  if (!parse_args(init_argc, init_argv)) {
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    cleanup_state();
    return TF_EXIT_CONFIG;
  }
  if (g_cfg.show_version) {
    fprintf(stderr, "libtf_fuzzer %s\n", TF_FUZZER_VERSION);
    cleanup_state();
    return TF_EXIT_OK;
  }
  if (g_cfg.show_help) {
    print_help(init_argc > 0 ? init_argv[0] : "tf_fuzzer");
    cleanup_state();
    return TF_EXIT_OK;
  }
  int pf = preflight_output_paths();
  if (pf != 0) {
    if (pf == 2) write_summary_safe("error", TF_EXIT_CONFIG, 0);
    cleanup_state();
    return TF_EXIT_CONFIG;
  }
  int mode_count = (g_cfg.merge ? 1 : 0) + (g_cfg.minimize_crash ? 1 : 0) + (g_cfg.cleanse_crash ? 1 : 0);
  if (mode_count > 1) {
    fprintf(stderr, "TF_FUZZER: -merge=1, -minimize_crash=1, and -cleanse_crash=1 cannot be combined\n");
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    cleanup_state();
    return TF_EXIT_CONFIG;
  }
  if (g_cfg.dict_path && !load_dict(g_cfg.dict_path)) {
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    cleanup_state();
    return TF_EXIT_CONFIG;
  }
  if (!g_cfg.seed_set) {
    g_cfg.seed = monotonic_ns() ^ ((uint64_t)getpid() << 32) ^ UINT64_C(0x9e3779b97f4a7c15);
    if (!g_cfg.seed) g_cfg.seed = 1u;
  }
  g_rng = g_cfg.seed;

  /* Classify positional arguments: single-file replay mode vs corpus directory fuzz mode */
  bool any_file = false;
  bool any_dir = false;
  const char *out_corpus_dir = NULL;
  for (size_t i = 0; i < g_cfg.num_positionals; ++i) {
    if (is_dir_path(g_cfg.positionals[i])) {
      any_dir = true;
      if (!out_corpus_dir) out_corpus_dir = g_cfg.positionals[i];
    } else if (is_reg_path(g_cfg.positionals[i])) {
      any_file = true;
    } else if (g_cfg.create_missing_dirs && !g_cfg.minimize_crash && !g_cfg.cleanse_crash &&
               mkdir_p_path(g_cfg.positionals[i])) {
      any_dir = true;
      if (!out_corpus_dir) out_corpus_dir = g_cfg.positionals[i];
    } else {
      fprintf(stderr, "TF_FUZZER: input path not found: %s\n", g_cfg.positionals[i]);
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      cleanup_state();
      return TF_EXIT_CONFIG;
    }
  }
  if (out_corpus_dir && !g_cfg.merge && !g_cfg.minimize_crash && !g_cfg.cleanse_crash &&
      access(out_corpus_dir, W_OK) != 0) {
    fprintf(stderr, "WARNING: libtf_fuzzer: output corpus directory '%s' is not writable (errno=%d: %s); new units cannot be saved\n",
            out_corpus_dir, errno, strerror(errno));
  }
  if ((g_cfg.fork_workers > 0 || g_cfg.merge || g_cfg.minimize_crash || g_cfg.cleanse_crash) &&
      process_has_multiple_threads()) {
    fprintf(stderr,
            "WARNING: libtf_fuzzer: multiple threads detected after LLVMFuzzerInitialize; "
            "fork-based modes (-fork/-merge/-minimize_crash/-cleanse_crash) may hang if target waits on background threads\n");
  }

  /* Auto-expand max_len up to 1 MiB to match largest seed when -max_len is not explicitly set. */
  if (!g_cfg.max_len_set && !g_cfg.merge && !g_cfg.minimize_crash && !g_cfg.cleanse_crash &&
      !(any_file && !any_dir) && g_cfg.num_positionals > 0) {
    uint64_t max_seed = scan_corpus_max_seed_size();
    g_cfg.max_len = (size_t)tf_corpus_auto_max_len((uint64_t)TF_DEFAULT_MAX_LEN, max_seed,
                                                   (uint64_t)TF_MAX_INPUT_LIMIT);
  }

  g_splice_cap = g_cfg.max_len ? g_cfg.max_len : 1u;
  g_splice_buf = malloc(g_splice_cap);
  if (!g_splice_buf) {
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    cleanup_state();
    return TF_EXIT_CONFIG;
  }
  init_guard_buffer(g_cfg.max_len);
  init_asan_shadow_bounds();
  init_ptr_map_ranges();

  g_track_unit_time = g_cfg.print_final_stats;

  install_signal_handlers();

  if (g_cfg.merge) {
    if (g_cfg.num_positionals < 2) {
      fprintf(stderr, "TF_FUZZER: -merge=1 requires at least 2 corpus directories (<dest> <src...>)\n");
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      cleanup_state();
      return TF_EXIT_CONFIG;
    }
    for (size_t i = 0; i < g_cfg.num_positionals; ++i) {
      if (!is_dir_path(g_cfg.positionals[i])) {
        fprintf(stderr, "TF_FUZZER: -merge=1 requires directories, invalid path: %s\n", g_cfg.positionals[i]);
        write_summary_safe("error", TF_EXIT_CONFIG, 0);
        cleanup_state();
        return TF_EXIT_CONFIG;
      }
    }
  }

  size_t info_max_len = g_cfg.max_len;
  const char *max_len_tag = "";
  if (g_cfg.merge) {
    info_max_len = g_cfg.max_len_set ? g_cfg.max_len : (size_t)TF_REPLAY_HARD_LIMIT;
    max_len_tag = " (merge)";
  } else if (g_cfg.minimize_crash) {
    info_max_len = g_cfg.max_len_set ? g_cfg.max_len : (size_t)TF_REPLAY_HARD_LIMIT;
    max_len_tag = " (minimize)";
  } else if (g_cfg.cleanse_crash) {
    info_max_len = g_cfg.max_len_set ? g_cfg.max_len : (size_t)TF_REPLAY_HARD_LIMIT;
    max_len_tag = " (cleanse)";
  } else if (g_cfg.num_positionals > 0) {
    bool all_reg = true;
    for (size_t i = 0; i < g_cfg.num_positionals; ++i) {
      if (!is_reg_path(g_cfg.positionals[i])) {
        all_reg = false;
        break;
      }
    }
    if (all_reg) {
      info_max_len = (size_t)TF_REPLAY_HARD_LIMIT;
      max_len_tag = " (replay)";
    }
  }
  fprintf(stderr, "INFO: libtf_fuzzer %s seed=%" PRIu64 " counters=%zu max_len=%zu%s\n",
          TF_FUZZER_VERSION, g_cfg.seed, g_total_counters, info_max_len, max_len_tag);
  if (g_total_counters == 0 && !g_cfg.minimize_crash && !g_cfg.cleanse_crash) {
    fprintf(stderr, "WARNING: no coverage counters registered (counters=0); compile target with -fsanitize=fuzzer or -fsanitize=fuzzer-no-link\n");
    if (g_cfg.strict_flags) {
      fprintf(stderr, "TF_FUZZER: counters=0 rejected by -strict_flags=1\n");
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      cleanup_state();
      return TF_EXIT_CONFIG;
    }
  }

  uint64_t deadline_ns = 0;
  if (g_cfg.max_total_time) {
    uint64_t span = g_cfg.max_total_time * UINT64_C(1000000000);
    deadline_ns = (UINT64_MAX - g_start_ns < span) ? UINT64_MAX : (g_start_ns + span);
  }

  if (g_cfg.merge) {
    int rc = run_merge_mode(deadline_ns);
    cleanup_state();
    return rc;
  }
  if (g_cfg.minimize_crash) {
    int rc = run_minimize_mode(deadline_ns);
    cleanup_state();
    return rc;
  }
  if (g_cfg.cleanse_crash) {
    int rc = run_cleanse_mode(deadline_ns);
    cleanup_state();
    return rc;
  }

  /* Shared-memory multi-process fork mode (-fork=N or -ignore_crashes=1) */
  char auto_corpus_dir[4096];
  auto_corpus_dir[0] = '\0';
  bool using_auto_corpus = false;
  if ((g_cfg.fork_workers > 0 || g_cfg.ignore_crashes) && !(any_file && !any_dir)) {
    if (!out_corpus_dir) {
      const char *tmp_base = getenv("TMPDIR");
      if (!tmp_base || !tmp_base[0]) tmp_base = "/tmp";
      int tn = snprintf(auto_corpus_dir, sizeof auto_corpus_dir, "%s/tf-fork-corpus-XXXXXX", tmp_base);
      if (tn > 0 && (size_t)tn < sizeof auto_corpus_dir && mkdtemp(auto_corpus_dir) != NULL) {
        out_corpus_dir = auto_corpus_dir;
        using_auto_corpus = true;
        fprintf(stderr, "INFO: -fork/-ignore_crashes without corpus dir; using temporary shared corpus %s\n",
                auto_corpus_dir);
      } else {
        fprintf(stderr, "WARNING: -fork/-ignore_crashes without corpus dir and failed to create temp dir; progress will not persist across restarts\n");
      }
    }
    unsigned nworkers = g_cfg.fork_workers ? g_cfg.fork_workers : 1u;
    size_t cov_sz = g_total_counters ? g_total_counters : 1u;
    void *scov = mmap(NULL, cov_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    void *sstat = mmap(NULL, sizeof(shared_stats), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (scov == MAP_FAILED || sstat == MAP_FAILED) {
      if (scov != MAP_FAILED) munmap(scov, cov_sz);
      if (sstat != MAP_FAILED) munmap(sstat, sizeof(shared_stats));
      if (using_auto_corpus) cleanup_temp_dir(auto_corpus_dir);
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      cleanup_state();
      return TF_EXIT_CONFIG;
    }
    g_shared_cov = (uint8_t *)scov;
    g_shared_cov_len = cov_sz;
    g_shared_stats = (shared_stats *)sstat;
    atomic_init(&g_shared_stats->new_units_added, 0);
    atomic_init(&g_shared_stats->slowest_unit_ns, 0);
    g_shared_vp = g_shared_stats->shared_vp;
    atomic_store_explicit(&g_shared_stats->total_execs, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->total_features, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->total_crashes, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->peak_worker_rss_kb, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->bad_seed_count, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->saw_leak, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->last_crash_sig, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->artifact_published, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->artifacts_saved, 0, memory_order_relaxed);
    atomic_store_explicit(&g_shared_stats->warn_artifact_cap_emitted, 0, memory_order_relaxed);
    g_shared_stats->max_artifacts = g_cfg.ignore_crashes ? 100u : 0u;
    if (g_cfg.ignore_crashes) {
      const char *env_ma = getenv("TF_MAX_ARTIFACTS");
      if (env_ma && env_ma[0]) {
        uint64_t parsed_ma = 0;
        if (parse_u64(env_ma, 1000000u, &parsed_ma)) {
          g_shared_stats->max_artifacts = (uint32_t)parsed_ma;
        }
      }
    }
    g_shared_stats->last_artifact_sig = 0;
    g_shared_stats->last_artifact[0] = '\0';

    pid_t pids[256];
    bool stop_requested[256];
    bool sigterm_sent[256];
    bool sigkill_sent[256];
    for (unsigned i = 0; i < nworkers; ++i) {
      pids[i] = -1;
      stop_requested[i] = false;
      sigterm_sent[i] = false;
      sigkill_sent[i] = false;
      atomic_store_explicit(&g_shared_stats->worker_clean_exit[i], 0u, memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->worker_execs[i], 0u, memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->worker_flushed[i], 0u, memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->active_seed_valid[i], 0u, memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->active_input_valid[i], 0u, memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->active_input_seq[i], 0u, memory_order_relaxed);
    }
    uint64_t spawn_seq = 0;
    unsigned active = 0;
    bool crash_stop = false;
    bool respawn_exhausted = false;
    bool infra_error = false;
    uint64_t crash_count = 0;
    uint64_t max_respawns = g_cfg.ignore_crashes ? 1000u : 0u;
    bool explicit_max_respawns = false;
    if (g_cfg.ignore_crashes) {
      const char *env_mr = getenv("TF_MAX_RESPAWNS");
      if (env_mr && env_mr[0]) {
        uint64_t parsed_mr = 0;
        if (parse_u64(env_mr, 1000000u, &parsed_mr) && parsed_mr > 0) {
          max_respawns = parsed_mr;
          explicit_max_respawns = true;
        }
      }
    }
    uint64_t stalled_respawns = 0;
    uint64_t total_respawns = 0;
    const uint64_t max_total_respawns = explicit_max_respawns ? max_respawns : 100000u;
    uint64_t last_shared_ft = 0;
    uint64_t stop_sent_ns = 0;

    sigset_t fork_intr_mask, fork_old_mask;
    sigemptyset(&fork_intr_mask);
    sigaddset(&fork_intr_mask, SIGINT);
    sigaddset(&fork_intr_mask, SIGTERM);

    pid_t sup_pid = getpid();
    for (unsigned i = 0; i < nworkers && !g_interrupted; ++i) {
      atomic_store_explicit(&g_shared_stats->worker_clean_exit[i], 0u, memory_order_relaxed);
      atomic_store_explicit(&g_shared_stats->active_seed_valid[i], 0u, memory_order_relaxed);
      stop_requested[i] = false;
      fflush(NULL);
      (void)sigprocmask(SIG_BLOCK, &fork_intr_mask, &fork_old_mask);
      pid_t pid = fork();
      if (pid == 0) {
        g_parent_pid = sup_pid;
#ifdef __linux__
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() != sup_pid) _exit(TF_EXIT_INTERRUPT);
#endif
        g_is_child = 1;
        g_worker_slot = (int)i;
        (void)sigprocmask(SIG_SETMASK, &fork_old_mask, NULL);
        g_suppress_stack_trace = g_cfg.ignore_crashes;
        g_cfg.fork_workers = 0;
        g_cfg.ignore_crashes = false;
        g_cfg.summary_path = NULL;
        g_cfg.print_final_stats = false;
        g_cfg.seed = g_cfg.seed + (uint64_t)(i + 1u) * UINT64_C(1000003);
        g_rng = g_cfg.seed;
        goto worker_entry;
      } else if (pid > 0) {
        (void)sigprocmask(SIG_SETMASK, &fork_old_mask, NULL);
        pids[i] = pid;
        ++active;
        ++spawn_seq;
      } else {
        (void)sigprocmask(SIG_SETMASK, &fork_old_mask, NULL);
        infra_error = true;
      }
    }

    uint64_t slot_execs[256];
    memset(slot_execs, 0, sizeof slot_execs);
    int64_t orig_worker_runs = g_cfg.runs;

    struct timespec nap = {0, 2000000L}; /* 2 ms */
    while (active > 0) {
      bool reaped_any = false;
      for (unsigned i = 0; i < nworkers; ++i) {
        if (pids[i] <= 0) continue;
        int wstatus = 0;
        pid_t done = waitpid(pids[i], &wstatus, WNOHANG);
        if (done == pids[i]) {
          reaped_any = true;
          pids[i] = -1;
          --active;
          uint64_t wex = atomic_exchange_explicit(&g_shared_stats->worker_execs[i], 0u, memory_order_relaxed);
          slot_execs[i] += wex;
          if (atomic_exchange_explicit(&g_shared_stats->worker_flushed[i], 1u, memory_order_acq_rel) == 0u) {
            if (wex > 0) {
              atomic_fetch_add_explicit(&g_shared_stats->total_execs, wex, memory_order_relaxed);
            }
          }
          bool clean = atomic_load_explicit(&g_shared_stats->worker_clean_exit[i], memory_order_acquire) != 0u;
          bool handled_crash =
              atomic_load_explicit(&g_shared_stats->worker_handled_crash[i], memory_order_acquire) != 0u;
          bool in_target =
              atomic_load_explicit(&g_shared_stats->worker_in_target[i], memory_order_acquire) != 0u;
          bool stopped_by_sup_sig =
              (sigterm_sent[i] && WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGTERM) ||
              (sigkill_sent[i] && WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL);
          bool died_in_target = in_target && !clean && !handled_crash && !stopped_by_sup_sig;
          bool config_err = WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == TF_EXIT_CONFIG && !died_in_target;
          bool clean_intr = WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == TF_EXIT_INTERRUPT && clean;
          bool explicit_crash = WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == TF_EXIT_CRASH;
          bool crashed = explicit_crash || handled_crash || died_in_target;
          if (!crashed && !stopped_by_sup_sig && !clean_intr) {
            crashed = WIFSIGNALED(wstatus) || (!config_err && !clean);
          }
          bool crashed_in_seed = false;
          bool was_bad_seed = false;
          if (crashed && atomic_load_explicit(&g_shared_stats->active_seed_valid[i], memory_order_acquire) != 0u) {
            /* Worker crashed while loading a seed: record it so respawned workers skip it instead of looping. */
            crashed_in_seed = true;
            was_bad_seed = record_bad_seed_hash(g_shared_stats->active_seed_hash[i]);
            atomic_store_explicit(&g_shared_stats->active_seed_valid[i], 0u, memory_order_release);
          }
          if (config_err) {
            infra_error = true;
          } else if (crashed) {
            ++crash_count;
            atomic_fetch_add_explicit(&g_shared_stats->total_crashes, 1u, memory_order_relaxed);
            if (!handled_crash && (WIFSIGNALED(wstatus) || died_in_target)) {
              int wsig = WIFSIGNALED(wstatus) ? WTERMSIG(wstatus) : 0;
              if (wsig > 0) {
                int expected_sig = 0;
                (void)atomic_compare_exchange_strong_explicit(&g_shared_stats->last_crash_sig, &expected_sig, wsig,
                                                              memory_order_release, memory_order_relaxed);
              }
              bool recovered_art = false;
              uint32_t in_valid = atomic_load_explicit(&g_shared_stats->active_input_valid[i], memory_order_acquire);
              uint64_t in_seq = atomic_load_explicit(&g_shared_stats->active_input_seq[i], memory_order_acquire);
              uint32_t in_len = g_shared_stats->active_input_len[i];
              if (in_valid != 0u && in_seq > 0u && (in_seq & 1u) == 0u && in_len <= 65536u) {
                int save_err = 0;
                char failed_path[512];
                g_cur_input = g_shared_stats->active_input_buf[i];
                g_cur_size = (size_t)in_len;
                g_in_supervisor_recovery = 1;
                g_pending_artifact_sig = wsig;
                recovered_art = save_artifact_safe_ex("crash", &save_err, failed_path, sizeof failed_path);
                g_pending_artifact_sig = 0;
                g_in_supervisor_recovery = 0;
                g_cur_input = NULL;
                if (recovered_art) {
                  if (wsig > 0) {
                    fprintf(stderr, "TF_FUZZER: fork worker %u (pid=%ld) terminated by signal %d, artifact=%s\n",
                            i, (long)done, wsig, g_saved_artifact);
                  } else {
                    fprintf(stderr, "TF_FUZZER: fork worker %u (pid=%ld) exited inside target (code=%d), artifact=%s\n",
                            i, (long)done, WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1, g_saved_artifact);
                  }
                } else if (save_err != 0) {
                  report_artifact_save_error_safe("crash", failed_path, save_err);
                }
                print_crash_input_dump_safe(g_shared_stats->active_input_buf[i], (size_t)in_len);
                g_saved_artifact[0] = '\0';
              }
              atomic_store_explicit(&g_shared_stats->active_input_valid[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->worker_in_target[i], 0u, memory_order_relaxed);
              if (!recovered_art) {
                if (wsig > 0) {
                  fprintf(stderr, "TF_FUZZER: fork worker %u (pid=%ld) terminated by signal %d (no artifact saved by this worker)\n",
                          i, (long)done, wsig);
                } else {
                  fprintf(stderr, "TF_FUZZER: fork worker %u (pid=%ld) exited inside target (code=%d, no artifact saved)\n",
                          i, (long)done, WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1);
                }
              }
            }
            /* When timed and TF_MAX_RESPAWNS is not explicitly pinned, reset stall budget on coverage progress. */
            if (g_cfg.ignore_crashes && deadline_ns && !explicit_max_respawns && total_respawns < max_total_respawns) {
              uint64_t cur_ft = 0;
              count_shared_cov_and_ft(NULL, &cur_ft);
              if (cur_ft > last_shared_ft) {
                last_shared_ft = cur_ft;
                stalled_respawns = 0;
              }
            }
            /* For -runs=0 (seeds-only), keep respawning while seed loading crashed so remaining seeds execute
             * (slot_seed_cursor advances even if bad_seed_hashes reaches its 4096-entry cap). */
            bool slot_runs_done = (orig_worker_runs > 0 && slot_execs[i] >= (uint64_t)orig_worker_runs) ||
                                  (orig_worker_runs == 0 && !crashed_in_seed);
            bool cur_stop = crash_stop || respawn_exhausted || infra_error || g_interrupted || slot_runs_done ||
                            (deadline_ns && monotonic_ns() >= deadline_ns);
            uint64_t eff_respawns = (total_respawns >= max_total_respawns) ? max_respawns : stalled_respawns;
            if (!g_cfg.ignore_crashes) {
              crash_stop = true;
            } else if (tf_fork_should_respawn(1, cur_stop ? 1 : 0, eff_respawns, max_respawns)) {
              if (!was_bad_seed || explicit_max_respawns) ++stalled_respawns;
              ++total_respawns;
              atomic_store_explicit(&g_shared_stats->worker_clean_exit[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->worker_execs[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->worker_flushed[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->active_seed_valid[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->active_input_valid[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->worker_in_target[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->worker_handled_crash[i], 0u, memory_order_relaxed);
              atomic_store_explicit(&g_shared_stats->active_input_seq[i], 0u, memory_order_relaxed);
              stop_requested[i] = false;
              sigterm_sent[i] = false;
              sigkill_sent[i] = false;
              fflush(NULL);
              (void)sigprocmask(SIG_BLOCK, &fork_intr_mask, &fork_old_mask);
              pid_t npid = fork();
              if (npid == 0) {
                g_parent_pid = sup_pid;
#ifdef __linux__
                (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
                if (getppid() != sup_pid) _exit(TF_EXIT_INTERRUPT);
#endif
                g_is_child = 1;
                g_is_respawned_worker = true;
                g_worker_slot = (int)i;
                (void)sigprocmask(SIG_SETMASK, &fork_old_mask, NULL);
                g_saved_artifact[0] = '\0';
                g_suppress_stack_trace = true;
                g_cfg.fork_workers = 0;
                g_cfg.ignore_crashes = false;
                g_cfg.summary_path = NULL;
                g_cfg.print_final_stats = false;
                if (orig_worker_runs > 0) {
                  uint64_t rem = (slot_execs[i] < (uint64_t)orig_worker_runs)
                                   ? ((uint64_t)orig_worker_runs - slot_execs[i])
                                   : 0u;
                  g_cfg.runs = (int64_t)rem;
                }
                g_cfg.seed = g_cfg.seed + (++spawn_seq) * UINT64_C(1000003);
                g_rng = g_cfg.seed;
                goto worker_entry;
              } else if (npid > 0) {
                (void)sigprocmask(SIG_SETMASK, &fork_old_mask, NULL);
                pids[i] = npid;
                ++active;
                ++spawn_seq;
              } else {
                (void)sigprocmask(SIG_SETMASK, &fork_old_mask, NULL);
                infra_error = true;
              }
            } else if (tf_fork_is_respawn_exhausted(1, cur_stop ? 1 : 0, eff_respawns, max_respawns)) {
              respawn_exhausted = true;
            }
          }
        } else if (done < 0 && errno != EINTR) {
          pids[i] = -1;
          --active;
          infra_error = true;
        }
      }
      if (active == 0) break;
      uint64_t now = monotonic_ns();
      bool is_deadline_only = (!crash_stop && !respawn_exhausted && !infra_error && !g_interrupted &&
                               deadline_ns && now >= deadline_ns);
      bool want_stop = crash_stop || respawn_exhausted || infra_error || g_interrupted ||
                       (deadline_ns && now >= deadline_ns);
      if (want_stop) {
        if (is_deadline_only) {
          atomic_store_explicit(&g_shared_stats->deadline_stop, 1u, memory_order_release);
        } else {
          atomic_store_explicit(&g_shared_stats->deadline_stop, 0u, memory_order_release);
        }
        uint64_t grace_ns = is_deadline_only ? UINT64_C(5000000000) : UINT64_C(2000000000);
        if (stop_sent_ns == 0) {
          stop_sent_ns = now;
          for (unsigned i = 0; i < nworkers; ++i) {
            if (pids[i] > 0) {
              stop_requested[i] = true;
              sigterm_sent[i] = true;
              kill(pids[i], SIGTERM);
            }
          }
        } else if (now >= stop_sent_ns && (now - stop_sent_ns) >= grace_ns) {
          /* Grace period elapsed: force-kill any hung workers so supervisor always terminates. */
          for (unsigned i = 0; i < nworkers; ++i) {
            if (pids[i] > 0) {
              stop_requested[i] = true;
              sigkill_sent[i] = true;
              kill(pids[i], SIGKILL);
            }
          }
        }
      }
      if (!reaped_any && active > 0) nanosleep(&nap, NULL);
    }

    /* Count shared corpus files before removing temporary auto corpus dir. */
    g_corpus_len = count_corpus_dir_files(out_corpus_dir);
    if (using_auto_corpus) cleanup_temp_dir(auto_corpus_dir);
    g_execs = atomic_load_explicit(&g_shared_stats->total_execs, memory_order_relaxed);
    g_corpus_save_errors += atomic_load_explicit(&g_shared_stats->corpus_save_errors, memory_order_relaxed);
    uint64_t fork_edges = 0, fork_ft = 0;
    count_shared_cov_and_ft(&fork_edges, &fork_ft);
    g_total_edges = fork_edges;
    g_new_units_added = atomic_load(&g_shared_stats->new_units_added);
    g_slowest_unit_ns = atomic_load(&g_shared_stats->slowest_unit_ns);
    g_total_features = fork_ft;
    g_crash_count = crash_count;
    uint64_t self_rss = update_rss_kb();
    uint64_t peak_rss = atomic_load_explicit(&g_shared_stats->peak_worker_rss_kb, memory_order_relaxed);
    struct rusage cru;
    if (getrusage(RUSAGE_CHILDREN, &cru) == 0) {
#ifdef __APPLE__
      uint64_t crss = (uint64_t)cru.ru_maxrss / 1024u;
#else
      uint64_t crss = (uint64_t)cru.ru_maxrss;
#endif
      if (crss > peak_rss) peak_rss = crss;
    }
    if (self_rss > peak_rss) peak_rss = self_rss;
    atomic_store_explicit(&g_cached_rss_kb, peak_rss, memory_order_relaxed);

    int outcome = tf_fork_final_status(infra_error ? 1 : 0, crash_stop ? 1 : 0,
                                       respawn_exhausted ? 1 : 0, g_interrupted ? 1 : 0);
    int rc = TF_EXIT_OK;
    const char *st_str = "ok";
    int sig_out = 0;
    if (outcome == TF_FORK_OUT_ERROR) {
      rc = TF_EXIT_CONFIG;
      st_str = "error";
    } else if (outcome == TF_FORK_OUT_CRASH) {
      rc = TF_EXIT_CRASH;
      st_str = atomic_load_explicit(&g_shared_stats->saw_leak, memory_order_acquire) ? "leak" : "crash";
      bool pub = (atomic_load_explicit(&g_shared_stats->artifact_published, memory_order_acquire) == 2u);
      if (pub) {
        size_t alen = bounded_strlen(g_shared_stats->last_artifact, sizeof g_saved_artifact - 1u);
        memcpy(g_saved_artifact, g_shared_stats->last_artifact, alen);
        g_saved_artifact[alen] = '\0';
      }
      if (strcmp(st_str, "crash") == 0) {
        sig_out = pub ? g_shared_stats->last_artifact_sig
                      : atomic_load_explicit(&g_shared_stats->last_crash_sig, memory_order_acquire);
      }
    } else if (outcome == TF_FORK_OUT_CRASH_LIMIT) {
      rc = TF_EXIT_CRASH;
      st_str = "crash_limit";
      bool pub = (atomic_load_explicit(&g_shared_stats->artifact_published, memory_order_acquire) == 2u);
      if (pub) {
        size_t alen = bounded_strlen(g_shared_stats->last_artifact, sizeof g_saved_artifact - 1u);
        memcpy(g_saved_artifact, g_shared_stats->last_artifact, alen);
        g_saved_artifact[alen] = '\0';
      }
      sig_out = pub ? g_shared_stats->last_artifact_sig
                    : atomic_load_explicit(&g_shared_stats->last_crash_sig, memory_order_acquire);
      fprintf(stderr,
              "TF_FUZZER: respawn limit reached (stalled=%" PRIu64 "/%" PRIu64 ", total=%" PRIu64 "; override with TF_MAX_RESPAWNS=N)\n",
              stalled_respawns, max_respawns, total_respawns);
    } else if (outcome == TF_FORK_OUT_INTERRUPTED) {
      rc = TF_EXIT_INTERRUPT;
      st_str = "interrupted";
      sig_out = g_interrupt_sig;
    }
    if (rc == TF_EXIT_OK && !g_cfg.ignore_crashes &&
        atomic_load_explicit(&g_shared_stats->saw_leak, memory_order_acquire) != 0u) {
      rc = TF_EXIT_CRASH;
      st_str = "leak";
      g_crash_count = crash_count ? crash_count : 1u;
    }
    if (rc == TF_EXIT_OK && g_cfg.detect_leaks && g_lsan_check && g_lsan_check() != 0) {
      rc = TF_EXIT_CRASH;
      st_str = "leak";
      g_crash_count = crash_count + 1u;
    }
    if (g_saved_artifact[0]) {
      fprintf(stderr, "FORK-DONE workers=%u crashes=%" PRIu64 " execs=%" PRIu64 " cov=%" PRIu64 " ft=%" PRIu64 " status=%s artifact=%s\n",
              nworkers, crash_count, g_execs, fork_edges, fork_ft, st_str, g_saved_artifact);
    } else if (outcome == TF_FORK_OUT_CRASH || outcome == TF_FORK_OUT_CRASH_LIMIT) {
      fprintf(stderr, "FORK-DONE workers=%u crashes=%" PRIu64 " execs=%" PRIu64 " cov=%" PRIu64 " ft=%" PRIu64 " status=%s artifact=none\n",
              nworkers, crash_count, g_execs, fork_edges, fork_ft, st_str);
    } else {
      fprintf(stderr, "FORK-DONE workers=%u crashes=%" PRIu64 " execs=%" PRIu64 " cov=%" PRIu64 " ft=%" PRIu64 " status=%s\n",
              nworkers, crash_count, g_execs, fork_edges, fork_ft, st_str);
    }
    if (g_cfg.print_final_stats) {
      uint64_t elapsed_ns = monotonic_ns() - g_start_ns;
      double secs = (double)elapsed_ns / 1e9;
      uint64_t eps = secs > 0.0 ? (uint64_t)((double)g_execs / secs) : g_execs;
      fprintf(stderr, "stat::number_of_executed_units: %" PRIu64 "\n", g_execs);
      fprintf(stderr, "stat::new_units_added: %" PRIu64 "\n", g_new_units_added);
      fprintf(stderr, "stat::slowest_unit_time_sec: %" PRIu64 "\n", g_slowest_unit_ns / UINT64_C(1000000000));
      fprintf(stderr, "stat::average_exec_per_sec: %" PRIu64 "\n", eps);
      fprintf(stderr, "stat::peak_rss_mb: %" PRIu64 "\n", peak_rss / 1024u);
    }
    if (!write_summary_safe(st_str, rc, sig_out)) rc = TF_EXIT_CONFIG;
    if ((!g_cfg.detect_leaks && g_lsan_disable) || strcmp(st_str, "leak") == 0 || rc == TF_EXIT_INTERRUPT) {
      fflush(NULL);
      cleanup_state();
      _exit(rc);
    }
    cleanup_state();
    return rc;
  }

worker_entry:

  if (any_file && !any_dir) {
    bool has_explicit_art = g_cfg.artifact_prefix_set ||
                            (g_cfg.exact_artifact_path && g_cfg.exact_artifact_path[0]);
    g_replay_suppress_default_artifact = has_explicit_art ? 0 : 1;
    uint64_t repeat = (g_cfg.runs > 0) ? (uint64_t)g_cfg.runs : 1u;
    start_watchdog(deadline_ns);
    bool timed_out = false;
    size_t files_executed = 0;
    for (size_t i = 0; i < g_cfg.num_positionals && !g_interrupted; ++i) {
      if (replay_time_expired(deadline_ns)) {
        timed_out = true;
        break;
      }
      uint8_t *data = NULL;
      size_t sz = 0;
      int action = 0;
      if (!read_file_with_policy(g_cfg.positionals[i], TF_LEN_MODE_REPLAY, &data, &sz, &action)) {
        stop_watchdog();
        fprintf(stderr, "TF_FUZZER: failed to read input (or exceeds hard limit): %s\n", g_cfg.positionals[i]);
        write_summary_safe("error", TF_EXIT_CONFIG, 0);
        cleanup_state();
        return TF_EXIT_CONFIG;
      }
      ensure_guard_buffer(sz);
      uint64_t t0 = monotonic_ns();
      uint64_t gained = 0;
      bool exec_ok = true;
      uint64_t j = 0;
      for (; j < repeat && !g_interrupted; ++j) {
        if (replay_time_expired(deadline_ns)) {
          timed_out = true;
          break;
        }
        exec_ok = execute_one_ex(data, sz, false, true, false, &gained);
        if (!exec_ok) break;
      }
      uint64_t t1 = monotonic_ns();
      free(data);
      if (!exec_ok) {
        stop_watchdog();
        fprintf(stderr, "TF_FUZZER: failed to allocate execution buffer for: %s\n", g_cfg.positionals[i]);
        write_summary_safe("error", TF_EXIT_CONFIG, 0);
        cleanup_state();
        return TF_EXIT_CONFIG;
      }
      if (j > 0) {
        ++files_executed;
        fprintf(stderr, "Executed %s in %" PRIu64 " ms\n",
                g_cfg.positionals[i], (t1 >= t0) ? ((t1 - t0) / UINT64_C(1000000)) : 0u);
      }
      if (timed_out) break;
    }
    if (timed_out) {
      fprintf(stderr, "TF_FUZZER: warning: replay stopped early due to -max_total_time\n");
    }
    stop_watchdog();
    (void)count_local_edges();
    update_rss_kb();
    int rc = g_interrupted ? TF_EXIT_INTERRUPT : TF_EXIT_OK;
    const char *rep_status = g_interrupted ? "interrupted" : "ok";
    int rep_sig = g_interrupted ? g_interrupt_sig : 0;
    if (rc == TF_EXIT_OK && g_cfg.detect_leaks && g_lsan_check && g_lsan_check() != 0) {
      rc = TF_EXIT_CRASH;
      rep_status = "leak";
      g_crash_count = 1;
      if (g_shared_stats) atomic_store_explicit(&g_shared_stats->saw_leak, 1u, memory_order_release);
      if (g_saved_artifact[0] == '\0' && !g_replay_suppress_default_artifact &&
          !getenv("TF_LSAN_IN_PROBE") &&
          (g_lsan_cand_count > 0 || g_lsan_skipped_since_clean > 0 ||
           g_lsan_fallback_count > 0 || g_lsan_fallback_dropped > 0)) {
        int save_err = 0;
        char failed_path[512];
        failed_path[0] = '\0';
        size_t probe_failures = 0;
        bool saved = save_isolated_leak_candidate(NULL, 0, &save_err, failed_path, sizeof failed_path,
                                                  &probe_failures);
        fprintf(stderr, "TF_FUZZER: leak at exit (execs=%" PRIu64 "%s%s)\n",
                g_execs, saved ? ", artifact=" : "", saved ? g_saved_artifact : "");
        if (!saved && save_err != 0) {
          fprintf(stderr, "TF_FUZZER: warning: failed to save leak artifact '%s' (errno=%d)\n",
                  failed_path, save_err);
        } else if (!saved) {
          fprintf(stderr,
                  "TF_FUZZER: warning: leak at exit could not be isolated to a single input (skipped=%zu, dropped=%zu, probe_failures=%zu)\n",
                  g_lsan_skipped_since_clean + g_lsan_fallback_count,
                  g_lsan_dropped_since_clean + g_lsan_fallback_dropped, probe_failures);
        }
      }
    }
    if (!write_summary_safe(rep_status, rc, rep_sig)) {
      fprintf(stderr, "TF_FUZZER: failed to write summary: %s\n", g_cfg.summary_path);
      rc = TF_EXIT_CONFIG;
    } else if (rc == TF_EXIT_OK) {
      if (timed_out) {
        fprintf(stderr, "REPLAY-STOPPED: executed %zu/%zu file(s), %" PRIu64 " run(s), no crashes\n",
                files_executed, g_cfg.num_positionals, g_execs);
      } else {
        fprintf(stderr, "REPLAY-OK: executed %zu file(s), %" PRIu64 " run(s), no crashes\n",
                files_executed, g_execs);
      }
    }
    if (g_cfg.print_final_stats) {
      fprintf(stderr, "stat::number_of_executed_units: %" PRIu64 "\n", g_execs);
      fprintf(stderr, "stat::new_units_added: %" PRIu64 "\n", g_new_units_added);
      fprintf(stderr, "stat::slowest_unit_time_sec: %" PRIu64 "\n", g_slowest_unit_ns / UINT64_C(1000000000));
      fprintf(stderr, "stat::peak_rss_mb: %" PRIu64 "\n",
              atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed) / 1024u);
    }
    if ((!g_cfg.detect_leaks && g_lsan_disable) || strcmp(rep_status, "leak") == 0 || rc == TF_EXIT_INTERRUPT) {
      fflush(NULL);
      cleanup_state();
      _exit(rc);
    }
    cleanup_state();
    return rc;
  }

  /* Clear any counters touched during LLVMFuzzerInitialize before seed execution. */
  clear_counters();
  start_watchdog(deadline_ns);

  /* Corpus loading phase */
  g_seeds_total_loaded = 0;
  g_seeds_total_bytes = 0;
  g_seeds_gained_cov = 0;
  g_seeds_clamped = 0;
  g_seeds_skipped = 0;
  g_seeds_bad_skipped = 0;
  if (using_auto_corpus && out_corpus_dir && !g_interrupted) {
    if (!load_corpus_dir(out_corpus_dir, deadline_ns)) {
      write_summary_safe("error", TF_EXIT_CONFIG, 0);
      cleanup_state();
      return TF_EXIT_CONFIG;
    }
  }
  for (size_t i = 0; i < g_cfg.num_positionals && !g_interrupted; ++i) {
    if (g_is_respawned_worker && g_cfg.runs > 0 && g_execs >= (uint64_t)g_cfg.runs) break;
    if (deadline_ns && monotonic_ns() >= deadline_ns) break;
    if (is_dir_path(g_cfg.positionals[i])) {
      if (!load_corpus_dir(g_cfg.positionals[i], deadline_ns)) {
        write_summary_safe("error", TF_EXIT_CONFIG, 0);
        cleanup_state();
        return TF_EXIT_CONFIG;
      }
    } else {
      bool track_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256);
      uint8_t *data = NULL;
      size_t sz = 0;
      int action = 0;
      if (read_file_with_policy(g_cfg.positionals[i], TF_LEN_MODE_CORPUS, &data, &sz, &action)) {
        if (action == TF_LEN_CLAMP) ++g_seeds_clamped;
        uint8_t sh[16];
        if (track_seed) {
          compute_seed_hash16(data, sz, sh);
          if (is_bad_seed_hash(sh)) {
            ++g_seeds_bad_skipped;
            free(data);
            continue;
          }
          if (g_is_respawned_worker && is_done_seed_hash(sh)) {
            ++g_seeds_total_loaded;
            g_seeds_total_bytes += (uint64_t)sz;
            corpus_add_mem(data, sz, 1u);
            free(data);
            continue;
          }
          memcpy(g_shared_stats->active_seed_hash[g_worker_slot], sh, 16u);
          atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 1u, memory_order_release);
        }
        uint64_t gained = 0;
        bool ok = execute_one(data, sz, true, &gained);
        if (track_seed) {
          atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 0u, memory_order_release);
          if (ok) record_done_seed_hash(sh);
        }
        if (ok) {
          ++g_seeds_total_loaded;
          g_seeds_total_bytes += (uint64_t)sz;
          if (gained > 0) ++g_seeds_gained_cov;
          corpus_add_mem(data, sz, gained ? gained + 1u : 1u);
        }
        free(data);
      } else if (action == TF_LEN_SKIP) {
        ++g_seeds_skipped;
      }
    }
  }
  if (g_seeds_clamped > 0 || g_seeds_skipped > 0) {
    bool emit = !g_shared_stats ||
                atomic_exchange_explicit(&g_shared_stats->warn_len_limits_emitted, 1u, memory_order_acq_rel) == 0u;
    if (emit) {
      fprintf(stderr, "WARNING: corpus seed length limits applied: clamped=%zu skipped=%zu (effective max_len=%zu)\n",
              g_seeds_clamped, g_seeds_skipped, g_cfg.max_len);
    }
  }
  if (g_seeds_bad_skipped > 0) {
    bool emit = !g_shared_stats ||
                atomic_exchange_explicit(&g_shared_stats->warn_bad_seeds_emitted, 1u, memory_order_acq_rel) == 0u;
    if (emit) {
      fprintf(stderr, "WARNING: skipped %zu previously crashing seed(s) in -fork/-ignore_crashes mode\n",
              g_seeds_bad_skipped);
    }
  }
  if (g_seeds_total_loaded > 0 && g_seeds_gained_cov == 0 && !g_is_child && !g_shared_cov) {
    fprintf(stderr, "WARNING: all %zu loaded seed(s) produced 0 new coverage (check seed format or harness input check)\n",
            g_seeds_total_loaded);
  }

  /* If corpus is truly empty (not a -runs=0 respawn after all seeds were already executed or known bad),
   * seed with a minimal unit (respecting bad_seed_hashes). */
  bool had_seed_inputs = (g_seeds_total_loaded > 0u) || (g_seeds_bad_skipped > 0u);
  bool allow_empty_fallback = !(g_cfg.runs == 0 && had_seed_inputs) &&
                              !(g_is_respawned_worker && g_cfg.runs > 0 && g_execs >= (uint64_t)g_cfg.runs);
  if (g_corpus_len == 0 && allow_empty_fallback && !g_interrupted &&
      (!deadline_ns || monotonic_ns() < deadline_ns)) {
    uint8_t cand_seeds[3][1] = {{'\n'}, {'A'}, {'0'}};
    size_t cand_lens[3] = {g_cfg.only_ascii ? 1u : 0u, 1u, 1u};
    bool track_seed = (g_shared_stats && g_worker_slot >= 0 && g_worker_slot < 256);
    for (int ci = 0; ci < 3 && g_corpus_len == 0; ++ci) {
      uint8_t sh[16];
      if (track_seed) {
        compute_seed_hash16(cand_seeds[ci], cand_lens[ci], sh);
        if (is_bad_seed_hash(sh)) continue;
        memcpy(g_shared_stats->active_seed_hash[g_worker_slot], sh, 16u);
        atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 1u, memory_order_release);
      }
      uint64_t gained = 0;
      bool ok = execute_one(cand_seeds[ci], cand_lens[ci], true, &gained);
      if (track_seed) {
        atomic_store_explicit(&g_shared_stats->active_seed_valid[g_worker_slot], 0u, memory_order_release);
      }
      if (ok) {
        corpus_add_mem(cand_seeds[ci], cand_lens[ci], gained ? gained + 1u : 1u);
      }
    }
    if (g_corpus_len == 0 && !g_interrupted && (!deadline_ns || monotonic_ns() < deadline_ns)) {
      /* All fixed fallback seeds crashed; try a fresh random seed so always-crashing targets hit crash_limit. */
      uint8_t rbuf[8];
      size_t rlen = 1u + (size_t)rng_bound(&g_rng, sizeof rbuf);
      for (size_t ri = 0; ri < rlen; ++ri) rbuf[ri] = (uint8_t)rng_next(&g_rng);
      if (g_cfg.only_ascii) enforce_ascii(rbuf, rlen);
      uint64_t gained = 0;
      if (execute_one(rbuf, rlen, true, &gained)) {
        corpus_add_mem(rbuf, rlen, gained ? gained + 1u : 1u);
      }
    }
  }

  if (!g_is_child) {
    fprintf(stderr, "INITED cov: %" PRIu64 " ft: %" PRIu64 " corp: %zu (gained=%zu, seeds=%zu, bytes=%" PRIu64 ") execs: %" PRIu64 "\n",
            count_local_edges(), g_total_features, g_corpus_len, g_seeds_gained_cov,
            g_seeds_total_loaded, g_seeds_total_bytes, g_execs);
  }

  /* Fuzzing loop */
  uint8_t *work = malloc(g_cfg.max_len ? g_cfg.max_len : 1u);
  if (!work) {
    write_summary_safe("error", TF_EXIT_CONFIG, 0);
    cleanup_state();
    return TF_EXIT_CONFIG;
  }

  /* One-shot nondeterminism diagnostic when -seed=N is explicitly pinned and budget remains. */
  if (g_cfg.seed_set && !g_is_child && g_corpus_len > 0 &&
      (g_cfg.runs < 0 || (g_cfg.runs >= 100 && (uint64_t)g_cfg.runs > g_execs)) &&
      !g_interrupted && (!deadline_ns || monotonic_ns() < deadline_ns)) {
    uint64_t det_gained = 0;
    (void)execute_one_ex(g_corpus[0].data, g_corpus[0].size, false, false, true, &det_gained);
    if (det_gained > 0) {
      fprintf(stderr,
              "WARNING: target produced different coverage on repeated execution of the same input "
              "(nondeterministic or stateful target: check lazy init, time/RNG, or pointer-hash dependencies; "
              "run under 'setarch -R' for ASLR)\n");
    }
  }

  /* Ensure counters are zeroed once before Zero-on-Scan fuzzing starts */
  clear_counters();
  bool can_fuzz = (g_corpus_len > 0) && !g_interrupted && (!deadline_ns || monotonic_ns() < deadline_ns);
  if (can_fuzz) start_watchdog(deadline_ns);

  if (!g_cfg.use_value_profile_set && g_shared_stats &&
      atomic_load_explicit(&g_shared_stats->vp_adaptive_enabled, memory_order_acquire) != 0u) {
    g_cfg.use_value_profile = true;
  }

  uint64_t fuzz_runs = g_execs;
  uint64_t last_edge_count = count_local_edges();
  uint64_t execs_since_edge = 0;
  uint64_t last_reload_ns = monotonic_ns();
  time_t reload_mtime_sec = 0;
  long reload_mtime_nsec = 0;
  bool reload_has_mtime = false;
  bool oom_hit = false;

  while (can_fuzz && !g_interrupted) {
    if (g_cfg.runs >= 0 && g_execs >= (uint64_t)g_cfg.runs) break;
    if (g_cfg.reload_sec > 0 && out_corpus_dir && (fuzz_runs & 63u) == 0u) {
      uint64_t now_rl = monotonic_ns();
      if (now_rl >= last_reload_ns &&
          (now_rl - last_reload_ns) >= (uint64_t)g_cfg.reload_sec * UINT64_C(1000000000)) {
        last_reload_ns = now_rl;
        reload_corpus_dir(out_corpus_dir, deadline_ns, &reload_mtime_sec, &reload_mtime_nsec, &reload_has_mtime);
        if (g_cfg.runs >= 0 && g_execs >= (uint64_t)g_cfg.runs) break;
      }
    }
    if (g_total_counters > 0 && !g_cfg.use_value_profile_set && !g_cfg.use_value_profile && execs_since_edge >= 1024u) {
      g_cfg.use_value_profile = true;
      if (g_shared_stats) {
        atomic_store_explicit(&g_shared_stats->vp_adaptive_enabled, 1u, memory_order_release);
      }
      if (!g_is_child) {
        fprintf(stderr, "INFO: adaptive value profile enabled after 1024 stalled runs\n");
      }
    }
    if (g_watchdog_active) {
      if (atomic_load_explicit(&g_time_expired, memory_order_relaxed)) break;
      if (!g_is_child && atomic_exchange_explicit(&g_progress_due, false, memory_order_relaxed)) {
        uint64_t now_ns = monotonic_ns();
        double psec = now_ns > g_start_ns ? (double)(now_ns - g_start_ns) / 1e9 : 0.0;
        uint64_t peps = psec > 0.0 ? (uint64_t)((double)g_execs / psec) : g_execs;
        fprintf(stderr, "PULSE cov: %" PRIu64 " ft: %" PRIu64 " corp: %zu execs: %" PRIu64 " exec/s: %" PRIu64 " rss: %" PRIu64 "MB\n",
                count_local_edges(), g_total_features, g_corpus_len, g_execs, peps,
                update_rss_kb() / 1024u);
      }
    } else if (deadline_ns && monotonic_ns() >= deadline_ns) {
      break;
    }

    /* Dynamic Entropic-inspired 4-way tournament: integer cross-multiplication (zero float div in hot loop) */
    size_t best_idx = rng_bound(&g_rng, g_corpus_len);
    if (g_corpus_len > 1) {
      uint64_t best_num = 0;
      uint64_t best_den = 1;
      for (int k = 0; k < 4; ++k) {
        size_t cand_idx;
        if (k == 0) cand_idx = best_idx;
        else if (k == 1 && g_corpus_len > 4)
          cand_idx = g_corpus_len - 1u - rng_bound(&g_rng, g_corpus_len < 8u ? g_corpus_len : 8u);
        else
          cand_idx = rng_bound(&g_rng, g_corpus_len);
        corpus_entry *ce = &g_corpus[cand_idx];
        if ((ce->exec_count & 63u) == 0 && ce->exec_count > 0) {
          ce->cached_rarity = compute_entry_rarity(ce);
        }
        uint64_t num = ce->cached_rarity ? (uint64_t)ce->cached_rarity : 16u;
        uint64_t sp = ce->slow_penalty ? (uint64_t)ce->slow_penalty : 1u;
        uint64_t den = (16u + (ce->exec_count >> 2)) * (8u + (uint64_t)ce->size) * sp;
        if (k == 0 || (unsigned __int128)num * best_den > (unsigned __int128)best_num * den) {
          best_num = num;
          best_den = den;
          best_idx = cand_idx;
        }
      }
    }
    corpus_entry *base = &g_corpus[best_idx];
    ++base->exec_count;
    size_t sz = base->size <= g_cfg.max_len ? base->size : g_cfg.max_len;
    if (sz) memcpy(work, base->data, sz);

    unsigned int mseed = (unsigned int)rng_next(&g_rng);
    g_default_mutator_used = false;
    atomic_store_explicit(&g_in_mutator_atomic, true, memory_order_release);
    size_t nsz = LLVMFuzzerCustomMutator(work, sz, g_cfg.max_len, mseed);
    atomic_store_explicit(&g_in_mutator_atomic, false, memory_order_release);
    /* If a target-supplied instrumented custom mutator ran, clear its counters before executing target. */
    if (!g_default_mutator_used) clear_counters();
    if (nsz > g_cfg.max_len) nsz = g_cfg.max_len;
    if (g_cfg.only_ascii) enforce_ascii(work, nsz);

    uint64_t gained = 0;
    bool sample_slow = (!g_cfg.seed_set && (fuzz_runs & 63u) == 0u);
    uint64_t slow_t0 = sample_slow ? monotonic_ns() : 0u;
    execute_one(work, nsz, true, &gained);
    if (sample_slow) {
      uint64_t slow_t1 = monotonic_ns();
      uint64_t slow_ns = slow_t1 >= slow_t0 ? (slow_t1 - slow_t0) : 0u;
      if (slow_ns >= UINT64_C(5000000) && base->slow_penalty < 64u) {
        uint32_t np = base->slow_penalty * 4u;
        base->slow_penalty = np > 64u ? 64u : np;
      } else if (slow_ns < UINT64_C(5000000) && base->slow_penalty > 1u) {
        base->slow_penalty >>= 1;
        if (base->slow_penalty == 0u) base->slow_penalty = 1u;
      }
    }
    ++fuzz_runs;
    if (!g_cfg.use_value_profile_set && !g_cfg.use_value_profile) {
      if (g_total_edges > last_edge_count) {
        last_edge_count = g_total_edges;
        execs_since_edge = 0;
      } else {
        ++execs_since_edge;
      }
    }

    if (gained > 0) {
      bool added_mem = corpus_add_mem(work, nsz, g_last_rarity_score ? g_last_rarity_score : (gained + 1u));
      if (!g_shared_cov || g_last_shared_gained > 0) {
        if (added_mem) {
          ++g_new_units_added;
          if (g_shared_stats) atomic_fetch_add(&g_shared_stats->new_units_added, 1);
        }
        if (out_corpus_dir) corpus_save_new_file(out_corpus_dir, work, nsz);
      }
    }
  }

  stop_watchdog();
  free(work);
  if (g_shared_stats && !g_shared_stats_flushed) {
    if (g_worker_slot >= 0 && g_worker_slot < 256) {
        atomic_store_explicit(&g_shared_stats->worker_in_target[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->active_input_valid[g_worker_slot], 0u, memory_order_release);
        atomic_store_explicit(&g_shared_stats->worker_flushed[g_worker_slot], 1u, memory_order_release);
      }
      atomic_fetch_add_explicit(&g_shared_stats->total_execs, g_execs, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_shared_stats->total_features, g_total_features, memory_order_relaxed);
    g_shared_stats_flushed = true;
  }
  update_rss_kb();

  int rc = TF_EXIT_OK;
  const char *status = "ok";
  int sig = 0;
  if (oom_hit) {
    rc = TF_EXIT_CRASH;
    status = "oom";
  } else if (g_interrupted) {
    rc = TF_EXIT_INTERRUPT;
    status = "interrupted";
    sig = g_interrupt_sig;
  } else if (g_cfg.detect_leaks && g_lsan_check && g_lsan_check() != 0) {
    rc = TF_EXIT_CRASH;
    status = "leak";
    g_crash_count = 1;
    if (g_shared_stats) atomic_store_explicit(&g_shared_stats->saw_leak, 1u, memory_order_release);
    if (g_saved_artifact[0] == '\0' && !g_replay_suppress_default_artifact &&
        !getenv("TF_LSAN_IN_PROBE") &&
        (g_lsan_cand_count > 0 || g_lsan_skipped_since_clean > 0 ||
         g_lsan_fallback_count > 0 || g_lsan_fallback_dropped > 0)) {
      int save_err = 0;
      char failed_path[512];
      failed_path[0] = '\0';
      size_t probe_failures = 0;
      bool saved = save_isolated_leak_candidate(NULL, 0, &save_err, failed_path, sizeof failed_path,
                                                &probe_failures);
      fprintf(stderr, "TF_FUZZER: leak at exit (execs=%" PRIu64 "%s%s)\n",
              g_execs, saved ? ", artifact=" : "", saved ? g_saved_artifact : "");
      if (!saved && save_err != 0) {
        fprintf(stderr, "TF_FUZZER: warning: failed to save leak artifact '%s' (errno=%d)\n",
                failed_path, save_err);
      } else if (!saved) {
        fprintf(stderr,
                "TF_FUZZER: warning: leak at exit could not be isolated to a single input (skipped=%zu, dropped=%zu, probe_failures=%zu)\n",
                g_lsan_skipped_since_clean + g_lsan_fallback_count,
                g_lsan_dropped_since_clean + g_lsan_fallback_dropped, probe_failures);
      }
    }
  }

  uint64_t elapsed_ns = monotonic_ns() - g_start_ns;
  double secs = (double)elapsed_ns / 1e9;
  uint64_t eps = secs > 0.0 ? (uint64_t)((double)g_execs / secs) : g_execs;
  fprintf(stderr, "DONE  cov: %" PRIu64 " ft: %" PRIu64 " corp: %zu execs: %" PRIu64 " exec/s: %" PRIu64 " time: %.6fs\n",
          count_local_edges(), g_total_features, g_corpus_len, g_execs, eps, secs);
  if (g_cfg.print_final_stats) {
    fprintf(stderr, "stat::number_of_executed_units: %" PRIu64 "\n", g_execs);
    fprintf(stderr, "stat::new_units_added: %" PRIu64 "\n", g_new_units_added);
    fprintf(stderr, "stat::slowest_unit_time_sec: %" PRIu64 "\n", g_slowest_unit_ns / UINT64_C(1000000000));
    fprintf(stderr, "stat::average_exec_per_sec: %" PRIu64 "\n", eps);
    fprintf(stderr, "stat::peak_rss_mb: %" PRIu64 "\n",
            atomic_load_explicit(&g_cached_rss_kb, memory_order_relaxed) / 1024u);
  }
  if (!write_summary_safe(status, rc, sig)) {
    fprintf(stderr, "TF_FUZZER: failed to write summary: %s\n", g_cfg.summary_path);
    rc = TF_EXIT_CONFIG;
  }
  if (g_shared_stats && g_worker_slot >= 0 && (rc == TF_EXIT_OK || rc == TF_EXIT_INTERRUPT)) {
    atomic_store_explicit(&g_shared_stats->worker_clean_exit[g_worker_slot], 1u, memory_order_release);
  }
  if ((!g_cfg.detect_leaks && g_lsan_disable) || strcmp(status, "leak") == 0 || rc == TF_EXIT_INTERRUPT) {
    fflush(NULL);
    cleanup_state();
    _exit(rc);
  }
  cleanup_state();
  return rc;
}
#endif
