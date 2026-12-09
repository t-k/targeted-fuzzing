/* Input-to-state mutation. See tf_i2s.h. */
#include "tf_i2s.h"

#include <stdbool.h>
#include <string.h>

#include "tmt_c_rt.h"

#define CACHE_SLOTS 16384u

typedef struct {
  uint64_t key;
  uint32_t n;
  tf_obs obs[TF_I2S_OBS];
} obs_entry;

static obs_entry g_cache[CACHE_SLOTS];
static uint64_t g_hits;

static uint64_t hash_input(const uint8_t *data, size_t size) {
  uint64_t h = 0xcbf29ce484222325ULL ^ size;
  for (size_t i = 0; i < size; i++) h = (h ^ data[i]) * 0x100000001b3ULL;
  return h | 1u;
}

void tf_i2s_remember(const uint8_t *data, size_t size, const tf_obs *obs, size_t n) {
  uint64_t key = hash_input(data, size);
  obs_entry *e = &g_cache[key % CACHE_SLOTS];
  e->key = key;
  e->n = (uint32_t)(n < TF_I2S_OBS ? n : TF_I2S_OBS);
  memcpy(e->obs, obs, e->n * sizeof *obs);
}

uint64_t tf_i2s_hits(void) { return g_hits; }

/* The operand's value in its own domain, and its width in bytes. */
static uint64_t raw_value(uint64_t rank, uint32_t dom, unsigned *width) {
  switch (dom) {
    case TMT_DOM_I32: *width = 4; return (uint64_t)(uint32_t)(int32_t)(int64_t)(rank ^ 0x8000000000000000ULL);
    case TMT_DOM_U32: *width = 4; return (uint32_t)rank;
    case TMT_DOM_I64: *width = 8; return rank ^ 0x8000000000000000ULL;
    default: *width = 8; return rank;
  }
}

/* Writes `to` over the first little-endian `w`-byte occurrence of `from` at or after `start`
 * (wrapping around). Returns whether one was found. */
static bool replace_le(uint8_t *data, size_t size, uint64_t from, uint64_t to, unsigned w, size_t start) {
  if (w > size) return false;
  size_t span = size - w + 1;
  for (size_t k = 0; k < span; k++) {
    size_t at = (start + k) % span;
    bool match = true;
    for (unsigned b = 0; b < w && match; b++) match = data[at + b] == (uint8_t)(from >> (8 * b));
    if (!match) continue;
    for (unsigned b = 0; b < w; b++) data[at + b] = (uint8_t)(to >> (8 * b));
    return true;
  }
  return false;
}

static int decimal(uint64_t v, char *out) {
  char rev[24];
  int n = 0;
  do {
    rev[n++] = (char)('0' + v % 10);
    v /= 10;
  } while (v && n < 20);
  for (int i = 0; i < n; i++) out[i] = rev[n - 1 - i];
  return n;
}

static bool is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

/* Replaces the first ASCII decimal occurrence of `from` with `to`, moving the tail when the
 * lengths differ. Returns the new size, or 0 when nothing was replaced. */
static size_t replace_decimal(uint8_t *data, size_t size, size_t max_size, uint64_t from, uint64_t to) {
  char f[24], t[24];
  int fl = decimal(from, f), tl = decimal(to, t);
  for (size_t at = 0; at + (size_t)fl <= size; at++) {
    if (memcmp(data + at, f, (size_t)fl) != 0) continue;
    if ((at && is_digit(data[at - 1])) || (at + (size_t)fl < size && is_digit(data[at + (size_t)fl]))) continue;
    size_t nsize = size - (size_t)fl + (size_t)tl;
    if (nsize > max_size) return 0;
    memmove(data + at + tl, data + at + fl, size - at - (size_t)fl);
    memcpy(data + at, t, (size_t)tl);
    return nsize;
  }
  return 0;
}

size_t tf_i2s_mutate(uint8_t *data, size_t size, size_t max_size, unsigned seed) {
  uint64_t key = hash_input(data, size);
  const obs_entry *e = &g_cache[key % CACHE_SLOTS];
  if (e->key != key || !e->n) return 0;
  const tf_obs *o = &e->obs[(seed >> 8) % e->n];
  unsigned w = 8;
  uint64_t lhs = raw_value(o->lhs_rank, o->dom, &w), rhs = raw_value(o->rhs_rank, o->dom, &w);
  /* Boundary and negation mutants change the result when lhs == rhs; margin and threshold
   * mutants when lhs is one away from rhs. So the target is the other operand, or one off. */
  bool swap = seed & 1u;
  uint64_t from = swap ? rhs : lhs, other = swap ? lhs : rhs;
  static const int64_t deltas[] = { 0, -1, 1 };
  uint64_t to = other + (uint64_t)deltas[((seed >> 1) & 3u) % 3u];
  size_t start = size ? (seed >> 12) % size : 0;
  static const unsigned widths[] = { 1, 2, 4, 8 };
  for (unsigned i = 0; i < 4; i++) {
    unsigned cw = widths[(i + (seed >> 3)) % 4];
    if (cw > w || (cw < 8 && (from >> (8 * cw) || to >> (8 * cw)))) continue;
    if (replace_le(data, size, from, to, cw, start)) {
      g_hits++;
      return size;
    }
  }
  size_t n = replace_decimal(data, size, max_size, from, to);
  if (n) g_hits++;
  return n;
}
