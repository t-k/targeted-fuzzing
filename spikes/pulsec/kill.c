/*
 * Spike S4: libFuzzer searches for an input that kills one TMT-C mutant of pulsec's lowering.c.
 *
 * Every input runs the original with only the target site observed, then the mutant; a different
 * output digest traps (the kill). Environment:
 *   S4_SITE, S4_RULE, S4_OP   the mutant (TMT-C site ID, rule, replacement operator)
 *   S4_FEEDBACK=1             write the target site's branch distance into the runtime's counters
 *   S4_I2S=1                  half of the mutations copy an operand value seen at the target site
 *                             over the other operand's bytes in the input (input-to-state)
 *   S4_ORIG_ONLY=1            run only the original (to tell a crash of the original from a kill)
 * The custom mutator is always defined, so every variant runs the same binary; without S4_I2S it
 * only calls libFuzzer's own mutator.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "emit_digest.h"
#include "spike_rt.h"
#include "tmt_c_rt.h"

size_t LLVMFuzzerMutate(uint8_t *data, size_t size, size_t max_size);

static uint32_t g_site, g_rule, g_op;
static bool g_i2s, g_orig_only;
static uint64_t g_runs, g_reached, g_infected, g_i2s_hits;

/* One summary line at exit: how far the search got toward the kill. */
__attribute__((destructor)) static void print_progress(void) {
  fprintf(stderr, "S4: runs=%llu reached=%llu infected=%llu i2s_hits=%llu\n", (unsigned long long)g_runs,
          (unsigned long long)g_reached, (unsigned long long)g_infected, (unsigned long long)g_i2s_hits);
}

/* Operand values seen per input, keyed by the input's hash, for the custom mutator. */
#define CACHE_SLOTS 16384u
#define CACHE_OBS 8u
typedef struct {
  uint64_t key;
  uint32_t n;
  spike_obs obs[CACHE_OBS];
} obs_entry;
static obs_entry g_cache[CACHE_SLOTS];

static uint64_t hash_input(const uint8_t *data, size_t size) {
  uint64_t h = 0xcbf29ce484222325ULL ^ size;
  for (size_t i = 0; i < size; i++) h = (h ^ data[i]) * 0x100000001b3ULL;
  return h | 1u;
}

static uint32_t env_u32(const char *name, uint32_t fallback) {
  const char *v = getenv(name);
  return v && v[0] ? (uint32_t)strtoul(v, NULL, 10) : fallback;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  g_site = env_u32("S4_SITE", UINT32_MAX);
  g_rule = env_u32("S4_RULE", 0);
  g_op = env_u32("S4_OP", 0);
  g_i2s = env_u32("S4_I2S", 0) == 1;
  g_orig_only = env_u32("S4_ORIG_ONLY", 0) == 1;
  if (!spike_rt_add_target(g_site) || !spike_rt_set_mutant(g_site, g_rule, g_op, 0)) abort();
  spike_rt_enable_feedback(env_u32("S4_FEEDBACK", 0) == 1);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  spike_rt_set_observe_site(g_site);
  spike_rt_begin_run();
  uint64_t original = emit_digest(data, size);
  g_runs++;
  if (!spike_rt_reach_count(g_site) || g_orig_only) return 0;
  g_reached++;

  obs_entry *e = &g_cache[hash_input(data, size) % CACHE_SLOTS];
  e->key = hash_input(data, size);
  e->n = (uint32_t)spike_rt_observations(g_site, e->obs, CACHE_OBS);

  spike_rt_set_mutant(g_site, g_rule, g_op, 0);
  spike_rt_begin_run();
  uint64_t mutated = emit_digest(data, size);
  if (spike_rt_infected()) g_infected++;
  if (mutated != original) __builtin_trap();
  return 0;
}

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

/* Replaces the first ASCII decimal occurrence of `from` with `to`, moving the tail when the
 * lengths differ. Returns the new size, or 0 when nothing was replaced. */
static size_t replace_decimal(uint8_t *data, size_t size, size_t max_size, uint64_t from, uint64_t to) {
  char f[24], t[24];
  int fl = 0, tl = 0;
  do { f[fl++] = (char)('0' + from % 10); from /= 10; } while (from && fl < 20);
  do { t[tl++] = (char)('0' + to % 10); to /= 10; } while (to && tl < 20);
  for (int i = 0; i < fl / 2; i++) { char c = f[i]; f[i] = f[fl - 1 - i]; f[fl - 1 - i] = c; }
  for (int i = 0; i < tl / 2; i++) { char c = t[i]; t[i] = t[tl - 1 - i]; t[tl - 1 - i] = c; }
  for (size_t at = 0; at + (size_t)fl <= size; at++) {
    if (memcmp(data + at, f, (size_t)fl) != 0) continue;
    if ((at && data[at - 1] >= '0' && data[at - 1] <= '9') ||
        (at + fl < size && data[at + fl] >= '0' && data[at + fl] <= '9')) continue;
    size_t nsize = size - (size_t)fl + (size_t)tl;
    if (nsize > max_size) return 0;
    memmove(data + at + tl, data + at + fl, size - at - (size_t)fl);
    memcpy(data + at, t, (size_t)tl);
    return nsize;
  }
  return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size, size_t max_size, unsigned int seed) {
  if (!g_i2s || (seed & 1u)) return LLVMFuzzerMutate(data, size, max_size);
  const obs_entry *e = &g_cache[hash_input(data, size) % CACHE_SLOTS];
  if (e->key != hash_input(data, size) || !e->n) return LLVMFuzzerMutate(data, size, max_size);
  const spike_obs *o = &e->obs[(seed >> 1) % e->n];
  unsigned w = 8;
  uint64_t lhs = raw_value(o->lhs_rank, o->dom, &w), rhs = raw_value(o->rhs_rank, o->dom, &w);
  /* The boundary and negation mutants of this spike change the result exactly when lhs == rhs. */
  uint64_t from = (seed >> 6) & 1u ? rhs : lhs, to = (seed >> 6) & 1u ? lhs : rhs;
  size_t start = size ? (seed >> 7) % size : 0;
  static const unsigned widths[] = { 1, 2, 4, 8 };
  for (unsigned i = 0; i < 4; i++) {
    unsigned cw = widths[(i + (seed >> 2)) % 4];
    if (cw > w || (cw < 8 && (from >> (8 * cw) || to >> (8 * cw)))) continue;
    if (replace_le(data, size, from, to, cw, start)) {
      g_i2s_hits++;
      return size;
    }
  }
  size_t n = replace_decimal(data, size, max_size, from, to);
  if (n) g_i2s_hits++;
  return n ? n : LLVMFuzzerMutate(data, size, max_size);
}
