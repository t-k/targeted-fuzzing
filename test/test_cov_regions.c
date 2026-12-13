/*
 * PICT-driven unit tests for __sanitizer_cov_8bit_counters_init deduplication /
 * disjoint interval normalization, clear_counters (Zero-on-Scan), and
 * 256B/64B/8B/1B SIMD coverage scanning in engine/tf_fuzzer.c.
 */
#define TF_FUZZER_NO_MAIN 1
#include "../engine/tf_fuzzer.c"

#include <assert.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  (void)Data;
  (void)Size;
  return 0;
}

static void reset_cov_state(void) {
  free(g_global_cov);
  free(g_edge_freq);
  g_global_cov = NULL;
  g_edge_freq = NULL;
  g_global_cov_cap = 0;
  g_num_regions = 0;
  g_regions_overflow_count = 0;
  g_total_counters = 0;
  g_total_features = 0;
  g_last_rarity_score = 1;
  g_last_rare_count = 0;
  g_vp_pending_len = 0;
  g_vp_enabled = false;
  memset(g_vp_bits, 0, sizeof g_vp_bits);
}

static size_t parse_size(const char *s) {
  if (strcmp(s, "small_7") == 0) return 7u;
  if (strcmp(s, "medium_64") == 0) return 64u;
  if (strcmp(s, "large_300") == 0) return 300u;
  fprintf(stderr, "unknown Size: %s\n", s);
  exit(2);
}

static void assert_disjoint_and_union(uint8_t *arena, size_t arena_len, const uint8_t *expected_mask) {
  /* 1. Pairwise disjointness and valid bounds */
  for (size_t a = 0; a < g_num_regions; ++a) {
    assert(g_regions[a].len > 0);
    uintptr_t sa = (uintptr_t)g_regions[a].start;
    uintptr_t ea = sa + g_regions[a].len;
    assert(sa >= (uintptr_t)arena && ea <= (uintptr_t)(arena + arena_len));
    for (size_t b = a + 1u; b < g_num_regions; ++b) {
      uintptr_t sb = (uintptr_t)g_regions[b].start;
      uintptr_t eb = sb + g_regions[b].len;
      assert(ea <= sb || eb <= sa);
    }
  }

  /* 2. Exact byte-level union match (every byte covered 0 or 1 times, matching expected_mask) */
  uint8_t *seen = calloc(arena_len, 1u);
  assert(seen != NULL);
  size_t sum_len = 0;
  for (size_t r = 0; r < g_num_regions; ++r) {
    size_t off = (size_t)(g_regions[r].start - arena);
    sum_len += g_regions[r].len;
    for (size_t k = 0; k < g_regions[r].len; ++k) {
      assert(seen[off + k] == 0);
      seen[off + k] = 1;
    }
  }
  assert(sum_len == g_total_counters);
  size_t expected_total = 0;
  for (size_t i = 0; i < arena_len; ++i) {
    assert(seen[i] == expected_mask[i]);
    expected_total += expected_mask[i];
  }
  assert(g_total_counters == expected_total);
  free(seen);
}

static void mark_mask(uint8_t *mask, size_t lo, size_t hi) {
  for (size_t i = lo; i < hi; ++i) mask[i] = 1;
}

static void run_pict_case(const char *rel, const char *existing_cnt, const char *phase,
                          const char *size_name) {
  enum { ARENA_LEN = 2048 };
  uint8_t arena[ARENA_LEN];
  uint8_t mask[ARENA_LEN];
  memset(arena, 0, sizeof arena);
  memset(mask, 0, sizeof mask);
  reset_cov_state();

  size_t sz = parse_size(size_name);
  size_t r1_lo = 256u;
  size_t r1_hi = r1_lo + sz;
  size_t r2_lo = r1_hi + 128u;
  size_t r2_hi = r2_lo + sz;

  __sanitizer_cov_8bit_counters_init(arena + r1_lo, arena + r1_hi);
  mark_mask(mask, r1_lo, r1_hi);
  if (strcmp(existing_cnt, "two_disjoint") == 0) {
    __sanitizer_cov_8bit_counters_init(arena + r2_lo, arena + r2_hi);
    mark_mask(mask, r2_lo, r2_hi);
  }

  size_t pre_total = g_total_counters;
  uint8_t *snap_cov = NULL;
  uint16_t *snap_freq = NULL;
  bool after_scan = (strcmp(phase, "after_scan") == 0);

  if (after_scan) {
    /* Touch first and last byte of each existing region and merge. */
    arena[r1_lo] = 1;
    arena[r1_hi - 1u] = 4;
    if (strcmp(existing_cnt, "two_disjoint") == 0) {
      arena[r2_lo] = 2;
      arena[r2_hi - 1u] = 16;
    }
    uint64_t expected_pre_gained = (strcmp(existing_cnt, "two_disjoint") == 0) ? 4u : 2u;
    assert(count_new_coverage() == expected_pre_gained);
    assert(merge_coverage() == expected_pre_gained);
    assert(arena[r1_lo] == 0 && arena[r1_hi - 1u] == 0);
    snap_cov = malloc(pre_total);
    snap_freq = malloc(pre_total * sizeof *snap_freq);
    assert(snap_cov && snap_freq);
    memcpy(snap_cov, g_global_cov, pre_total);
    memcpy(snap_freq, g_edge_freq, pre_total * sizeof *snap_freq);
  }

  size_t new_lo = 0, new_hi = 0;
  if (strcmp(rel, "disjoint") == 0) {
    new_lo = r2_hi + 64u;
    new_hi = new_lo + sz;
  } else if (strcmp(rel, "exact_dup") == 0) {
    new_lo = r1_lo;
    new_hi = r1_hi;
  } else if (strcmp(rel, "subset") == 0) {
    new_lo = r1_lo + 1u;
    new_hi = r1_hi - 1u;
  } else if (strcmp(rel, "superset") == 0) {
    new_lo = r1_lo - 17u;
    new_hi = (strcmp(existing_cnt, "two_disjoint") == 0 ? r2_hi : r1_hi) + 19u;
  } else if (strcmp(rel, "overlap_left") == 0) {
    new_lo = r1_lo - 13u;
    new_hi = r1_lo + (sz / 2u) + 1u;
  } else if (strcmp(rel, "overlap_right") == 0) {
    size_t base_lo = (strcmp(existing_cnt, "two_disjoint") == 0) ? r2_lo : r1_lo;
    size_t base_hi = (strcmp(existing_cnt, "two_disjoint") == 0) ? r2_hi : r1_hi;
    new_lo = base_lo + (sz / 2u);
    new_hi = base_hi + 23u;
  } else if (strcmp(rel, "adjacent") == 0) {
    new_lo = r1_hi;
    new_hi = r1_hi + sz;
  } else {
    fprintf(stderr, "unknown Relation: %s\n", rel);
    exit(2);
  }

  size_t prev_regions = g_num_regions;
  __sanitizer_cov_8bit_counters_init(arena + new_lo, arena + new_hi);
  mark_mask(mask, new_lo, new_hi);

  if (strcmp(rel, "exact_dup") == 0 || strcmp(rel, "subset") == 0) {
    assert(g_num_regions == prev_regions);
    assert(g_total_counters == pre_total);
  }

  assert_disjoint_and_union(arena, ARENA_LEN, mask);

  /* Verify existing offsets were preserved after late registration. */
  if (after_scan) {
    assert(ensure_global_cov());
    assert(memcmp(snap_cov, g_global_cov, pre_total) == 0);
    assert(memcmp(snap_freq, g_edge_freq, pre_total * sizeof *snap_freq) == 0);
    /* Re-hitting already-covered bucket must gain 0. */
    arena[r1_lo] = 1;
    assert(count_new_coverage() == 0);
    assert(merge_coverage() == 0);
    assert(arena[r1_lo] == 0);
    free(snap_cov);
    free(snap_freq);
  }

  /* Verify SIMD 256B/64B/8B/1B scan + clear on every registered byte offset. */
  for (size_t r = 0; r < g_num_regions; ++r) {
    uint8_t *p = g_regions[r].start;
    size_t len = g_regions[r].len;
    for (size_t k = 0; k < len; ++k) {
      p[k] = 128; /* bucket 0x80 not previously touched */
      assert(count_new_coverage() == 1u);
      assert(merge_coverage() == 1u);
      assert(p[k] == 0);
      /* Second hit of same bucket gains 0 and still clears p[k]. */
      p[k] = 128;
      assert(count_new_coverage() == 0u);
      assert(merge_coverage() == 0u);
      assert(p[k] == 0);
    }
  }

  /* Verify Zero-on-Scan clear_counters clears all non-zero bytes across all boundaries. */
  for (size_t r = 0; r < g_num_regions; ++r) {
    uint8_t *p = g_regions[r].start;
    size_t len = g_regions[r].len;
    p[0] = 7;
    if (len > 1u) p[len - 1u] = 9;
    if (len > 64u) p[64u] = 3;
    if (len > 128u) p[128u] = 5;
    if (len > 192u) p[192u] = 6;
    if (len > 255u) p[255u] = 8;
    if (len > 256u) p[256u] = 11;
  }
  clear_counters();
  for (size_t r = 0; r < g_num_regions; ++r) {
    for (size_t k = 0; k < g_regions[r].len; ++k) {
      assert(g_regions[r].start[k] == 0);
    }
  }
}

static void test_edge_cases(void) {
  reset_cov_state();
  uint8_t buf[1024];
  memset(buf, 0, sizeof buf);

  /* Invalid arguments must be ignored safely. */
  __sanitizer_cov_8bit_counters_init(NULL, buf + 10);
  __sanitizer_cov_8bit_counters_init(buf, NULL);
  __sanitizer_cov_8bit_counters_init(buf + 10, buf + 10);
  __sanitizer_cov_8bit_counters_init(buf + 20, buf + 10);
  assert(g_num_regions == 0 && g_total_counters == 0);

  /* 120 identical multi-TU registrations collapse to 1 region. */
  for (int i = 0; i < 120; ++i) {
    __sanitizer_cov_8bit_counters_init(buf + 100, buf + 500);
  }
  assert(g_num_regions == 1u);
  assert(g_total_counters == 400u);

  /* Superset spanning 3 disjoint regions splits cleanly into 4 remainders. */
  reset_cov_state();
  __sanitizer_cov_8bit_counters_init(buf + 100, buf + 150);
  __sanitizer_cov_8bit_counters_init(buf + 200, buf + 250);
  __sanitizer_cov_8bit_counters_init(buf + 300, buf + 350);
  assert(g_num_regions == 3u && g_total_counters == 150u);
  __sanitizer_cov_8bit_counters_init(buf + 50, buf + 400);
  assert(g_num_regions == 7u);
  assert(g_total_counters == 350u);

  uint8_t mask[1024];
  memset(mask, 0, sizeof mask);
  mark_mask(mask, 50, 400);
  assert_disjoint_and_union(buf, sizeof buf, mask);

  /* TF_MAX_REGIONS capacity guard: all-or-nothing when remaining slots < needed fragments. */
  reset_cov_state();
  static uint8_t big[(TF_MAX_REGIONS + 8) * 2];
  for (size_t i = 0; i < TF_MAX_REGIONS - 1u; ++i) {
    __sanitizer_cov_8bit_counters_init(big + i * 2u, big + i * 2u + 1u);
  }
  assert(g_num_regions == TF_MAX_REGIONS - 1u);
  assert(g_total_counters == TF_MAX_REGIONS - 1u);
  assert(g_regions_overflow_count == 0);
  /* 1 slot left, but spanning existing region [2, 3) needs 2 fragments -> all-or-nothing reject. */
  __sanitizer_cov_8bit_counters_init(big + 1u, big + 4u);
  assert(g_num_regions == TF_MAX_REGIONS - 1u);
  assert(g_total_counters == TF_MAX_REGIONS - 1u);
  assert(g_regions_overflow_count == 1u);
  /* Single-fragment disjoint region still fits into the remaining 1 slot. */
  __sanitizer_cov_8bit_counters_init(big + (TF_MAX_REGIONS - 1u) * 2u,
                                     big + (TF_MAX_REGIONS - 1u) * 2u + 1u);
  assert(g_num_regions == TF_MAX_REGIONS);
  assert(g_total_counters == TF_MAX_REGIONS);
  /* Now full: additional disjoint regions are rejected without overflow. */
  __sanitizer_cov_8bit_counters_init(big + TF_MAX_REGIONS * 2u, big + TF_MAX_REGIONS * 2u + 1u);
  assert(g_num_regions == TF_MAX_REGIONS);
  assert(g_total_counters == TF_MAX_REGIONS);
  assert(g_regions_overflow_count == 2u);

  /* 2 slots left, but spanning 2 existing regions needs 3 fragments -> all-or-nothing reject. */
  reset_cov_state();
  for (size_t i = 0; i < TF_MAX_REGIONS - 2u; ++i) {
    __sanitizer_cov_8bit_counters_init(big + i * 2u, big + i * 2u + 1u);
  }
  assert(g_num_regions == TF_MAX_REGIONS - 2u);
  __sanitizer_cov_8bit_counters_init(big + 1u, big + 6u);
  assert(g_num_regions == TF_MAX_REGIONS - 2u);
  assert(g_total_counters == TF_MAX_REGIONS - 2u);
  assert(g_regions_overflow_count == 1u);
  /* Same 2 slots left: spanning 1 existing region needs 2 fragments -> fits cleanly. */
  __sanitizer_cov_8bit_counters_init(big + 1u, big + 4u);
  assert(g_num_regions == TF_MAX_REGIONS);
  assert(g_total_counters == TF_MAX_REGIONS);
  assert(g_regions_overflow_count == 1u);
  /* Full table: re-registering a range fully covered by existing regions is a no-op (no overflow). */
  __sanitizer_cov_8bit_counters_init(big + 0u, big + 4u);
  assert(g_num_regions == TF_MAX_REGIONS);
  assert(g_total_counters == TF_MAX_REGIONS);
  assert(g_regions_overflow_count == 1u);

  /* Unaligned starts + sentinel guard bytes across SIMD/SWAR/scalar boundary lengths. */
  static const size_t lens[] = {7u, 8u, 9u, 63u, 64u, 65u, 255u, 256u, 257u, 319u, 320u, 321u};
  static const size_t misaligns[] = {1u, 3u, 7u};
  _Alignas(32) uint8_t guarded[512];
  for (size_t mi = 0; mi < sizeof(misaligns) / sizeof(misaligns[0]); ++mi) {
    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); ++li) {
      size_t off = misaligns[mi];
      size_t len = lens[li];
      reset_cov_state();
      memset(guarded, 0xA5, sizeof guarded);
      memset(guarded + off, 0, len);
      __sanitizer_cov_8bit_counters_init(guarded + off, guarded + off + len);
      assert(g_num_regions == 1u && g_total_counters == len);
      assert(count_new_coverage() == 0u);
      assert(merge_coverage() == 0u);

      /* Multi-chunk simultaneous hits across 64B groups + tail. */
      size_t hits = 0;
      size_t pts[6] = {0u, len / 4u, len / 2u, (len * 3u) / 4u, len - 1u, (len > 256u ? 256u : 0u)};
      for (size_t pi = 0; pi < 6u; ++pi) {
        if (guarded[off + pts[pi]] == 0) {
          guarded[off + pts[pi]] = 3;
          ++hits;
        }
      }
      assert(count_new_coverage() == hits);
      assert(merge_coverage() == hits);
      for (size_t k = 0; k < len; ++k) assert(guarded[off + k] == 0);
      /* Sentinels before and after region must remain untouched. */
      for (size_t k = 0; k < off; ++k) assert(guarded[k] == 0xA5);
      for (size_t k = off + len; k < sizeof guarded; ++k) assert(guarded[k] == 0xA5);

      /* Clear path with non-zero bytes preserves sentinels. */
      guarded[off] = 9;
      guarded[off + len - 1u] = 17;
      clear_counters();
      for (size_t k = 0; k < len; ++k) assert(guarded[off + k] == 0);
      for (size_t k = 0; k < off; ++k) assert(guarded[k] == 0xA5);
      for (size_t k = off + len; k < sizeof guarded; ++k) assert(guarded[k] == 0xA5);
    }
  }

  reset_cov_state();
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <cov_regions.tsv>\n", argv[0]);
    return 2;
  }
  FILE *f = fopen(argv[1], "r");
  if (!f) {
    perror(argv[1]);
    return 2;
  }
  char line[256];
  int rows = 0;
  if (!fgets(line, sizeof line, f)) {
    fclose(f);
    return 2;
  }
  while (fgets(line, sizeof line, f)) {
    char rel[64], cnt[64], phase[64], sz[64];
    if (sscanf(line, "%63s %63s %63s %63s", rel, cnt, phase, sz) != 4) continue;
    run_pict_case(rel, cnt, phase, sz);
    ++rows;
  }
  fclose(f);
  assert(rows >= 40);
  test_edge_cases();
  printf("test_cov_regions: %d PICT cases + edge cases OK\n", rows);
  return 0;
}
