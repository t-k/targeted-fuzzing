/*
 * Output adapter for targeted-mutation-c's fuzz targets (fuzz/fuzz_text.c, fuzz_config.c,
 * fuzz_records.c). Those harnesses only check properties; this adapter repeats their calls and
 * reports what they return. eval/build.sh compiles it once per harness with TF_HARNESS_<NAME>.
 *
 * The config and records harnesses read files from a per-process scratch directory created with
 * mkdtemp, and error messages and diagnostics name those paths. Every reported string has the
 * scratch directory replaced by "<dir>", or the original and mutant runs (different processes)
 * would always differ.
 */
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "tf_harness.h"
#include "tmt_internal.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function" /* each harness uses some of the helpers */
#include "fuzz_common.h"
#pragma GCC diagnostic pop

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
  return h;
}

static uint64_t fold_int(uint64_t h, long long v) { return fnv1a(h, &v, sizeof v); }

/* A NUL-terminated string, with every occurrence of the scratch directory replaced. */
static uint64_t fold_str(uint64_t h, const char *s) {
  const char *dir = fuzz_scratch_dir();
  const size_t dlen = strlen(dir);
  for (;;) {
    const char *at = dlen ? strstr(s, dir) : NULL;
    if (!at) break;
    h = fnv1a(h, s, (size_t)(at - s));
    h = fnv1a(h, "<dir>", 5);
    s = at + dlen;
  }
  h = fnv1a(h, s, strlen(s));
  return fnv1a(h, "", 1);
}

#if defined(TF_HARNESS_TEXT)
static uint64_t observe_text(uint64_t h, const uint8_t *data, size_t size) {
  char *all = fuzz_dup_cstr(data, size);
  char *text = strchr(all, '\n');
  if (text) *text++ = '\0'; else text = all + strlen(all);

  char clean[64];
  tmt_sanitize_terminal(all, clean, sizeof(clean));
  h = fold_str(h, clean);
  char tiny[1];
  tmt_sanitize_terminal(all, tiny, sizeof(tiny));
  h = fnv1a(h, tiny, 1);

  tmt_strbuf sb;
  sb_init(&sb);
  sb_append_json_escaped(&sb, all);
  h = fold_int(h, (long long)sb.len);
  if (sb.data) h = fnv1a(h, sb.data, sb.len);
  sb_free(&sb);

  h = fold_int(h, tmt_glob_match(all, text));
  h = fold_int(h, tmt_path_matches_pattern("/proj", all, text));
  h = fold_int(h, tmt_edit_distance(all, text));
  h = fold_int(h, tmt_rule_from_name(all));

  char norm[TMT_CLONE_EXCLUDE_LEN], why[512];
  norm[0] = why[0] = '\0';
  const int nrc = tmt_clone_exclude_normalize(all, norm, sizeof(norm), why, sizeof(why));
  h = fold_int(h, nrc);
  if (nrc == 0) {
    h = fold_str(h, norm);
    char one[1][TMT_CLONE_EXCLUDE_LEN];
    memcpy(one[0], norm, strlen(norm) + 1);
    const char (*set)[TMT_CLONE_EXCLUDE_LEN] = (const char (*)[TMT_CLONE_EXCLUDE_LEN])one;
    h = fold_int(h, tmt_clone_exclude_relation(norm, set, 1, false));
    h = fold_int(h, tmt_clone_exclude_relation(text, set, 1, true));
  } else {
    h = fold_str(h, why);
  }

  char spec[TMT_IGNORE_SPEC_LEN] = "";
  h = fold_int(h, tmt_ignore_spec_append(spec, sizeof(spec), all));
  h = fold_int(h, tmt_ignore_spec_append(spec, sizeof(spec), text));
  h = fold_str(h, spec);
  char reason[128] = "";
  const uint32_t col = (uint32_t)size % 64;
  const bool covers = tmt_ignore_spec_covers_all(spec, col, reason);
  h = fold_int(h, covers);
  if (covers) h = fold_str(h, reason);
  for (uint32_t rule = 0; rule < 20; rule++) {
    reason[0] = '\0';
    const bool m = tmt_ignore_spec_match(spec, rule, col, text, reason);
    h = fold_int(h, m);
    if (m) h = fold_str(h, reason);
  }

  tmt_ignore_map map;
  const int mrc = tmt_ignore_map_build((const char *)data, size, &map);
  h = fold_int(h, mrc);
  if (mrc == 0) {
    h = fold_int(h, (long long)map.nlines);
    h = fold_int(h, (long long)map.ndir);
    for (size_t d = 0; d < map.ndir; d++) {
      h = fold_int(h, map.dirs[d].first_line);
      h = fold_int(h, map.dirs[d].last_line);
      h = fold_str(h, map.dirs[d].item ? map.dirs[d].item : "");
    }
    for (size_t s0 = 0; s0 <= size && s0 < 64; s0 += 7) {
      char site_spec[TMT_IGNORE_SPEC_LEN] = "";
      tmt_ignore_map_apply(&map, s0, size, site_spec, sizeof(site_spec));
      h = fold_str(h, site_spec);
    }
    tmt_ignore_map_free(&map);
  }

  char id[32];
  tmt_compute_mutant_id(all, text, all, (uint32_t)size, text, all, id);
  h = fnv1a(h, id, strnlen(id, sizeof id));
  free(all);
  return h;
}
#endif

#if defined(TF_HARNESS_CONFIG)
static uint64_t observe_config(uint64_t h, const uint8_t *data, size_t size) {
  char path[640];
  snprintf(path, sizeof(path), "%s/tmt.toml", fuzz_scratch_dir());
  fuzz_write_file(path, data, size);
  static tmt_config cfg;
  tmt_config_init_defaults(&cfg);
  char err[512] = {0};
  const int rc = tmt_config_load_file(&cfg, path, err, sizeof(err));
  h = fold_int(h, rc);
  h = fold_str(h, err);
  /* init_defaults clears the whole struct first, so its bytes are deterministic. */
  h = fnv1a(h, &cfg, sizeof cfg);
  return h;
}
#endif

#if defined(TF_HARNESS_RECORDS)
static void seed_mutants(tmt_mutant_list *list) {
  static const char *ids[] = { "0123456789abcdef", "0123456789abcdef", "fedcba9876543210" };
  for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
    tmt_mutant m;
    memset(&m, 0, sizeof(m));
    snprintf(m.id, sizeof(m.id), "%s", ids[i]);
    snprintf(m.file, sizeof(m.file), "a.c");
    snprintf(m.enclosing_fn, sizeof(m.enclosing_fn), "f");
    snprintf(m.original, sizeof(m.original), "a < b");
    snprintf(m.replacement, sizeof(m.replacement), "a <= b");
    m.rule = 1;
    m.verdict = TMT_V_INPUT_GAP;
    tmt_mutant_list_push(list, &m);
  }
}

static uint64_t fold_mutants(uint64_t h, const tmt_mutant_list *list) {
  h = fold_int(h, (long long)list->count);
  for (size_t i = 0; i < list->count; i++) {
    const tmt_mutant *m = &list->items[i];
    h = fold_str(h, m->id);
    h = fold_int(h, m->verdict);
    h = fold_int(h, m->suppressed);
    h = fold_str(h, m->evidence);
    h = fold_str(h, m->timeout_evidence);
    h = fold_str(h, m->witness);
    h = fold_str(h, m->interval_str);
    h = fold_str(h, m->killed_by);
    h = fold_str(h, m->detail);
  }
  return h;
}

static uint64_t observe_records(uint64_t h, const uint8_t *data, size_t size) {
  const char *dir = fuzz_scratch_dir();
  char path[640], scan_dir[640], scan_path[700];
  snprintf(path, sizeof(path), "%s/input.tsv", dir);
  snprintf(scan_dir, sizeof(scan_dir), "%s/scan", dir);
  snprintf(scan_path, sizeof(scan_path), "%s/record.tsv", scan_dir);
  mkdir(scan_dir, 0700);
  fuzz_write_file(path, data, size);
  fuzz_write_file(scan_path, data, size);

  tmt_mutant_list mutants = {0};
  seed_mutants(&mutants);
  h = fold_int(h, tmt_checkpoint_load(path, "fp", &mutants, false));
  h = fold_mutants(h, &mutants);
  char err[256] = "";
  h = fold_int(h, tmt_baseline_apply(path, &mutants, err, sizeof(err)));
  h = fold_str(h, err);
  h = fold_mutants(h, &mutants);
  tmt_mutant_list_free(&mutants);

  tmt_scan_summary sum;
  memset(&sum, 0, sizeof(sum));
  tmt_scan_records_load(dir, 0x1ULL, &sum);
  tmt_strbuf sb;
  sb_init(&sb);
  tmt_scan_summary_text(&sum, 0, &sb);
  tmt_scan_summary_json(&sum, &sb);
  h = fold_str(h, sb.data ? sb.data : "");
  sb_free(&sb);
  return h;
}
#endif

void tf_target_observe(const uint8_t *data, size_t size) {
  uint64_t h = 0xcbf29ce484222325ULL;
#if defined(TF_HARNESS_TEXT)
  h = observe_text(h, data, size);
#elif defined(TF_HARNESS_CONFIG)
  h = observe_config(h, data, size);
#elif defined(TF_HARNESS_RECORDS)
  h = observe_records(h, data, size);
#else
#error "unknown targeted-mutation-c harness"
#endif
  tf_observe(&h, sizeof h);
}
