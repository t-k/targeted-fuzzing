/*
 * Output adapter for pulsec's native compiler fuzz target: reports the outputs of every entry point
 * that native/compiler/fuzz.c calls (lowering.c, fast-strip.c and dts.c), which that harness only
 * checks for properties. From spikes/pulsec/emit_digest.c. Until 2026-12-10 the fast-strip and dts
 * outputs were left out, so mutants there could not be killed by output (found by spike S6).
 */
#include "tf_harness.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dts.h"
#include "fast-strip.h"
#include "lowering.h"
#include "source-map.h"

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
  return h;
}

/* A fast-strip result: the code (or "source" when it returns the input unchanged), the length, the
 * edited flag and, with a lowering buffer, its contents and runs. */
static uint64_t fold_fast_strip(uint64_t h, const uint8_t *source, const char *out, size_t length, bool edited,
                                const fs_lower_buf_t *lb) {
  if (!out) {
    h = fnv1a(h, "null", 4);
  } else {
    const uint8_t kind = out == (const char *)source ? 1 : 2;
    h = fnv1a(h, &kind, 1);
    h = fnv1a(h, &length, sizeof length);
    h = fnv1a(h, out, length);
  }
  h = fnv1a(h, &edited, sizeof edited);
  if (lb) {
    h = fnv1a(h, (uint8_t[]){ (uint8_t)(lb->data != NULL), (uint8_t)lb->type_only, (uint8_t)lb->failed }, 3);
    if (lb->data) {
      h = fnv1a(h, &lb->len, sizeof lb->len);
      h = fnv1a(h, lb->data, lb->len);
    }
    h = fnv1a(h, &lb->run_count, sizeof lb->run_count);
    if (lb->runs) h = fnv1a(h, lb->runs, (size_t)lb->run_count * sizeof *lb->runs);
  }
  return h;
}

static uint64_t fold_output(uint64_t h, const char *code, size_t length, const tmt_run_log *runs, uint32_t bits) {
  h = fnv1a(h, &bits, sizeof bits);
  if (!code) return fnv1a(h, "null", 4);
  h = fnv1a(h, &length, sizeof length);
  h = fnv1a(h, code, length);
  if (runs) {
    h = fnv1a(h, &runs->count, sizeof runs->count);
    h = fnv1a(h, &runs->failed, sizeof runs->failed);
  }
  return h;
}

void tf_target_observe(const uint8_t *data, size_t size) {
  uint64_t h = 0xcbf29ce484222325ULL;
  if (size < 2) return;
  const uint8_t flags = data[0];
  size--;
  uint8_t *source = malloc(size);
  if (!source) abort();
  memcpy(source, data + 1, size);
  const uint32_t width = (uint32_t)size;
  size_t length = 0;
  bool checked = false, complete = false, script = false;
  tmt_parameter_route property = 0;
  const tmt_enum_hint hint = flags & 1 ? TMT_ENUMS_UNKNOWN : flags & 2 ? TMT_ENUMS_PRESENT : TMT_ENUMS_ABSENT;
  tmt_run_log runs = { 0 };
  char *code = tmt_emit_annotated_module(source, width, hint, flags & 4, flags & 8, &length, &checked, &complete,
                                         &script, &property, &runs);
  h = fold_output(h, code, length, &runs, (uint32_t)checked | (uint32_t)complete << 1 | (uint32_t)script << 2 |
                  (uint32_t)property << 3);
  free(code);
  free(runs.items);
  memset(&runs, 0, sizeof runs);
  const unsigned classic = flags & 64 ? 1 : 0;
  code = tmt_lower_runtime(source, width, flags & 16, flags & 32, classic, true, &length, &complete, &runs);
  h = fold_output(h, code, length, &runs, (uint32_t)complete);
  free(code);
  free(runs.items);
  memset(&runs, 0, sizeof runs);
  code = tmt_lower_runtime(source, width, flags & 16, true, classic, false, &length, &complete, &runs);
  h = fold_output(h, code, length, &runs, (uint32_t)complete);
  free(code);
  free(runs.items);
  code = tmt_lower_runtime(source, width, true, true, 2, true, &length, &complete, NULL);
  h = fold_output(h, code, length, NULL, (uint32_t)complete);
  free(code);
  h = fnv1a(h, (uint8_t[]){ (uint8_t)tmt_module_marker(source, width, flags & 128),
                            (uint8_t)tmt_unbound_export(source, width), (uint8_t)tmt_plain_script(source, width),
                            (uint8_t)tmt_leading_directive(source, width),
                            (uint8_t)tmt_leading_triple_slash(source, width) }, 5);
  /* fast-strip, as fuzz.c calls it: module, module_ex with lowering, TSX. */
  char *fs_buf = malloc(size + 32);
  if (!fs_buf) abort();
  size_t fs_len = 0;
  bool fs_edited = false;
  char *fs_out = tmt_fast_strip_module(source, width, 0, flags & 1, fs_buf, &fs_len, &fs_edited);
  h = fold_fast_strip(h, source, fs_out, fs_len, fs_edited, NULL);
  fs_lower_buf_t lb = { .record_runs = (flags & 2) != 0 };
  fs_len = 0;
  fs_edited = false;
  fs_out = tmt_fast_strip_module_ex(source, width, 0, flags & 1, fs_buf, &fs_len, &fs_edited, &lb);
  h = fold_fast_strip(h, source, fs_out, fs_len, fs_edited, &lb);
  free(lb.data);
  free(lb.runs);
  fs_lower_buf_t lb_tsx = { .record_runs = (flags & 4) != 0 };
  fs_len = 0;
  fs_edited = false;
  fs_out = tmt_fast_strip_tsx(source, width, 0, fs_buf, &fs_len, &fs_edited, &lb_tsx);
  h = fold_fast_strip(h, source, fs_out, fs_len, fs_edited, &lb_tsx);
  free(lb_tsx.data);
  free(lb_tsx.runs);
  free(fs_buf);
  /* dts: the UTF-8 check, then the emitter's result. */
  const bool valid = tmt_dts_valid_utf8(source, size);
  h = fnv1a(h, &valid, sizeof valid);
  if (valid) {
    tmt_dts_result_t dts = tmt_emit_dts(source, width, (flags & 8) != 0);
    h = fnv1a(h, (uint8_t[]){ (uint8_t)dts.ok, (uint8_t)dts.ascii, (uint8_t)dts.verified, (uint8_t)(dts.data != NULL) }, 4);
    if (dts.data) {
      h = fnv1a(h, &dts.len, sizeof dts.len);
      h = fnv1a(h, dts.data, dts.len);
    }
    free(dts.data);
  }
  free(source);
  tf_observe(&h, sizeof h);
}

