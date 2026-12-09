/*
 * Output adapter for pulsec's native compiler fuzz target: reports the outputs of the lowering.c
 * entry points that native/compiler/fuzz.c calls, which that harness only checks for properties.
 * From spikes/pulsec/emit_digest.c.
 */
#include "tf_harness.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "lowering.h"
#include "source-map.h"

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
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
  free(source);
  tf_observe(&h, sizeof h);
}

