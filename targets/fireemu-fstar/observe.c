/*
 * Output adapter for fireemu-fstar's fuzz targets (test/fuzz/fuzz_targets.c, one harness per
 * FEMU_FUZZ_TARGET_*). Those harnesses only check invariants; this adapter repeats their calls on
 * the same split of the input and reports what they return: statuses, error codes and texts,
 * decoded fields, written bytes, counts and flags. eval/build.sh compiles it once per harness with
 * TF_HARNESS_<NAME> and the harness's FEMU_FUZZ_TARGET_<NAME>.
 *
 * Only values that are the same in every process are folded: no pointers (slices are folded as
 * their length and bytes), no whole structs (fields one by one, and char arrays up to their NUL),
 * and nothing derived from the clock or a random source. The two harnesses that reach the service
 * layer (http1, grpc_dispatch) are the exception to "fold everything"; see the comment above
 * observe_services_http1.
 */
#include "tf_harness.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_cel.h"
#include "femu_cow_btree.h"
#include "femu_functions.h"
#include "femu_json.h"
#include "femu_re2.h"
#include "femu_services.h"
#include "femu_slice.h"
#include "femu_wire.h"

/* Each harness uses some of these helpers. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
  return h;
}

static uint64_t fold_int(uint64_t h, long long v) { return fnv1a(h, &v, sizeof v); }

/* Length, then bytes, so that adjacent fields cannot run into each other. */
static uint64_t fold_bytes(uint64_t h, const void *data, size_t n) {
  h = fold_int(h, (long long)n);
  return n > 0U ? fnv1a(h, data, n) : h;
}

static uint64_t fold_slice(uint64_t h, femu_slice_t s) { return fold_bytes(h, s.ptr, s.ptr != NULL ? s.len : 0U); }

/* A NUL-terminated string, or a marker for NULL. */
static uint64_t fold_str(uint64_t h, const char *s) {
  if (s == NULL) return fold_int(h, -1);
  return fold_bytes(h, s, strlen(s));
}

/* A fixed char array: the bytes before its first NUL (the rest is not meaningful). */
static uint64_t fold_chars(uint64_t h, const char *buf, size_t cap) { return fold_bytes(h, buf, strnlen(buf, cap)); }

/* The harness's fuzz_split, repeated here (the harness's static functions are not used). */
static void obs_split(const uint8_t *data, size_t size, uint8_t sep, femu_slice_t *head,
                                              femu_slice_t *tail) {
  const uint8_t *cut = size > 0U ? memchr(data, sep, size) : NULL;
  if (cut == NULL) {
    *head = femu_slice_from_bytes(data, size);
    *tail = femu_slice_from_bytes(data + size, 0U);
  } else {
    *head = femu_slice_from_bytes(data, (size_t)(cut - data));
    *tail = femu_slice_from_bytes(cut + 1, size - (size_t)(cut - data) - 1U);
  }
}

static char *obs_dup_cstr(femu_slice_t s) {
  char *out = malloc(s.len + 1U);
  if (out == NULL) abort();
  if (s.len > 0U) memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return out;
}
#pragma GCC diagnostic pop

#if defined(TF_HARNESS_JSON)
/* The parse status, then the canonical text of the first write, the status of parsing it again and
 * the text of the second write. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, 64U * 1024U * 1024U)) return fold_int(h, -2);
  femu_json_val_t root;
  const femu_json_err_t pe = femu_json_parse(femu_slice_from_bytes(data, size), &arena, &root);
  h = fold_int(h, pe);
  if (pe == FEMU_JSON_OK) {
    h = fold_int(h, root.kind);
    femu_slice_t first;
    const femu_json_err_t we = femu_json_write(&root, &arena, &first);
    h = fold_int(h, we);
    if (we == FEMU_JSON_OK) {
      h = fold_slice(h, first);
      femu_json_val_t again;
      const femu_json_err_t re = femu_json_parse(first, &arena, &again);
      h = fold_int(h, re);
      if (re == FEMU_JSON_OK) {
        femu_slice_t second;
        const femu_json_err_t we2 = femu_json_write(&again, &arena, &second);
        h = fold_int(h, we2);
        if (we2 == FEMU_JSON_OK) h = fold_slice(h, second);
        h = fold_int(h, femu_json_value_eq(&root, &again));
      }
    }
  }
  femu_arena_destroy(&arena);
  return h;
}
#endif

#if defined(TF_HARNESS_HTTP1) || defined(TF_HARNESS_GRPC_DISPATCH)
/*
 * The service layer draws random values (arc4random_buf or /dev/urandom in femu_services.c and
 * femu_crypto.c: the JWT secret, session signing keys, auto document IDs, transaction IDs, upload
 * IDs, user IDs, tokens) and, under the default profile (daemon.callerTimes: clockOrWall), reads
 * the wall clock (femu_auth.c auth_wall_now, femu_storage_xml.c femu_storage_wall_nanos) for
 * custom-token and signed-URL refusals. So the response bodies and the gRPC framed bytes are not
 * folded. Folded:
 *   http1: the dispatch result, status, reason, content type, the count and names of the extra
 *     headers, the values of only those extra headers whose values are constants or come from the
 *     request (x-goog-upload-status, x-goog-upload-chunk-granularity, x-goog-upload-size-received,
 *     Range; not x-goog-upload-url or Location, which carry the random upload ID), and the body
 *     length, except when the body contains "wall time": those refusals print the wall-clock instant
 *     in RFC 3339 with trailing zeros of the fraction trimmed, so their length varies run to run.
 *     Generated IDs and tokens have fixed lengths, and every other time comes from the fixed `now`.
 *   grpc_dispatch: the dispatch result, gRPC status, gRPC message text, framed length and the
 *     mutated flag (not the framed bytes: they carry random transaction and document IDs).
 * Left as a known limit: a request whose token or signed URL is valid at the wall clock but not at
 * the emulator clock (or the other way round) changes status as real time passes; that needs a
 * timestamp near the real present in the input and does not flip between two runs seconds apart.
 */
static const char *const k_value_headers[] = {"x-goog-upload-status", "x-goog-upload-chunk-granularity",
                                              "x-goog-upload-size-received", "Range"};

__attribute__((unused)) static bool value_is_stable(femu_slice_t name) {
  for (size_t i = 0; i < sizeof(k_value_headers) / sizeof(k_value_headers[0]); i++) {
    const size_t n = strlen(k_value_headers[i]);
    if (name.ptr != NULL && name.len == n && memcmp(name.ptr, k_value_headers[i], n) == 0) return true;
  }
  return false;
}

__attribute__((unused)) static bool body_names_wall_time(femu_slice_t body) {
  static const char needle[] = "wall time";
  const size_t n = sizeof needle - 1U;
  if (body.ptr == NULL || body.len < n) return false;
  for (size_t i = 0; i + n <= body.len; i++) {
    if (memcmp(body.ptr + i, needle, n) == 0) return true;
  }
  return false;
}
#endif

#if defined(TF_HARNESS_HTTP1)
static uint64_t fold_http1_req(uint64_t h, const femu_http1_req_t *r) {
  h = fold_slice(h, r->method);
  h = fold_slice(h, r->target);
  h = fold_slice(h, r->path_raw);
  h = fold_slice(h, r->query_raw);
  h = fold_int(h, r->http_minor);
  h = fold_int(h, r->keep_alive);
  h = fold_int(h, r->expects_100_continue);
  h = fold_int(h, r->headers_complete);
  h = fold_int(h, (long long)r->header_count);
  const size_t n = r->header_count < FEMU_HTTP1_MAX_HEADERS ? r->header_count : FEMU_HTTP1_MAX_HEADERS;
  for (size_t i = 0; i < n; i++) {
    h = fold_slice(h, r->headers[i].name);
    h = fold_slice(h, r->headers[i].value);
  }
  h = fold_slice(h, r->body);
  h = fold_int(h, (long long)r->consumed_bytes);
  h = fold_int(h, r->body_chunked);
  h = fold_int(h, (long long)r->chunked_decoded_len);
  return h;
}

/* The parsed request (all of it: the parser is deterministic), then two rounds of the service
 * dispatcher as the harness runs them, folded as described above. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  const femu_wire_err_t pe = femu_http1_parse_request(femu_slice_from_bytes(data, size), 1024U * 1024U, true, &req);
  h = fold_int(h, pe);
  if (pe != FEMU_WIRE_OK) return h;
  h = fold_http1_req(h, &req);
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 8192U, 64U * 1024U * 1024U)) return fold_int(h, -2);
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  const bool inited = femu_services_init(&svc, &tree);
  h = fold_int(h, inited);
  if (inited) {
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    for (int round = 0; round < 2; round++) {
      uint16_t status = 0U;
      const char *reason = NULL, *content_type = NULL;
      femu_http_header_t extra[16];
      memset(extra, 0, sizeof(extra));
      size_t extra_count = 0U;
      femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
      const bool matched = femu_services_dispatch_http1(&svc, &req, femu_slice_from_cstr("demo-project"), now, &arena,
                                                        &status, &reason, &content_type, extra, &extra_count, &body);
      h = fold_int(h, matched);
      if (matched) {
        h = fold_int(h, status);
        h = fold_str(h, reason);
        h = fold_str(h, content_type);
        h = fold_int(h, (long long)extra_count);
        const size_t n = extra_count < 16U ? extra_count : 16U;
        for (size_t i = 0; i < n; i++) {
          h = fold_slice(h, extra[i].name);
          if (value_is_stable(extra[i].name)) h = fold_slice(h, extra[i].value);
        }
        if (!body_names_wall_time(body)) h = fold_int(h, (long long)body.len);
      }
    }
    femu_services_destroy(&svc);
  }
  femu_btree_destroy(&tree);
  femu_arena_destroy(&arena);
  return h;
}
#endif

#if defined(TF_HARNESS_H2_GRPC)
static uint64_t fold_h2_headers(uint64_t h, const femu_h2_req_headers_t *x) {
  h = fold_slice(h, x->method);
  h = fold_slice(h, x->scheme);
  h = fold_slice(h, x->path);
  h = fold_slice(h, x->authority);
  h = fold_slice(h, x->content_type);
  h = fold_slice(h, x->te);
  h = fold_slice(h, x->authorization);
  h = fold_int(h, (long long)x->origin_count);
  h = fold_slice(h, x->origin);
  h = fold_int(h, x->has_content_length);
  h = fold_int(h, (long long)x->content_length);
  h = fold_int(h, (long long)x->extra_count);
  const size_t n = x->extra_count < 32U ? x->extra_count : 32U;
  for (size_t i = 0; i < n; i++) {
    h = fold_slice(h, x->extras[i].name);
    h = fold_slice(h, x->extras[i].value);
  }
  return h;
}

/* The dynamic table after each block: limits, size and every live entry, newest first. */
static uint64_t fold_hpack_table(uint64_t h, const femu_hpack_table_t *t) {
  h = fold_int(h, t->protocol_max_bytes);
  h = fold_int(h, t->max_bytes);
  h = fold_int(h, t->used_bytes);
  h = fold_int(h, (long long)t->count);
  const size_t n = t->count < FEMU_HPACK_MAX_ENTRIES ? t->count : FEMU_HPACK_MAX_ENTRIES;
  for (size_t i = 0; i < n; i++) {
    const femu_hpack_entry_t *e = &t->entries[i];
    size_t len = (size_t)e->name_len + e->val_len;
    if (len > sizeof(e->data)) len = sizeof(e->data);
    h = fold_int(h, e->name_len);
    h = fold_bytes(h, e->data, len);
  }
  return h;
}

static uint64_t fold_decode(uint64_t h, femu_wire_err_t e, const femu_h2_req_headers_t *x) {
  h = fold_int(h, e);
  return e == FEMU_WIRE_OK ? fold_h2_headers(h, x) : h;
}

/* The frame header fields, the protocol sniff, the loopback check, the gRPC message payload, the
 * headers each HPACK block decodes to and the shared dynamic table after each, the REST path
 * segments and the percent-encoded gRPC message. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  femu_slice_t in = femu_slice_from_bytes(data, size);
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 4096U, 16U * 1024U * 1024U)) return fold_int(h, -2);

  femu_h2_frame_hdr_t fh;
  memset(&fh, 0, sizeof(fh));
  const femu_wire_err_t fe = femu_h2_parse_frame_header(in, &fh);
  h = fold_int(h, fe);
  if (fe == FEMU_WIRE_OK) {
    h = fold_int(h, fh.length);
    h = fold_int(h, fh.type);
    h = fold_int(h, fh.flags);
    h = fold_int(h, fh.stream_id);
  }
  h = fold_int(h, femu_wire_sniff_connection_proto(in));
  h = fold_int(h, femu_origin_is_loopback(in));

  femu_slice_t payload = femu_slice_from_bytes(NULL, 0U);
  size_t consumed = 0U;
  const femu_wire_err_t ge = femu_grpc_parse_message(in, &payload, &consumed);
  h = fold_int(h, ge);
  if (ge == FEMU_WIRE_OK) {
    h = fold_int(h, (long long)consumed);
    h = fold_slice(h, payload);
  }

  /* About 525 KB: on the heap rather than the stack. */
  femu_hpack_table_t *dyn = malloc(sizeof(*dyn));
  femu_h2_req_headers_t *headers = malloc(sizeof(*headers));
  if (dyn == NULL || headers == NULL) abort();
  femu_hpack_table_init(dyn, 4096U);
  femu_slice_t first, second;
  obs_split(data, size, 0xFFU, &first, &second);
  memset(headers, 0, sizeof(*headers));
  h = fold_decode(h, femu_hpack_decode_request_headers_ex(first, dyn, &arena, headers), headers);
  h = fold_hpack_table(h, dyn);
  memset(headers, 0, sizeof(*headers));
  h = fold_decode(h, femu_hpack_decode_request_headers_ex(second, dyn, &arena, headers), headers);
  h = fold_hpack_table(h, dyn);
  h = fold_int(h, femu_hpack_decode_request_trailers(second, dyn, &arena));
  h = fold_hpack_table(h, dyn);
  memset(headers, 0, sizeof(*headers));
  h = fold_decode(h, femu_hpack_decode_request_headers(in, &arena, headers), headers);
  free(headers);
  free(dyn);

  femu_rest_path_t *path = malloc(sizeof(*path));
  if (path == NULL) abort();
  memset(path, 0, sizeof(*path));
  const femu_wire_err_t re = femu_rest_split_and_decode_path(in, &arena, path);
  h = fold_int(h, re);
  if (re == FEMU_WIRE_OK) {
    h = fold_int(h, (long long)path->segment_count);
    const size_t n = path->segment_count < FEMU_REST_MAX_SEGMENTS ? path->segment_count : FEMU_REST_MAX_SEGMENTS;
    for (size_t i = 0; i < n; i++) h = fold_slice(h, path->segments[i]);
    h = fold_slice(h, path->custom_method);
  }
  free(path);
  femu_slice_t encoded = femu_slice_from_bytes(NULL, 0U);
  const bool enc_ok = femu_grpc_percent_encode_message(in, &arena, &encoded);
  h = fold_int(h, enc_ok);
  if (enc_ok) h = fold_slice(h, encoded);

  femu_arena_destroy(&arena);
  return h;
}
#endif

#if defined(TF_HARNESS_GRPC_DISPATCH)
/* Two rounds of the gRPC dispatcher as the harness runs them; see the comment above
 * k_value_headers for what is folded and why the framed bytes are not. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  static const char *const methods[] = {
      "GetDocument", "CreateDocument", "UpdateDocument", "DeleteDocument", "ListDocuments",
      "BatchGetDocuments", "BeginTransaction", "Commit", "Rollback", "RunQuery",
      "RunAggregationQuery", "ListCollectionIds", "BatchWrite", "PartitionQuery"};
  if (size < 1U) return h;
  char grpc_path[96];
  snprintf(grpc_path, sizeof(grpc_path), "/google.firestore.v1.Firestore/%s",
           methods[data[0] % (sizeof(methods) / sizeof(methods[0]))]);
  femu_slice_t pb = femu_slice_from_bytes(data + 1, size - 1U);

  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 8192U, 64U * 1024U * 1024U)) return fold_int(h, -2);
  femu_cow_btree_t tree;
  femu_btree_init(&tree);
  femu_services_t svc;
  const bool inited = femu_services_init(&svc, &tree);
  h = fold_int(h, inited);
  if (inited) {
    femu_i128_t now = femu_i128_from_sec_nanos(FEMU_DEFAULT_CLOCK_START_UNIX_SECS, 0U);
    for (int round = 0; round < 2; round++) {
      uint32_t grpc_status = 0U;
      const char *grpc_msg = NULL;
      uint8_t *framed = NULL;
      size_t framed_len = 0U;
      bool mutated = false;
      const bool matched = femu_services_dispatch_grpc_framed(&svc, femu_slice_from_cstr(grpc_path),
                                                              femu_slice_from_cstr("Bearer owner"), pb, now, &arena,
                                                              &grpc_status, &grpc_msg, &framed, &framed_len, &mutated);
      h = fold_int(h, matched);
      h = fold_int(h, grpc_status);
      h = fold_str(h, grpc_msg);
      h = fold_int(h, (long long)framed_len);
      h = fold_int(h, mutated);
      free(framed);
    }
    femu_services_destroy(&svc);
  }
  femu_btree_destroy(&tree);
  femu_arena_destroy(&arena);
  return h;
}
#endif

#if defined(TF_HARNESS_RE2)
/* The compile status and the program's counts, the full-match result, the replaced text and the
 * split parts. The instruction and class arrays are not folded: the compiler fills them in
 * malloc'd buffers and does not promise to set every field of every entry. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  femu_slice_t pattern, rest, text, replacement;
  obs_split(data, size, '\n', &pattern, &rest);
  obs_split(rest.ptr, rest.len, '\n', &text, &replacement);

  femu_re2_prog_t prog;
  const femu_re2_err_t ce = femu_re2_compile(pattern, &prog);
  h = fold_int(h, ce);
  if (ce != FEMU_RE2_OK) return h;
  h = fold_int(h, prog.num_states);
  h = fold_int(h, prog.start_pc);
  h = fold_int(h, prog.num_groups);
  h = fold_int(h, prog.num_classes);
  femu_arena_t arena;
  if (femu_arena_init_bounded(&arena, 4096U, 32U * 1024U * 1024U)) {
    bool matched = false;
    const femu_re2_err_t me = femu_re2_is_full_match(&prog, text, &matched);
    h = fold_int(h, me);
    if (me == FEMU_RE2_OK) h = fold_int(h, matched);
    femu_slice_t replaced = femu_slice_from_bytes(NULL, 0U);
    const femu_re2_err_t pe = femu_re2_replace_all(&prog, text, replacement, &arena, &replaced);
    h = fold_int(h, pe);
    if (pe == FEMU_RE2_OK) h = fold_slice(h, replaced);
    femu_slice_t *parts = NULL;
    size_t part_count = 0U;
    const femu_re2_err_t se = femu_re2_split(&prog, text, &arena, &parts, &part_count);
    h = fold_int(h, se);
    if (se == FEMU_RE2_OK) {
      h = fold_int(h, (long long)part_count);
      for (size_t i = 0; i < part_count; i++) h = fold_slice(h, parts[i]);
    }
    femu_arena_destroy(&arena);
  } else {
    h = fold_int(h, -2);
  }
  femu_re2_destroy(&prog);
  return h;
}
#endif

#if defined(TF_HARNESS_CEL)
/* The compile status, the error line and column, and the rules version of a compiled ruleset (the
 * ruleset itself is opaque). */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  femu_cel_ruleset_t *rules = NULL;
  uint32_t err_line = 0U, err_col = 0U;
  const femu_cel_err_t e = femu_cel_compile(femu_slice_from_bytes(data, size), &rules, &err_line, &err_col);
  h = fold_int(h, e);
  h = fold_int(h, err_line);
  h = fold_int(h, err_col);
  h = fold_int(h, rules != NULL);
  if (rules != NULL) {
    h = fold_int(h, femu_cel_get_rules_version(rules));
    femu_cel_destroy(rules);
  }
  return h;
}
#endif

#if defined(TF_HARNESS_FUNCTIONS)
static uint64_t fold_pattern(uint64_t h, const femu_fn_pattern_t *p) {
  h = fold_int(h, p->seg_count);
  h = fold_int(h, p->ends_with_multi);
  const uint32_t n = p->seg_count < FEMU_FN_MAX_PATTERN_SEGS ? p->seg_count : FEMU_FN_MAX_PATTERN_SEGS;
  for (uint32_t i = 0; i < n; i++) {
    h = fold_int(h, p->segs[i].kind);
    h = fold_chars(h, p->segs[i].text, sizeof(p->segs[i].text));
  }
  return h;
}

/* Every field but the interned zone pointer (folded as present or not). */
static uint64_t fold_schedule(uint64_t h, const femu_fn_schedule_t *s) {
  h = fold_int(h, s->kind);
  h = fold_int(h, s->tz_rule);
  h = fold_int(h, s->tz_offset_sec);
  h = fold_int(h, s->tz_dst_offset_sec);
  h = fold_int(h, s->tz_zone != NULL);
  h = fold_chars(h, s->tz_name, sizeof(s->tz_name));
  h = fold_int(h, (long long)s->cron_minutes);
  h = fold_int(h, s->cron_hours);
  h = fold_int(h, s->cron_dom);
  h = fold_int(h, s->cron_months);
  h = fold_int(h, s->cron_dow);
  h = fold_int(h, s->dom_restricted);
  h = fold_int(h, s->dow_restricted);
  h = fold_int(h, (long long)s->interval_ms);
  h = fold_int(h, s->synchronized);
  h = fold_int(h, s->groc_dom_mask);
  h = fold_int(h, s->groc_ordinals_mask);
  h = fold_int(h, s->groc_dow_mask);
  h = fold_int(h, s->groc_months_mask);
  h = fold_int(h, s->groc_hour);
  h = fold_int(h, s->groc_minute);
  return h;
}

static uint64_t fold_def(uint64_t h, const femu_fn_def_t *d) {
  h = fold_chars(h, d->name, sizeof(d->name));
  h = fold_chars(h, d->entry_point, sizeof(d->entry_point));
  h = fold_chars(h, d->region, sizeof(d->region));
  h = fold_int(h, d->generation);
  h = fold_int(h, d->timeout_ms);
  h = fold_int(h, d->retry_enabled);
  h = fold_int(h, d->retry_policy.max_attempts);
  h = fold_int(h, (long long)d->retry_policy.min_backoff_ms);
  h = fold_int(h, (long long)d->retry_policy.max_backoff_ms);
  h = fold_int(h, d->retry_policy.max_doublings);
  h = fold_int(h, d->kind);
  h = fold_int(h, d->enforce_app_check);
  h = fold_int(h, d->consume_app_check_token);
  h = fold_int(h, d->app_check_undetermined);
  h = fold_int(h, d->fs_event);
  h = fold_chars(h, d->fs_database, sizeof(d->fs_database));
  h = fold_chars(h, d->fs_document_raw, sizeof(d->fs_document_raw));
  h = fold_int(h, d->st_event);
  h = fold_chars(h, d->st_bucket, sizeof(d->st_bucket));
  h = fold_int(h, d->auth_event);
  h = fold_int(h, d->blocking_event);
  h = fold_chars(h, d->pubsub_topic, sizeof(d->pubsub_topic));
  h = fold_chars(h, d->schedule_expr, sizeof(d->schedule_expr));
  h = fold_chars(h, d->schedule_tz, sizeof(d->schedule_tz));
  return h;
}

static uint64_t fold_found(uint64_t h, const femu_fn_def_t *d) {
  h = fold_int(h, d != NULL);
  if (d != NULL) {
    h = fold_chars(h, d->name, sizeof(d->name));
    h = fold_chars(h, d->region, sizeof(d->region));
    h = fold_int(h, d->kind);
  }
  return h;
}

/* Per selector: 0 the parsed pattern, is_document, the match result and every capture (name and
 * value bytes); 1 both dotenv parses (result, error text, every entry's key, value and secret
 * flag); 2 the parsed schedule, and for each anchor the next run and the runs within three days;
 * 3 the manifest load result, every loaded definition's main fields and both lookups. The error
 * text is folded after each call (the buffer is shared, as in the harness). */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  if (size < 1U) return h;
  uint8_t which = (uint8_t)(data[0] % 4U);
  femu_slice_t in = femu_slice_from_bytes(data + 1, size - 1U);
  char err[256];
  err[0] = '\0';
  h = fold_int(h, which);

  if (which == 0U) {
    femu_slice_t raw, doc_path;
    obs_split(in.ptr, in.len, '\n', &raw, &doc_path);
    char *raw_c = obs_dup_cstr(raw);
    char *doc_c = obs_dup_cstr(doc_path);
    femu_fn_pattern_t *pat = malloc(sizeof(*pat));
    if (pat == NULL) abort();
    memset(pat, 0, sizeof(*pat));
    const bool ok = femu_fn_pattern_parse(raw_c, raw.len, pat, err, sizeof(err));
    h = fold_int(h, ok);
    h = fold_chars(h, err, sizeof(err));
    if (ok) {
      h = fold_pattern(h, pat);
      h = fold_int(h, femu_fn_pattern_is_document(pat));
      femu_fn_captures_t caps;
      memset(&caps, 0, sizeof(caps));
      const bool m = femu_fn_pattern_match(pat, doc_c, doc_path.len, &caps);
      h = fold_int(h, m);
      if (m) {
        h = fold_int(h, caps.count);
        const uint32_t n = caps.count < FEMU_FN_MAX_PATTERN_CAPTURES ? caps.count : FEMU_FN_MAX_PATTERN_CAPTURES;
        for (uint32_t i = 0; i < n; i++) {
          h = fold_chars(h, caps.items[i].name, sizeof(caps.items[i].name));
          h = fold_bytes(h, caps.items[i].value_ptr, caps.items[i].value_ptr != NULL ? caps.items[i].value_len : 0U);
        }
      }
    }
    free(pat);
    free(raw_c);
    free(doc_c);
  } else if (which == 1U) {
    char *content = obs_dup_cstr(in);
    for (int validate = 0; validate < 2; validate++) {
      femu_fn_env_t env;
      femu_fn_env_init(&env);
      h = fold_int(h, femu_fn_dotenv_parse(content, in.len, validate == 1, false, &env, err, sizeof(err)));
      h = fold_chars(h, err, sizeof(err));
      h = fold_int(h, (long long)env.count);
      for (size_t i = 0; i < env.count; i++) {
        h = fold_str(h, env.entries[i].key);
        h = fold_str(h, env.entries[i].value);
        h = fold_int(h, env.entries[i].is_secret);
      }
      femu_fn_env_destroy(&env);
    }
    free(content);
  } else if (which == 2U) {
    femu_slice_t expr, tz;
    obs_split(in.ptr, in.len, '\n', &expr, &tz);
    if (memchr(expr.ptr, 0, expr.len) == NULL && memchr(tz.ptr, 0, tz.len) == NULL) {
      char *expr_c = obs_dup_cstr(expr);
      char *tz_c = obs_dup_cstr(tz);
      femu_fn_schedule_t sched;
      memset(&sched, 0, sizeof(sched));
      const bool ok = femu_fn_schedule_parse(expr_c, tz.len > 0U ? tz_c : NULL, &sched, err, sizeof(err));
      h = fold_int(h, ok);
      h = fold_chars(h, err, sizeof(err));
      if (ok) {
        h = fold_schedule(h, &sched);
        static const int64_t anchors[] = {0LL, 1767225600000LL, 1143961200000LL, 4102444800000LL};
        for (size_t a = 0; a < sizeof(anchors) / sizeof(anchors[0]); a++) {
          int64_t next_ms = 0;
          const bool has_next = femu_fn_schedule_next_after(&sched, anchors[a], &next_ms);
          h = fold_int(h, has_next);
          if (has_next) h = fold_int(h, next_ms);
          int64_t runs[8];
          uint32_t run_count = 0U;
          bool truncated = false;
          const bool rok = femu_fn_schedule_runs_between(&sched, anchors[a], anchors[a] + 86400000LL * 3, 8U, runs,
                                                         &run_count, &truncated);
          h = fold_int(h, rok);
          if (rok) {
            h = fold_int(h, run_count);
            h = fold_int(h, truncated);
            const uint32_t n = run_count < 8U ? run_count : 8U;
            for (uint32_t i = 0; i < n; i++) h = fold_int(h, runs[i]);
          }
        }
      }
      free(expr_c);
      free(tz_c);
    } else {
      h = fold_int(h, -3);
    }
  } else {
    char *manifest = obs_dup_cstr(in);
    femu_fn_registry_t reg;
    femu_fn_registry_init(&reg);
    h = fold_int(h, femu_fn_registry_load_manifest_json(&reg, manifest, in.len, "demo-project.appspot.com",
                                                        1767225600000LL, err, sizeof(err)));
    h = fold_chars(h, err, sizeof(err));
    h = fold_int(h, reg.count);
    for (uint32_t i = 0; i < reg.count && i < reg.cap; i++) h = fold_def(h, &reg.defs[i]);
    h = fold_found(h, femu_fn_registry_find(&reg, "f"));
    h = fold_found(h, femu_fn_registry_find_http(&reg, "us-central1", "f"));
    femu_fn_registry_destroy(&reg);
    free(manifest);
  }
  return h;
}
#endif

#if defined(TF_HARNESS_WS)
#include "femu_ws.h"
/* The accept key, then for each frame in the order the harness walks them: the decode status (and
 * close code for a violation), fin, opcode, consumed length and unmasked payload, the server header
 * encoded for it, and the assembler's status and message (kind, payload, close code) and buffered
 * length. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  if (size < 1U) return h;
  static const size_t limits[4] = {0U, 3U, 125U, 70000U};
  size_t max = limits[data[0] % 4U];
  size_t len = size - 1U;
  uint8_t *buf = malloc(len > 0U ? len : 1U);
  if (buf == NULL) abort();
  if (len > 0U) memcpy(buf, data + 1, len);
  char accept[FEMU_WS_ACCEPT_KEY_CHARS + 1U];
  memset(accept, 0, sizeof(accept));
  h = fold_int(h, femu_ws_accept_key(femu_slice_from_bytes(buf, len), accept));
  h = fold_chars(h, accept, sizeof(accept));
  femu_ws_assembler_t a;
  femu_ws_assembler_init(&a, max);
  size_t off = 0U;
  while (off < len) {
    femu_ws_frame_t f;
    memset(&f, 0, sizeof(f));
    femu_ws_status_t st = femu_ws_decode_frame(buf + off, len - off, (uint64_t)max, &f);
    h = fold_int(h, st);
    if (st == FEMU_WS_NEED_MORE) break;
    if (st != FEMU_WS_OK) {
      h = fold_int(h, femu_ws_close_code_for(st));
      break;
    }
    h = fold_int(h, f.fin);
    h = fold_int(h, f.opcode);
    h = fold_int(h, (long long)f.consumed);
    h = fold_slice(h, f.payload);
    uint8_t hdr[FEMU_WS_MAX_SERVER_HEADER];
    size_t hn = femu_ws_encode_header(hdr, sizeof(hdr), f.opcode, (uint64_t)f.payload.len);
    h = fold_bytes(h, hdr, hn <= sizeof(hdr) ? hn : sizeof(hdr));
    off += f.consumed;
    femu_ws_message_t m;
    memset(&m, 0, sizeof(m));
    st = femu_ws_assembler_push(&a, f.fin, f.opcode, f.payload, &m);
    h = fold_int(h, st);
    if (st != FEMU_WS_OK) break;
    h = fold_int(h, m.kind);
    if (m.kind != FEMU_WS_MSG_NONE) h = fold_slice(h, m.payload);
    h = fold_int(h, m.has_close_code);
    if (m.has_close_code) h = fold_int(h, m.close_code);
    h = fold_int(h, a.open);
    h = fold_int(h, (long long)a.len);
  }
  femu_ws_assembler_destroy(&a);
  free(buf);
  return h;
}
#endif

#if defined(TF_HARNESS_PUBSUB)
#include "femu_ps_filter.h"
#include "femu_ps_label.h"
#include "femu_ps_message.h"
#include "femu_ps_name.h"

/* The harness's ps_split, repeated here. */
static size_t obs_ps_split(const uint8_t *data, size_t size, femu_slice_t *parts, size_t max) {
  size_t n = 0U;
  size_t start = 0U;
  for (size_t i = 0U; i <= size && n < max; i++) {
    if (i == size || data[i] == 0xFFU) {
      parts[n++] = femu_slice_from_bytes(data + start, i - start);
      start = i + 1U;
    }
  }
  return n;
}

static uint64_t fold_ps_err(uint64_t h, const femu_ps_error_t *e) {
  h = fold_int(h, e->code);
  h = fold_bytes(h, e->message, e->message != NULL ? e->message_len : 0U);
  return fold_int(h, e->out_of_memory);
}

/* Per mode: 0 the filter parse result and error, the parsed filter (source, strings, every node)
 * and both match results; 1 for topic and subscription names the parse result and error, the
 * project, ID, sentinel flag and formatted name; 2 the attribute count after de-duplication and
 * the validation result and error; 3 the label validation result and error. */
static uint64_t observe(uint64_t h, const uint8_t *data, size_t size) {
  if (size < 1U) return h;
  uint8_t mode = data[0] % 4U;
  const uint8_t *in = data + 1;
  size_t len = size - 1U;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  h = fold_int(h, mode);
  if (mode == 0U) {
    femu_ps_filter_t *f = calloc(1U, sizeof(*f));
    if (f == NULL) abort();
    const bool ok = femu_ps_filter_parse(f, in, len, &err);
    h = fold_int(h, ok);
    h = fold_ps_err(h, &err);
    if (ok) {
      h = fold_int(h, f->source_len);
      h = fold_int(h, f->strings_len);
      h = fold_int(h, f->node_count);
      h = fold_int(h, f->root);
      h = fold_bytes(h, f->source, f->source_len <= sizeof(f->source) ? f->source_len : sizeof(f->source));
      h = fold_bytes(h, f->strings, f->strings_len <= sizeof(f->strings) ? f->strings_len : sizeof(f->strings));
      const uint16_t n = f->node_count <= FEMU_PS_FILTER_MAX_NODES ? f->node_count : FEMU_PS_FILTER_MAX_NODES;
      for (uint16_t i = 0U; i < n; i++) {
        const femu_ps_filter_node_t *node = &f->nodes[i];
        h = fold_int(h, node->kind);
        h = fold_int(h, node->a);
        h = fold_int(h, node->b);
        h = fold_int(h, node->c);
        h = fold_int(h, node->d);
      }
      static const char *const keys[] = {"a", "b.with.dot", "", "AND"};
      static const char *const values[] = {"blue", "", "blue-1", "a\"b\\c"};
      femu_ps_attr_t attrs[4];
      for (size_t i = 0U; i < 4U; i++) {
        attrs[i].key = femu_slice_from_bytes((const uint8_t *)keys[i], strlen(keys[i]));
        attrs[i].value = femu_slice_from_bytes((const uint8_t *)values[i], strlen(values[i]));
      }
      h = fold_int(h, femu_ps_filter_matches(f, attrs, 4U));
      h = fold_int(h, femu_ps_filter_matches(f, NULL, 0U));
    }
    free(f);
  } else if (mode == 1U) {
    femu_ps_name_t name;
    for (int kind = 0; kind < 2; kind++) {
      memset(&name, 0, sizeof(name));
      bool ok = kind == 0 ? femu_ps_topic_name_parse(femu_slice_from_bytes(in, len), &name, &err)
                          : femu_ps_subscription_name_parse(femu_slice_from_bytes(in, len), &name, &err);
      h = fold_int(h, ok);
      h = fold_ps_err(h, &err);
      if (ok) {
        h = fold_slice(h, name.project);
        h = fold_slice(h, name.id);
        h = fold_int(h, name.deleted_sentinel);
        char back[600];
        memset(back, 0, sizeof(back));
        size_t n = femu_ps_name_format(&name, kind == 0 ? "topics" : "subscriptions", back, sizeof(back));
        h = fold_int(h, (long long)n);
        h = fold_bytes(h, back, n < sizeof(back) ? n : sizeof(back));
      }
      femu_ps_error_reset(&err);
    }
  } else if (mode == 2U) {
    femu_slice_t parts[64];
    size_t n = obs_ps_split(in, len, parts, 64U);
    femu_ps_attr_t attrs[31];
    size_t count = 0U;
    for (size_t i = 1U; i + 1U < n && count < 31U; i += 2U) {
      bool dup = femu_ps_attr_find(attrs, count, parts[i]) != NULL;
      h = fold_int(h, dup);
      if (!dup) attrs[count++] = (femu_ps_attr_t){parts[i], parts[i + 1U]};
    }
    h = fold_int(h, (long long)count);
    femu_ps_message_t msg = {parts[0], attrs, count, n % 2U == 0U && n > 0U ? parts[n - 1U] : parts[0]};
    h = fold_int(h, femu_ps_message_validate(&msg, &err));
    h = fold_ps_err(h, &err);
  } else {
    femu_slice_t parts[2];
    size_t n = obs_ps_split(in, len, parts, 2U);
    femu_slice_t value = n == 2U ? parts[1] : femu_slice_from_bytes(in, 0U);
    h = fold_int(h, femu_ps_label_validate(parts[0], value, &err));
    h = fold_ps_err(h, &err);
  }
  femu_ps_error_reset(&err);
  return h;
}
#endif

void tf_target_observe(const uint8_t *data, size_t size) {
  /* As the harness's entry point: a valid pointer even for an empty input. */
  static const uint8_t empty[1] = {0U};
  uint64_t h = 0xcbf29ce484222325ULL;
  h = observe(h, size > 0U ? data : empty, size);
  tf_observe(&h, sizeof h);
}
