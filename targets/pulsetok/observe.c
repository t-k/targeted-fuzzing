/*
 * Output adapter for pulsetok's vocabulary fuzz target (test/fuzz_vocab.c). That harness only
 * checks that a saved image loads again; this adapter reports what the calls produce: the load
 * statuses, the saved image, and the tokens of two texts encoded with the loaded vocabulary (the
 * input itself, at most 4096 bytes, and a fixed mixed-script sample). Encoding goes beyond the
 * harness's calls on purpose: the instrumented pre-tokenizer, normalizer, BPE and Unigram code is
 * otherwise reached only through loading.
 */
#include "tf_harness.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pulsetok.h"

static uint64_t fnv1a(uint64_t h, const void *data, size_t n) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ULL;
  return h;
}

static uint64_t fold_status(uint64_t h, ptok_status_t s) {
  const int32_t v = (int32_t)s;
  return fnv1a(h, &v, sizeof v);
}

static const uint8_t k_sample[] = "Hello, world! 123 4567 don't  \tтекст 日本語のテキスト 🙂 <|endoftext|>\n";

static uint64_t fold_encode(uint64_t h, const ptok_vocab_t *vocab, const uint8_t *text, size_t len) {
  if (len > 4096U) len = 4096U;
  const size_t cap = 2U * len + 16U;
  uint32_t *tokens = malloc(cap * sizeof *tokens);
  if (!tokens) abort();
  size_t n = 0U;
  const ptok_status_t s = ptok_encode_ordinary(vocab, text, len, tokens, cap, &n);
  h = fold_status(h, s);
  if (s == PTOK_OK) {
    h = fnv1a(h, &n, sizeof n);
    h = fnv1a(h, tokens, n * sizeof *tokens);
  }
  free(tokens);
  return h;
}

void tf_target_observe(const uint8_t *data, size_t size) {
  uint64_t h = 0xcbf29ce484222325ULL;
  ptok_vocab_t *vocab = NULL;
  ptok_status_t s = ptok_vocab_load_hf_json_mem(data, size, &vocab);
  h = fold_status(h, s);
  if (s == PTOK_OK) {
    uint8_t *image = NULL;
    size_t image_size = 0U;
    s = ptok_vocab_save_image_mem(vocab, &image, &image_size);
    h = fold_status(h, s);
    if (s == PTOK_OK) {
      h = fnv1a(h, &image_size, sizeof image_size);
      h = fnv1a(h, image, image_size);
      ptok_vocab_t *reopened = NULL;
      h = fold_status(h, ptok_vocab_from_image_borrowed(image, image_size, true, &reopened));
      ptok_vocab_free(reopened);
      free(image);
    }
    h = fold_encode(h, vocab, data, size);
    h = fold_encode(h, vocab, k_sample, sizeof k_sample - 1U);
    ptok_vocab_free(vocab);
  }
  /* The raw input as an image, in aligned storage as the harness does. */
  uint8_t *copy = malloc(size == 0U ? 1U : size);
  if (!copy) abort();
  if (size != 0U) memcpy(copy, data, size);
  vocab = NULL;
  s = ptok_vocab_from_image_borrowed(copy, size, true, &vocab);
  h = fold_status(h, s);
  if (s == PTOK_OK) {
    h = fold_encode(h, vocab, k_sample, sizeof k_sample - 1U);
    ptok_vocab_free(vocab);
  }
  free(copy);
  tf_observe(&h, sizeof h);
}
