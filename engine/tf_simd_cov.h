/*
 * SIMD coverage counter scanning and bucket LUT helpers for libtf_fuzzer.
 *
 * Kept as a standalone header so both engine/tf_fuzzer.c and PulseEquiv
 * LLVM-IR equivalence checks compile the exact same implementation.
 */
#ifndef TF_SIMD_COV_H
#define TF_SIMD_COV_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if !defined(TF_SCALAR_COV) && defined(__aarch64__)
#include <arm_neon.h>
#define TF_SIMD_NEON 1
#elif !defined(TF_SCALAR_COV) && defined(__AVX2__)
#include <immintrin.h>
#define TF_SIMD_AVX2 1
#endif

#ifdef TF_SIMD_AVX2
static inline __m256i tf_avx2_loadu(const uint8_t *p) {
  __m256i v;
  memcpy(&v, p, sizeof v);
  return v;
}

static inline void tf_avx2_storeu(uint8_t *p, __m256i v) { memcpy(p, &v, sizeof v); }
#endif

static inline uint8_t tf_cov_bucket_bit(uint8_t count) {
#ifdef TF_BUCKET_SPEC
  if (count == 0u) return 0u;
  if (count == 1u) return 1u;
  if (count == 2u) return 2u;
  if (count == 3u) return 4u;
  if (count < 8u) return 8u;
  if (count < 16u) return 16u;
  if (count < 32u) return 32u;
  if (count < 128u) return 64u;
  return 128u;
#else
  static const uint8_t lut[256] = {
      0,   1,   2,   4,   8,   8,   8,   8,   16,  16,  16,  16,  16,  16,  16,  16,
      32,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,  32,
      64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,
      64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,
      64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,
      64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,
      64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,
      64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,  64,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128,
      128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128};
  return lut[count];
#endif
}

static inline uint32_t tf_cov_has_nonzero_64(const uint8_t *c) {
#ifdef TF_SIMD_NEON
  uint8x16_t acc = vorrq_u8(vorrq_u8(vld1q_u8(c), vld1q_u8(c + 16u)),
                            vorrq_u8(vld1q_u8(c + 32u), vld1q_u8(c + 48u)));
  return vmaxvq_u8(acc) != 0u ? 1u : 0u;
#elif defined(TF_SIMD_AVX2)
  __m256i acc = _mm256_or_si256(tf_avx2_loadu(c), tf_avx2_loadu(c + 32u));
  return !_mm256_testz_si256(acc, acc) ? 1u : 0u;
#else
  uint8_t acc = 0u;
  for (size_t k = 0; k < 64u; ++k) acc |= c[k];
  return acc != 0u ? 1u : 0u;
#endif
}

/* Returns a 4-bit mask where bit g (0..3) is 1 iff c[64*g .. 64*g+63] contains a non-zero byte. */
static inline uint32_t tf_cov_nonzero_mask_256(const uint8_t *c) {
#ifdef TF_SIMD_NEON
  uint8x16_t a0 = vorrq_u8(vorrq_u8(vld1q_u8(c), vld1q_u8(c + 16u)),
                           vorrq_u8(vld1q_u8(c + 32u), vld1q_u8(c + 48u)));
  uint8x16_t a1 = vorrq_u8(vorrq_u8(vld1q_u8(c + 64u), vld1q_u8(c + 80u)),
                           vorrq_u8(vld1q_u8(c + 96u), vld1q_u8(c + 112u)));
  uint8x16_t a2 = vorrq_u8(vorrq_u8(vld1q_u8(c + 128u), vld1q_u8(c + 144u)),
                           vorrq_u8(vld1q_u8(c + 160u), vld1q_u8(c + 176u)));
  uint8x16_t a3 = vorrq_u8(vorrq_u8(vld1q_u8(c + 192u), vld1q_u8(c + 208u)),
                           vorrq_u8(vld1q_u8(c + 224u), vld1q_u8(c + 240u)));
  uint8x16_t acc = vorrq_u8(vorrq_u8(a0, a1), vorrq_u8(a2, a3));
  if (__builtin_expect(vmaxvq_u8(acc) == 0u, 1)) return 0u;
  uint32_t m = 0u;
  if (vmaxvq_u8(a0) != 0u) m |= 1u;
  if (vmaxvq_u8(a1) != 0u) m |= 2u;
  if (vmaxvq_u8(a2) != 0u) m |= 4u;
  if (vmaxvq_u8(a3) != 0u) m |= 8u;
  return m;
#elif defined(TF_SIMD_AVX2)
  __m256i a0 = _mm256_or_si256(tf_avx2_loadu(c), tf_avx2_loadu(c + 32u));
  __m256i a1 = _mm256_or_si256(tf_avx2_loadu(c + 64u), tf_avx2_loadu(c + 96u));
  __m256i a2 = _mm256_or_si256(tf_avx2_loadu(c + 128u), tf_avx2_loadu(c + 160u));
  __m256i a3 = _mm256_or_si256(tf_avx2_loadu(c + 192u), tf_avx2_loadu(c + 224u));
  __m256i acc = _mm256_or_si256(_mm256_or_si256(a0, a1), _mm256_or_si256(a2, a3));
  if (__builtin_expect(_mm256_testz_si256(acc, acc), 1)) return 0u;
  uint32_t m = 0u;
  if (!_mm256_testz_si256(a0, a0)) m |= 1u;
  if (!_mm256_testz_si256(a1, a1)) m |= 2u;
  if (!_mm256_testz_si256(a2, a2)) m |= 4u;
  if (!_mm256_testz_si256(a3, a3)) m |= 8u;
  return m;
#else
  uint32_t m = 0u;
  for (size_t g = 0; g < 4u; ++g) {
    uint8_t acc = 0u;
    for (size_t k = 0; k < 64u; ++k) acc |= c[g * 64u + k];
    if (acc != 0u) m |= (1u << g);
  }
  return m;
#endif
}

static inline void tf_cov_clear_block64(uint8_t *c) {
#ifdef TF_SIMD_NEON
  const uint8x16_t z16 = vdupq_n_u8(0);
  vst1q_u8(c, z16);
  vst1q_u8(c + 16u, z16);
  vst1q_u8(c + 32u, z16);
  vst1q_u8(c + 48u, z16);
#elif defined(TF_SIMD_AVX2)
  const __m256i z32 = _mm256_setzero_si256();
  tf_avx2_storeu(c, z32);
  tf_avx2_storeu(c + 32u, z32);
#else
  for (size_t k = 0; k < 64u; ++k) c[k] = 0u;
#endif
}

#endif /* TF_SIMD_COV_H */
