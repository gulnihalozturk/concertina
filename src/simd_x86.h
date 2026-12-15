/*
 * x86-64 counterpart of the few NEON operations used by this benchmark.
 *
 * Only plain 128-bit moves, XORs and lane accesses are mapped here, each to
 * at most a few SSE instructions. The AES rounds and the carry-less
 * multiplications differ in shape between the two architectures and are
 * written separately in aes.h and polyval.c.
 *
 * Requires AES-NI, PCLMULQDQ and SSE4.1.
 */
#pragma once

#include <immintrin.h>
#include <stdint.h>

typedef __m128i uint8x16_t;
typedef __m128i uint64x2_t;
typedef uint64_t uint64x1_t;

#define SIMD_X86_INLINE static inline __attribute__((always_inline))

SIMD_X86_INLINE __m128i vld1q_u8(const uint8_t *p)
{
	return _mm_loadu_si128((const __m128i *)p);
}

SIMD_X86_INLINE void vst1q_u8(uint8_t *p, __m128i v)
{
	_mm_storeu_si128((__m128i *)p, v);
}

SIMD_X86_INLINE __m128i veorq_u8(__m128i a, __m128i b) { return _mm_xor_si128(a, b); }
SIMD_X86_INLINE __m128i veorq_u64(__m128i a, __m128i b) { return _mm_xor_si128(a, b); }
SIMD_X86_INLINE __m128i vdupq_n_u8(uint8_t x) { return _mm_set1_epi8((char)x); }
SIMD_X86_INLINE __m128i vdupq_n_u64(uint64_t x) { return _mm_set1_epi64x((long long)x); }
SIMD_X86_INLINE __m128i vreinterpretq_u8_u64(__m128i v) { return v; }
SIMD_X86_INLINE __m128i vreinterpretq_u64_u8(__m128i v) { return v; }
SIMD_X86_INLINE uint64x1_t vcreate_u64(uint64_t x) { return x; }

SIMD_X86_INLINE __m128i vcombine_u64(uint64x1_t lo, uint64x1_t hi)
{
	return _mm_set_epi64x((long long)hi, (long long)lo);
}

/* The lane and the shift must be compile-time constants, as on ARM. */
#define vgetq_lane_u64(v, lane) ((uint64_t)_mm_extract_epi64((v), (lane)))
#define vextq_u64(a, b, n) _mm_alignr_epi8((b), (a), 8 * (n))
