/*
 * AES with the ARMv8 Cryptographic Extension (AESE/AESMC, AESD/AESIMC) or,
 * on x86-64, AES-NI.
 * The same code is used by every mode in the benchmark, so that differences
 * between the modes are not caused by different AES implementations.
 */
#pragma once
#include "common.h"

typedef struct {
	uint8x16_t rk[15]; /* encryption round keys */
	uint8x16_t dk[15]; /* equivalent-inverse-cipher round keys */
	int nr;            /* 10, 12 or 14 */
} aes_key;

void aes_setkey(aes_key *k, const u8 *key, size_t key_len);

/*
 * One block is processed as FIRST, then ROUND for r = 0, ..., nr - 2, then
 * LAST. AESE/AESD add the round key before the substitution, AESENC/AESDEC
 * after it, so the round keys are used one step later on x86-64.
 */
#if defined(__aarch64__)
#define AES_ENC_FIRST(b, rk) (b)
#define AES_ENC_ROUND(b, rk, r) vaesmcq_u8(vaeseq_u8((b), (rk)[r]))
#define AES_ENC_LAST(b, rk, nr) \
	veorq_u8(vaeseq_u8((b), (rk)[(nr) - 1]), (rk)[nr])
#define AES_DEC_FIRST(b, dk) (b)
#define AES_DEC_ROUND(b, dk, r) vaesimcq_u8(vaesdq_u8((b), (dk)[r]))
#define AES_DEC_LAST(b, dk, nr) \
	veorq_u8(vaesdq_u8((b), (dk)[(nr) - 1]), (dk)[nr])
#else
#define AES_ENC_FIRST(b, rk) _mm_xor_si128((b), (rk)[0])
#define AES_ENC_ROUND(b, rk, r) _mm_aesenc_si128((b), (rk)[(r) + 1])
#define AES_ENC_LAST(b, rk, nr) _mm_aesenclast_si128((b), (rk)[nr])
#define AES_DEC_FIRST(b, dk) _mm_xor_si128((b), (dk)[0])
#define AES_DEC_ROUND(b, dk, r) _mm_aesdec_si128((b), (dk)[(r) + 1])
#define AES_DEC_LAST(b, dk, nr) _mm_aesdeclast_si128((b), (dk)[nr])
#endif

FORCEINLINE uint8x16_t aes_enc1(const aes_key *k, uint8x16_t b)
{
	const int nr = k->nr;
	int r;

	b = AES_ENC_FIRST(b, k->rk);
	for (r = 0; r < nr - 1; r++)
		b = AES_ENC_ROUND(b, k->rk, r);
	return AES_ENC_LAST(b, k->rk, nr);
}

FORCEINLINE uint8x16_t aes_dec1(const aes_key *k, uint8x16_t b)
{
	const int nr = k->nr;
	int r;

	b = AES_DEC_FIRST(b, k->dk);
	for (r = 0; r < nr - 1; r++)
		b = AES_DEC_ROUND(b, k->dk, r);
	return AES_DEC_LAST(b, k->dk, nr);
}

/*
 * Counter-mode keystream XOR, 8 blocks in parallel.
 *
 * aes_ctr_be_xor: block i (i = 0, 1, ...) is E_K(S xor <i>_128), with <i>_128
 *                 the 128-bit big-endian encoding of i. Used by the proposed
 *                 mode.
 * aes_xctr_xor:   block i (i = 1, 2, ...) is E_K(S xor le64(i) || 0^64). This
 *                 is XCTR as used by HCTR2.
 */
void aes_ctr_be_xor(const aes_key *k, const u8 S[16], const u8 *in, u8 *out,
		    size_t len);
void aes_xctr_xor(const aes_key *k, const u8 S[16], const u8 *in, u8 *out,
		  size_t len);
