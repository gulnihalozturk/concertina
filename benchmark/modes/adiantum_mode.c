/* Adapter for Adiantum (XChaCha12, AES-256) from google/adiantum, built on
 * the patched checkout. Both variants use the vector XChaCha code. The
 * "hardware" hash is NH with AVX2 or NEON; upstream has no vector code for
 * Poly1305 on x86-64 and AArch64, so that part is the same C code in both
 * variants. */
#include "hbsh.c"

#include "upstream.h"

#if defined(__x86_64__) && !defined(__AVX2__)
#error "Build with AVX2 so that XChaCha and NH use their AVX2 code."
#endif

static void setkey_adiantum(void *ctx, const u8 *key, size_t message_len)
{
    (void)message_len;
    hbsh_setkey(ctx, key, 12, HBSH_HASH_ADIANTUM);
}

#define CRYPT(name, direction, hash_simd)                                     \
    static void name(const void *ctx, u8 *dst, const u8 *src, size_t len,     \
                     const u8 *tweak)                                         \
    {                                                                         \
        __hbsh_crypt(ctx, dst, src, len, tweak, ADIANTUM_DEFAULT_TWEAK_LEN,   \
                     direction, true, hash_simd);                             \
    }

CRYPT(enc_hw, ENCRYPT, true)
CRYPT(dec_hw, DECRYPT, true)
CRYPT(enc_sw, ENCRYPT, false)
CRYPT(dec_sw, DECRYPT, false)

size_t bench_known_answer_tests(void)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(adiantum_xchacha12_aes256_tv); i++)
        test_hbsh_testvec(&adiantum_xchacha12_aes256_tv[i], 12,
                          HBSH_HASH_ADIANTUM);
    return ARRAY_SIZE(adiantum_xchacha12_aes256_tv);
}

const struct bench_mode bench_modes[] = {
    { "adiantum", "hardware", 256, 32, 32, sizeof(struct hbsh_ctx),
      setkey_adiantum, enc_hw, dec_hw },
    { "adiantum", "software", 256, 32, 32, sizeof(struct hbsh_ctx),
      setkey_adiantum, enc_sw, dec_sw },
};
const size_t bench_mode_count = ARRAY_SIZE(bench_modes);
