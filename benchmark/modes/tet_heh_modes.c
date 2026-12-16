/* Adapter for TET and HEH from odysseia06/tet-heh, built on the patched
 * checkout. The sources are included to reach their static functions. */
#include "tet.c"
#include "heh.c"

#include "upstream.h"

#define VARIANT(bits, name, hash_simd)                                        \
    static void tet_setkey_##bits##_##name(void *ctx, const u8 *key,          \
                                           size_t message_len)                \
    {                                                                         \
        tet_setkey(ctx, key, (bits) / 8, message_len, true, hash_simd);       \
    }                                                                         \
    static void heh_setkey_##bits##_##name(void *ctx, const u8 *key,          \
                                           size_t message_len)                \
    {                                                                         \
        (void)message_len;                                                    \
        heh_setkey(ctx, key, (bits) / 8, hash_simd);                          \
    }
#define CRYPT(suffix, encrypt, hash_simd)                                     \
    static void tet_##suffix(const void *ctx, u8 *dst, const u8 *src,         \
                             size_t len, const u8 *tweak)                     \
    {                                                                         \
        tet_crypt(ctx, dst, src, len, tweak, TET_DEFAULT_TWEAK_LEN, encrypt,  \
                  true, hash_simd);                                           \
    }                                                                         \
    static void heh_##suffix(const void *ctx, u8 *dst, const u8 *src,         \
                             size_t len, const u8 *tweak)                     \
    {                                                                         \
        heh_crypt(ctx, dst, src, len, tweak, encrypt, true, hash_simd);       \
    }

VARIANT(128, hw, true)
VARIANT(128, sw, false)
VARIANT(256, hw, true)
VARIANT(256, sw, false)
CRYPT(enc_hw, true, true)
CRYPT(dec_hw, false, true)
CRYPT(enc_sw, true, false)
CRYPT(dec_sw, false, false)

size_t bench_known_answer_tests(void)
{
    test_tet_testvecs(tet_aes128_tv, tet_aes128_tv_count, AES_KEYSIZE_128);
    test_tet_testvecs(tet_aes192_tv, tet_aes192_tv_count, AES_KEYSIZE_192);
    test_tet_testvecs(tet_aes256_tv, tet_aes256_tv_count, AES_KEYSIZE_256);
    test_heh_testvecs(heh_aes128_tv, heh_aes128_tv_count, AES_KEYSIZE_128,
                      false);
    test_heh_testvecs(heh_aes192_tv, heh_aes192_tv_count, AES_KEYSIZE_192,
                      false);
    test_heh_testvecs(heh_aes256_tv, heh_aes256_tv_count, AES_KEYSIZE_256,
                      false);
    return tet_aes128_tv_count + tet_aes192_tv_count + tet_aes256_tv_count +
           heh_aes128_tv_count + heh_aes192_tv_count + heh_aes256_tv_count;
}

const struct bench_mode bench_modes[] = {
    { "tet", "hardware", 128, 32, 16, sizeof(struct tet_ctx),
      tet_setkey_128_hw, tet_enc_hw, tet_dec_hw },
    { "tet", "software", 128, 32, 16, sizeof(struct tet_ctx),
      tet_setkey_128_sw, tet_enc_sw, tet_dec_sw },
    { "heh", "hardware", 128, 16, 16, sizeof(struct heh_ctx),
      heh_setkey_128_hw, heh_enc_hw, heh_dec_hw },
    { "heh", "software", 128, 16, 16, sizeof(struct heh_ctx),
      heh_setkey_128_sw, heh_enc_sw, heh_dec_sw },
    { "tet", "hardware", 256, 64, 16, sizeof(struct tet_ctx),
      tet_setkey_256_hw, tet_enc_hw, tet_dec_hw },
    { "tet", "software", 256, 64, 16, sizeof(struct tet_ctx),
      tet_setkey_256_sw, tet_enc_sw, tet_dec_sw },
    { "heh", "hardware", 256, 32, 16, sizeof(struct heh_ctx),
      heh_setkey_256_hw, heh_enc_hw, heh_dec_hw },
    { "heh", "software", 256, 32, 16, sizeof(struct heh_ctx),
      heh_setkey_256_sw, heh_enc_sw, heh_dec_sw },
};
const size_t bench_mode_count = ARRAY_SIZE(bench_modes);
