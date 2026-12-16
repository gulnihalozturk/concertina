/* Adapter for HCTR2 and AES-XTS from google/hctr2, built on the patched
 * checkout. The sources are included to reach their static functions. */
#include "hctr2.c"
#include "xts.c"

#include "upstream.h"

#define HCTR2_VARIANT(bits, name, hash_simd)                                  \
    static void hctr2_setkey_##bits##_##name(void *ctx, const u8 *key,        \
                                             size_t message_len)              \
    {                                                                         \
        (void)message_len;                                                    \
        hctr2_setkey(ctx, key, (bits) / 8, true, hash_simd);                  \
    }
#define HCTR2_CRYPT(name, encrypt, hash_simd)                                 \
    static void name(const void *ctx, u8 *dst, const u8 *src, size_t len,     \
                     const u8 *tweak)                                         \
    {                                                                         \
        hctr2_crypt(ctx, dst, src, len, tweak, HCTR2_DEFAULT_TWEAK_LEN,       \
                    encrypt, true, hash_simd);                                \
    }

HCTR2_VARIANT(128, hw, true)
HCTR2_VARIANT(128, sw, false)
HCTR2_VARIANT(256, hw, true)
HCTR2_VARIANT(256, sw, false)
HCTR2_CRYPT(hctr2_enc_hw, true, true)
HCTR2_CRYPT(hctr2_dec_hw, false, true)
HCTR2_CRYPT(hctr2_enc_sw, true, false)
HCTR2_CRYPT(hctr2_dec_sw, false, false)

static void xts_setkey_128(void *ctx, const u8 *key, size_t message_len)
{
    (void)message_len;
    xts_setkey(ctx, key, AES_KEYSIZE_128);
}

static void xts_setkey_256(void *ctx, const u8 *key, size_t message_len)
{
    (void)message_len;
    xts_setkey(ctx, key, AES_KEYSIZE_256);
}

static void xts_enc(const void *ctx, u8 *dst, const u8 *src, size_t len,
                    const u8 *tweak)
{
    xts_encrypt_simd(ctx, dst, src, len, (u8 *)tweak);
}

static void xts_dec(const void *ctx, u8 *dst, const u8 *src, size_t len,
                    const u8 *tweak)
{
    xts_decrypt_simd(ctx, dst, src, len, (u8 *)tweak);
}

/* google/hctr2 has no XTS vectors. These are the first 96 bytes of vectors 4
 * and 10 of IEEE 1619-2007; the plaintext is 00 01 02 ... */
static const u8 xts_key_128[32] = {
    0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45, 0x23, 0x53, 0x60, 0x28,
    0x74, 0x71, 0x35, 0x26, 0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
    0x23, 0x84, 0x62, 0x64, 0x33, 0x83, 0x27, 0x95,
};
static const u8 xts_key_256[64] = {
    0x27, 0x18, 0x28, 0x18, 0x28, 0x45, 0x90, 0x45, 0x23, 0x53, 0x60, 0x28,
    0x74, 0x71, 0x35, 0x26, 0x62, 0x49, 0x77, 0x57, 0x24, 0x70, 0x93, 0x69,
    0x99, 0x59, 0x57, 0x49, 0x66, 0x96, 0x76, 0x27, 0x31, 0x41, 0x59, 0x26,
    0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83, 0x27, 0x95,
    0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05, 0x82, 0x09,
    0x74, 0x94, 0x45, 0x92,
};
static const char xts_ct_128[] =
    "27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c"
    "c78cf7f5e543445f8333d8fa7f56000005279fa5d8b5e4ad40e736ddb4d35412"
    "328063fd2aab53e5ea1e0a9f332500a5df9487d07a5c92cc512c8866c7e860ce";
static const char xts_ct_256[] =
    "1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b"
    "5d31e276f8fe4a8d66b317f9ac683f44680a86ac35adfc3345befecb4bb188fd"
    "5776926c49a3095eb108fd1098baec70aaa66999a72a82f27d848b21d4a741b0";

static void check_xts(const u8 *key, size_t key_len, u8 sector,
                      const char *expected)
{
    struct aes_xts_ctx ctx;
    u8 iv[XTS_BLOCK_SIZE] = { sector };
    u8 plain[96], out[96];
    char hex[2 * sizeof(out) + 1];
    size_t i;

    for (i = 0; i < sizeof(plain); i++)
        plain[i] = (u8)i;
    xts_setkey(&ctx, key, key_len);
    xts_encrypt_simd(&ctx, out, plain, sizeof(out), iv);
    for (i = 0; i < sizeof(out); i++)
        sprintf(&hex[2 * i], "%02x", out[i]);
    ASSERT(!strcmp(hex, expected));
    xts_decrypt_simd(&ctx, out, out, sizeof(out), iv);
    ASSERT(!memcmp(out, plain, sizeof(out)));
}

size_t bench_known_answer_tests(void)
{
    test_hctr2_testvecs();
    check_xts(xts_key_128, AES_KEYSIZE_128, 0x00, xts_ct_128);
    check_xts(xts_key_256, AES_KEYSIZE_256, 0xff, xts_ct_256);
    return hctr2_aes128_tv_count + hctr2_aes192_tv_count +
           hctr2_aes256_tv_count + 2;
}

const struct bench_mode bench_modes[] = {
    { "hctr2", "hardware", 128, 16, 16, sizeof(struct hctr2_ctx),
      hctr2_setkey_128_hw, hctr2_enc_hw, hctr2_dec_hw },
    { "hctr2", "software", 128, 16, 16, sizeof(struct hctr2_ctx),
      hctr2_setkey_128_sw, hctr2_enc_sw, hctr2_dec_sw },
    { "hctr2", "hardware", 256, 32, 16, sizeof(struct hctr2_ctx),
      hctr2_setkey_256_hw, hctr2_enc_hw, hctr2_dec_hw },
    { "hctr2", "software", 256, 32, 16, sizeof(struct hctr2_ctx),
      hctr2_setkey_256_sw, hctr2_enc_sw, hctr2_dec_sw },
    { "xts", "none", 128, 32, 16, sizeof(struct aes_xts_ctx),
      xts_setkey_128, xts_enc, xts_dec },
    { "xts", "none", 256, 64, 16, sizeof(struct aes_xts_ctx),
      xts_setkey_256, xts_enc, xts_dec },
};
const size_t bench_mode_count = ARRAY_SIZE(bench_modes);
