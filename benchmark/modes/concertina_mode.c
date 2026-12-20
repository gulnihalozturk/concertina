/* Adapter for this repository's Concertina code, used unchanged. On AArch64
 * both hashes have a hardware backend. On x86-64 they do not, so each one
 * gives a single variant per key size. */
#include "kat_generated.h"
#include "keccak.h"
#include "mode_bench.h"
#include "scheme.h"

#define HARDWARE_HASH 0
#define PORTABLE_HASH 1

#define CONCERTINA_SETKEY(name, hash, portable, bits)                         \
    static void setkey_##name##_##bits(void *ctx, const uint8_t *key,         \
                                       size_t message_len)                    \
    {                                                                         \
        (void)message_len;                                                    \
        scheme_setkey(ctx, key, (bits) / 8, hash, portable);                  \
    }

#ifdef __aarch64__
CONCERTINA_SETKEY(sha3_hw, SCHEME_HMAC_SHA3_256, HARDWARE_HASH, 128)
CONCERTINA_SETKEY(sha3_hw, SCHEME_HMAC_SHA3_256, HARDWARE_HASH, 256)
CONCERTINA_SETKEY(sha256_hw, SCHEME_HMAC_SHA256, HARDWARE_HASH, 128)
CONCERTINA_SETKEY(sha256_hw, SCHEME_HMAC_SHA256, HARDWARE_HASH, 256)
#endif
CONCERTINA_SETKEY(sha3_sw, SCHEME_HMAC_SHA3_256, PORTABLE_HASH, 128)
CONCERTINA_SETKEY(sha3_sw, SCHEME_HMAC_SHA3_256, PORTABLE_HASH, 256)
CONCERTINA_SETKEY(sha256_sw, SCHEME_HMAC_SHA256, PORTABLE_HASH, 128)
CONCERTINA_SETKEY(sha256_sw, SCHEME_HMAC_SHA256, PORTABLE_HASH, 256)

static void encrypt(const void *ctx, uint8_t *dst, const uint8_t *src,
                    size_t len, const uint8_t *tweak)
{
    scheme_encrypt(ctx, dst, src, len, tweak);
}

static void decrypt(const void *ctx, uint8_t *dst, const uint8_t *src,
                    size_t len, const uint8_t *tweak)
{
    scheme_decrypt(ctx, dst, src, len, tweak);
}

static void check_vectors(int portable)
{
    static uint8_t out[1024];
    static scheme_ctx ctx;
    size_t i;

    for (i = 0; i < KAT_SCHEME_COUNT; ++i) {
        const struct kat_scheme *v = &kat_scheme[i];

        if (v->len > sizeof(out)) {
            bench_fail("unexpected Concertina test vector");
        }
        scheme_setkey(&ctx, v->key, v->key_len, v->hash, portable);
        scheme_encrypt(&ctx, out, v->pt, v->len, v->tweak);
        if (memcmp(out, v->ct, v->len) != 0) {
            bench_fail("Concertina encryption test vector failed");
        }
        scheme_decrypt(&ctx, out, v->ct, v->len, v->tweak);
        if (memcmp(out, v->pt, v->len) != 0) {
            bench_fail("Concertina decryption test vector failed");
        }
    }
}

size_t bench_known_answer_tests(void)
{
#ifdef __aarch64__
    if (!keccak_have_ce || !sha256_have_ce) {
        bench_fail("Concertina was built without its hardware hashes");
    }
    check_vectors(HARDWARE_HASH);
#endif
    check_vectors(PORTABLE_HASH);
    return KAT_SCHEME_COUNT;
}

#define CONCERTINA_MODE(name, kind, label, bits)                              \
    { "concertina-" #name, label, bits, (bits) / 8, SCHEME_TWEAK_LEN,         \
      sizeof(scheme_ctx), setkey_##name##_##kind##_##bits, encrypt, decrypt }

const struct bench_mode bench_modes[] = {
#ifdef __aarch64__
    CONCERTINA_MODE(sha3, hw, "hardware", 128),
    CONCERTINA_MODE(sha256, hw, "hardware", 128),
    CONCERTINA_MODE(sha3, hw, "hardware", 256),
    CONCERTINA_MODE(sha256, hw, "hardware", 256),
#endif
    CONCERTINA_MODE(sha3, sw, "software", 128),
    CONCERTINA_MODE(sha256, sw, "software", 128),
    CONCERTINA_MODE(sha3, sw, "software", 256),
    CONCERTINA_MODE(sha256, sw, "software", 256),
};
const size_t bench_mode_count = sizeof(bench_modes) / sizeof(bench_modes[0]);
