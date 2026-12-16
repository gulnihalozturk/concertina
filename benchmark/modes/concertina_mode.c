/* Adapter for this repository's Concertina code, used unchanged. Neither
 * hash has a hardware backend on x86-64, so each one gives a single variant
 * per key size. */
#include "kat_generated.h"
#include "mode_bench.h"
#include "scheme.h"

#define PORTABLE_HASH 1

#define CONCERTINA_SETKEY(name, hash, bits)                                   \
    static void setkey_##name##_##bits(void *ctx, const uint8_t *key,         \
                                       size_t message_len)                    \
    {                                                                         \
        (void)message_len;                                                    \
        scheme_setkey(ctx, key, (bits) / 8, hash, PORTABLE_HASH);             \
    }

CONCERTINA_SETKEY(sha3, SCHEME_HMAC_SHA3_256, 128)
CONCERTINA_SETKEY(sha3, SCHEME_HMAC_SHA3_256, 256)
CONCERTINA_SETKEY(sha256, SCHEME_HMAC_SHA256, 128)
CONCERTINA_SETKEY(sha256, SCHEME_HMAC_SHA256, 256)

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

size_t bench_known_answer_tests(void)
{
    static uint8_t out[1024];
    static scheme_ctx ctx;
    size_t i;

    for (i = 0; i < KAT_SCHEME_COUNT; ++i) {
        const struct kat_scheme *v = &kat_scheme[i];

        if (v->len > sizeof(out)) {
            bench_fail("unexpected Concertina test vector");
        }
        scheme_setkey(&ctx, v->key, v->key_len, v->hash, PORTABLE_HASH);
        scheme_encrypt(&ctx, out, v->pt, v->len, v->tweak);
        if (memcmp(out, v->ct, v->len) != 0) {
            bench_fail("Concertina encryption test vector failed");
        }
        scheme_decrypt(&ctx, out, v->ct, v->len, v->tweak);
        if (memcmp(out, v->pt, v->len) != 0) {
            bench_fail("Concertina decryption test vector failed");
        }
    }
    return KAT_SCHEME_COUNT;
}

#define CONCERTINA_MODE(name, bits)                                           \
    { "concertina-" #name, "software", bits, (bits) / 8, SCHEME_TWEAK_LEN,    \
      sizeof(scheme_ctx), setkey_##name##_##bits, encrypt, decrypt }

const struct bench_mode bench_modes[] = {
    CONCERTINA_MODE(sha3, 128),
    CONCERTINA_MODE(sha256, 128),
    CONCERTINA_MODE(sha3, 256),
    CONCERTINA_MODE(sha256, 256),
};
const size_t bench_mode_count = sizeof(bench_modes) / sizeof(bench_modes[0]);
