/*
 * Interface between the shared timing program (mode_bench.c) and the
 * adapters that expose one or more encryption modes to it.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

struct bench_mode {
    const char *id;         /* same id for all variants of one mode */
    const char *hash;       /* "hardware", "software" or "none" */
    int key_bits;           /* AES key size */
    size_t key_len;         /* master key length in bytes */
    size_t tweak_len;
    size_t ctx_size;
    /* message_len is only used by modes with length-dependent keys (TET). */
    void (*setkey)(void *ctx, const uint8_t *key, size_t message_len);
    void (*encrypt)(const void *ctx, uint8_t *dst, const uint8_t *src,
                    size_t len, const uint8_t *tweak);
    void (*decrypt)(const void *ctx, uint8_t *dst, const uint8_t *src,
                    size_t len, const uint8_t *tweak);
};

/* Provided by each adapter. */
extern const struct bench_mode bench_modes[];
extern const size_t bench_mode_count;

/* Runs the published test vectors through every variant and returns how many
 * vectors were checked. Exits with an error message if one fails. */
size_t bench_known_answer_tests(void);

_Noreturn void bench_fail(const char *what);
