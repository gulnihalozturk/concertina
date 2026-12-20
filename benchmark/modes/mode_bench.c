/*
 * Timing program shared by every mode in the comparison. It is linked once
 * with each adapter, so all modes go through the same loops.
 *
 * Output is one comma-separated record per line:
 *   time,<mode>,<hash>,<key bits>,<operation>,<message bytes>,
 *        <ns per call>,<cycles per call>,<core clock in GHz>
 */
#include "mode_bench.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __APPLE__
#include <pthread.h>
/* CLOCK_MONOTONIC counts whole microseconds on macOS. */
#define BENCH_CLOCK CLOCK_MONOTONIC_RAW
#else
#define BENCH_CLOCK CLOCK_MONOTONIC
#endif

#define MAX_MESSAGE 65536U
#define SETKEY_TRIAL_NS 1000000U
/* A trial counts only if the clock before and after it differs by less. */
#define CLOCK_TOLERANCE 0.02
#define MAX_ATTEMPTS_PER_TRIAL 20

#define KEEP(pointer) __asm__ volatile("" : : "r"(pointer) : "memory")

_Noreturn void bench_fail(const char *what)
{
    fprintf(stderr, "mode_bench: %s\n", what);
    exit(1);
}

static uint64_t now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(BENCH_CLOCK, &ts) != 0) {
        bench_fail("clock_gettime failed");
    }
    return (uint64_t)ts.tv_sec * 1000000000U + (uint64_t)ts.tv_nsec;
}

static void *allocate(size_t size)
{
    void *memory = aligned_alloc(64U, (size + 63U) / 64U * 64U);

    if (memory == NULL) {
        bench_fail("out of memory");
    }
    memset(memory, 0, (size + 63U) / 64U * 64U);
    return memory;
}

/* xorshift64: fixed, non-secret test data */
static void fill(uint8_t *out, size_t len, uint64_t seed)
{
    size_t i;

    seed = seed * UINT64_C(0x9e3779b97f4a7c15) + 1U;
    for (i = 0; i < len; ++i) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out[i] = (uint8_t)(seed >> 32);
    }
}

/* Core clock from a chain of dependent additions, one cycle each. The addend
 * is a register because some CPUs fold immediate additions at rename. */
static double core_ghz(void)
{
    const uint64_t loops = 8000U; /* about 0.1 ms */
    double best = 0.0;
    int run;

    for (run = 0; run < 3; ++run) {
        uint64_t n = loops;
        uint64_t a = 0U;
        uint64_t one = 1U;
        uint64_t start = now_ns();
        uint64_t elapsed;

#if defined(__x86_64__)
        __asm__ volatile("1:\n\t"
                         ".rept 64\n\t"
                         "add %[one], %[a]\n\t"
                         ".endr\n\t"
                         "sub $1, %[n]\n\t"
                         "jnz 1b\n\t"
                         : [a] "+r"(a), [n] "+r"(n)
                         : [one] "r"(one)
                         : "cc");
#elif defined(__aarch64__)
        __asm__ volatile("1:\n\t"
                         ".rept 64\n\t"
                         "add %[a], %[a], %[one]\n\t"
                         ".endr\n\t"
                         "subs %[n], %[n], #1\n\t"
                         "b.ne 1b\n\t"
                         : [a] "+r"(a), [n] "+r"(n)
                         : [one] "r"(one)
                         : "cc");
#else
#error "Add the clock loop for this architecture."
#endif
        elapsed = now_ns() - start;
        if (elapsed != 0U && 64.0 * (double)loops / (double)elapsed > best) {
            best = 64.0 * (double)loops / (double)elapsed;
        }
    }
    return best;
}

#if defined(__aarch64__)
/* Calls a function and stops if it changes d8 to d15, which belong to the
 * caller. Assembly code from the Linux kernel does not save them. The compiler
 * may keep the timings in them, so the results would be wrong. */
static void call_checked(void (*function)(void), const uintptr_t args[5])
{
    static const uint64_t before[8] = {
        0x1111111111111111U, 0x2222222222222222U, 0x3333333333333333U,
        0x4444444444444444U, 0x5555555555555555U, 0x6666666666666666U,
        0x7777777777777777U, 0x8888888888888888U,
    };
    uint64_t after[8];

    __asm__ volatile(
        "ldp d8, d9, [%[before]]\n\t"
        "ldp d10, d11, [%[before], #16]\n\t"
        "ldp d12, d13, [%[before], #32]\n\t"
        "ldp d14, d15, [%[before], #48]\n\t"
        "ldr x4, [%[args], #32]\n\t"
        "ldp x2, x3, [%[args], #16]\n\t"
        "ldp x0, x1, [%[args]]\n\t"
        "blr %[function]\n\t"
        "stp d8, d9, [%[after]]\n\t"
        "stp d10, d11, [%[after], #16]\n\t"
        "stp d12, d13, [%[after], #32]\n\t"
        "stp d14, d15, [%[after], #48]\n\t"
        :
        : [function] "r"(function), [args] "r"(args), [before] "r"(before),
          [after] "r"(after)
        :
#ifndef __APPLE__ /* reserved there */
          "x18",
#endif
          "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
          "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "v0", "v1",
          "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12",
          "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21",
          "v22", "v23", "v24", "v25", "v26", "v27", "v28", "v29", "v30",
          "v31", "cc", "memory");
    if (memcmp(before, after, sizeof(after)) != 0) {
        bench_fail("a mode changes registers that belong to its caller");
    }
}

static void check_saved_registers(void)
{
    static const size_t lengths[] = { 32U, 64U, 256U, 4096U };
    uint8_t *src = allocate(4096U);
    uint8_t *dst = allocate(4096U);
    uint8_t key[64], tweak[64];
    size_t i, j;

    fill(src, 4096U, 1U);
    fill(key, sizeof(key), 2U);
    fill(tweak, sizeof(tweak), 3U);
    for (i = 0; i < bench_mode_count; ++i) {
        const struct bench_mode *mode = &bench_modes[i];
        void *ctx = allocate(mode->ctx_size);

        for (j = 0; j < sizeof(lengths) / sizeof(lengths[0]); ++j) {
            const uintptr_t setkey[5] = { (uintptr_t)ctx, (uintptr_t)key,
                                          lengths[j], 0U, 0U };
            const uintptr_t crypt[5] = { (uintptr_t)ctx, (uintptr_t)dst,
                                         (uintptr_t)src, lengths[j],
                                         (uintptr_t)tweak };

            call_checked((void (*)(void))mode->setkey, setkey);
            call_checked((void (*)(void))mode->encrypt, crypt);
            call_checked((void (*)(void))mode->decrypt, crypt);
        }
        free(ctx);
    }
    free(src);
    free(dst);
}
#else
/* The x86-64 System V calling convention has no such vector registers. */
static void check_saved_registers(void)
{
}
#endif

enum operation { SETKEY, ENCRYPT, DECRYPT };

struct job {
    const struct bench_mode *mode;
    enum operation operation;
    void *ctx;
    uint8_t *dst;
    const uint8_t *src;
    const uint8_t *key;
    const uint8_t *tweak;
    size_t len;
};

static uint64_t time_calls(const struct job *job, size_t calls)
{
    uint64_t start = now_ns();
    size_t i;

    if (job->operation == SETKEY) {
        for (i = 0; i < calls; ++i) {
            job->mode->setkey(job->ctx, job->key, job->len);
            KEEP(job->ctx);
        }
    } else if (job->operation == ENCRYPT) {
        for (i = 0; i < calls; ++i) {
            job->mode->encrypt(job->ctx, job->dst, job->src, job->len,
                               job->tweak);
            KEEP(job->dst);
        }
    } else {
        for (i = 0; i < calls; ++i) {
            job->mode->decrypt(job->ctx, job->dst, job->src, job->len,
                               job->tweak);
            KEEP(job->dst);
        }
    }
    return now_ns() - start;
}

/* Prints the fastest accepted trial. The clock is read around every trial,
 * so a change of the turbo frequency does not distort the cycle count. */
static void run_job(const struct job *job, size_t calls, int ntries)
{
    static const char *const names[] = { "setkey", "encrypt", "decrypt" };
    double best_ns = 0.0, best_cycles = 0.0, best_ghz = 0.0;
    int accepted = 0;
    int attempts = 0;

    while (accepted < ntries) {
        double before = core_ghz();
        double ns = (double)time_calls(job, calls) / (double)calls;
        double after = core_ghz();
        double ghz = (before + after) / 2.0;

        if (++attempts > MAX_ATTEMPTS_PER_TRIAL * ntries) {
            bench_fail("the core clock is too unstable to measure");
        }
        if (before - after > CLOCK_TOLERANCE * ghz ||
            after - before > CLOCK_TOLERANCE * ghz) {
            continue;
        }
        if (accepted == 0 || ns < best_ns) {
            best_ns = ns;
        }
        if (accepted == 0 || ns * ghz < best_cycles) {
            best_cycles = ns * ghz;
            best_ghz = ghz;
        }
        ++accepted;
    }
    printf("time,%s,%s,%d,%s,%zu,%.3f,%.3f,%.4f\n", job->mode->id,
           job->mode->hash, job->mode->key_bits, names[job->operation],
           job->len, best_ns, best_cycles, best_ghz);
}

static void measure(int key_bits, size_t len, int ntries, size_t target_bytes)
{
    uint8_t *plain = allocate(len);
    uint8_t *cipher = allocate(len);
    uint8_t *back = allocate(len);
    uint8_t key[64];
    uint8_t tweak[64];
    size_t calls = target_bytes / len > 0U ? target_bytes / len : 1U;
    size_t i;

    fill(plain, len, 1U);
    fill(key, sizeof(key), 2U);
    fill(tweak, sizeof(tweak), 3U);

    for (i = 0; i < bench_mode_count; ++i) {
        const struct bench_mode *mode = &bench_modes[i];
        struct job job = { mode, SETKEY, NULL, cipher, plain, key, tweak,
                           len };
        uint64_t once;

        if (mode->key_bits != key_bits) {
            continue;
        }
        job.ctx = allocate(mode->ctx_size);
        once = time_calls(&job, 8U) / 8U + 1U;
        run_job(&job, (size_t)(SETKEY_TRIAL_NS / once) + 1U, ntries);
        job.operation = ENCRYPT;
        run_job(&job, calls, ntries);
        job.operation = DECRYPT;
        job.dst = back;
        job.src = cipher;
        run_job(&job, calls, ntries);
        if (memcmp(plain, back, len) != 0 || memcmp(plain, cipher, len) == 0) {
            bench_fail("round trip failed during the measurement");
        }
        free(job.ctx);
    }
    free(plain);
    free(cipher);
    free(back);
}

/* Every variant must invert itself, and variants of one mode that differ only
 * in the hash implementation must produce the same ciphertext. */
static size_t check_variants(void)
{
    static const size_t lengths[] = { 32U, 48U, 64U, 80U, 96U, 112U, 128U,
                                      144U, 256U, 272U, 512U, 1008U, 1024U,
                                      1040U, 4096U, 4112U };
    uint8_t *plain = allocate(MAX_MESSAGE);
    uint8_t *cipher = allocate(MAX_MESSAGE);
    uint8_t *other = allocate(MAX_MESSAGE);
    uint8_t key[64];
    uint8_t tweak[64];
    size_t pairs = 0U;
    size_t i, j, l;

    for (l = 0; l < sizeof(lengths) / sizeof(lengths[0]); ++l) {
        size_t len = lengths[l];

        fill(plain, len, 100U + l);
        fill(key, sizeof(key), 200U + l);
        fill(tweak, sizeof(tweak), 300U + l);
        for (i = 0; i < bench_mode_count; ++i) {
            const struct bench_mode *mode = &bench_modes[i];
            void *ctx = allocate(mode->ctx_size);

            mode->setkey(ctx, key, len);
            mode->encrypt(ctx, cipher, plain, len, tweak);
            mode->decrypt(ctx, other, cipher, len, tweak);
            if (memcmp(plain, other, len) != 0) {
                bench_fail("round trip failed");
            }
            free(ctx);
            for (j = i + 1U; j < bench_mode_count; ++j) {
                const struct bench_mode *peer = &bench_modes[j];

                if (strcmp(mode->id, peer->id) != 0 ||
                    mode->key_bits != peer->key_bits) {
                    continue;
                }
                ctx = allocate(peer->ctx_size);
                peer->setkey(ctx, key, len);
                peer->encrypt(ctx, other, plain, len, tweak);
                if (memcmp(cipher, other, len) != 0) {
                    bench_fail("hardware and software hash disagree");
                }
                free(ctx);
                ++pairs;
            }
        }
    }
    free(plain);
    free(cipher);
    free(other);
    return pairs;
}

static unsigned long long number(const char *text, unsigned long long min,
                                 unsigned long long max)
{
    char *end;
    unsigned long long value;

    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < min ||
        value > max) {
        bench_fail("invalid number on the command line");
    }
    return value;
}

int main(int argc, char **argv)
{
#ifdef __APPLE__
    /* macOS cannot pin a thread; the highest class runs on a fast core. */
    if (pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) != 0) {
        bench_fail("cannot set the QoS class");
    }
#endif
    if (argc == 2 && strcmp(argv[1], "selftest") == 0) {
        size_t vectors = bench_known_answer_tests();
        size_t pairs = check_variants();

        check_saved_registers();
        printf("selftest,%zu,%zu\n", vectors, pairs);
        return 0;
    }
    if (argc == 6 && strcmp(argv[1], "measure") == 0) {
        size_t len = (size_t)number(argv[3], 32U, MAX_MESSAGE);

        if (len % 16U != 0U) {
            bench_fail("HEH and XTS need a multiple of 16 bytes");
        }
        measure((int)number(argv[2], 128U, 256U), len,
                (int)number(argv[4], 1U, 100000U),
                (size_t)number(argv[5], 1U, 1U << 30));
        return 0;
    }
    fprintf(stderr, "usage: %s selftest\n"
                    "       %s measure KEYBITS BYTES TRIALS BYTES_PER_TRIAL\n",
            argv[0], argv[0]);
    return 2;
}
