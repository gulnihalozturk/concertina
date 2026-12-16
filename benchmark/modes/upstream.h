/*
 * The upstream benchmark sources print their own results. The adapters never
 * call those functions, but the symbols they refer to must exist.
 */
#pragma once

#include "mode_bench.h"
#include "util.h"

struct cipherbench_params g_params;
u64 cpu_frequency_kHz;

void show_result(const char *algname, const char *op, const char *impl,
                 u64 nbytes, u64 ns_elapsed)
{
    (void)algname;
    (void)op;
    (void)impl;
    (void)nbytes;
    (void)ns_elapsed;
    bench_fail("upstream benchmark loop was called");
}

void assertion_failed(const char *expr, const char *file, int line)
{
    fprintf(stderr, "%s:%d: assertion failed: %s\n", file, line, expr);
    exit(1);
}
