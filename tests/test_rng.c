/*
 * TEST-ONLY RNG implementation for pq-testkit executables.
 * Never link this file into production cryptography code.
 */

#include "test_rng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t g_queue[1024];
static size_t g_queue_len = 0;
static size_t g_queue_pos = 0;
static int g_queue_active = 0;
static int g_queue_underflow = 0;

static uint64_t g_stream_state = 0x9e3779b97f4a7c15ULL;

void pqtk_test_rng_queue(const uint8_t *buf, size_t len) {
    if (len > sizeof(g_queue)) {
        fprintf(stderr, "FATAL: test RNG queue overflow (%zu > %zu)\n", len, sizeof(g_queue));
        abort();
    }
    memcpy(g_queue, buf, len);
    g_queue_len = len;
    g_queue_pos = 0;
    g_queue_active = 1;
    g_queue_underflow = 0;
}

int pqtk_test_rng_finish_exact(void) {
    int ok = (g_queue_active && !g_queue_underflow && g_queue_pos == g_queue_len);
    pqtk_test_rng_reset();
    return ok ? 0 : -1;
}

void pqtk_test_rng_reset(void) {
    memset(g_queue, 0, sizeof(g_queue));
    g_queue_len = 0;
    g_queue_pos = 0;
    g_queue_active = 0;
    g_queue_underflow = 0;
}

void pqtk_test_rng_seed_stream(uint64_t seed) {
    g_stream_state = seed ? seed : 0x9e3779b97f4a7c15ULL;
}

void pqtk_test_rng_fill_stream(uint8_t *out, size_t outlen) {
    for (size_t i = 0; i < outlen; i++) {
        uint64_t x = g_stream_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        g_stream_state = x;
        out[i] = (uint8_t)((x * 0x2545F4914F6CDD1DULL) >> 56);
    }
}

/* Backend-facing test RNG hook (called by adapter randombytes shims inside test binaries only). */
int pqtk_test_rng_randombytes(uint8_t *out, size_t outlen) {
    if (g_queue_active) {
        if (g_queue_pos + outlen > g_queue_len) {
            g_queue_underflow = 1;
            memset(out, 0, outlen);
            return -1;
        }
        memcpy(out, g_queue + g_queue_pos, outlen);
        g_queue_pos += outlen;
        return 0;
    }
    pqtk_test_rng_fill_stream(out, outlen);
    return 0;
}
