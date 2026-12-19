/*
 * Independent minimal FIPS 202 Keccak-f[1600] sponge for differential testing.
 * Written directly from FIPS 202 Section 3 & Section 6 (test-only).
 */

#include "ref_keccak.h"
#include <string.h>

static uint64_t rotl64(uint64_t x, unsigned int n) {
    return n == 0u ? x : ((x << n) | (x >> (64u - n)));
}

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int RHO[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14
};

static void keccak_f1600(uint64_t st[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t C[5], D[5], B[25];
        for (int x = 0; x < 5; x++) {
            C[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
            for (int y = 0; y < 5; y++) {
                st[x + 5 * y] ^= D[x];
            }
        }
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                int idx = x + 5 * y;
                int nx = y;
                int ny = (2 * x + 3 * y) % 5;
                B[nx + 5 * ny] = rotl64(st[idx], RHO[idx]);
            }
        }
        for (int y = 0; y < 5; y++) {
            for (int x = 0; x < 5; x++) {
                st[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y]) & B[((x + 2) % 5) + 5 * y]);
            }
        }
        st[0] ^= RC[round];
    }
}

static void xor_bytes_le(uint64_t st[25], const uint8_t *in, size_t len) {
    for (size_t i = 0; i < len; i++) {
        st[i / 8] ^= ((uint64_t)in[i]) << (8u * (i % 8));
    }
}

static void extract_bytes_le(uint8_t *out, const uint64_t st[25], size_t len) {
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(st[i / 8] >> (8u * (i % 8)));
    }
}

static void sponge(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen, size_t rate, uint8_t ds) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));

    while (inlen >= rate) {
        xor_bytes_le(st, in, rate);
        keccak_f1600(st);
        in += rate;
        inlen -= rate;
    }

    uint8_t block[200];
    memset(block, 0, rate);
    if (inlen > 0) {
        memcpy(block, in, inlen);
    }
    block[inlen] ^= ds;
    block[rate - 1] ^= 0x80u;
    xor_bytes_le(st, block, rate);
    keccak_f1600(st);

    while (outlen > 0) {
        size_t take = outlen < rate ? outlen : rate;
        extract_bytes_le(out, st, take);
        out += take;
        outlen -= take;
        if (outlen > 0) {
            keccak_f1600(st);
        }
    }
}

void pqtk_ref_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    sponge(out, 32, in, inlen, 136, 0x06u);
}

void pqtk_ref_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) {
    sponge(out, 64, in, inlen, 72, 0x06u);
}

void pqtk_ref_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    sponge(out, outlen, in, inlen, 168, 0x1fu);
}

void pqtk_ref_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    sponge(out, outlen, in, inlen, 136, 0x1fu);
}
