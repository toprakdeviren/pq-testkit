/* Experiment 02.01 — Avalanche Effect in a Toy ARX Sponge
 * Educational example only (NOT SHA-3 or a secure hash).
 * Flips 1 bit in the input and counts how many of the 64 output bits change
 * after 1, 2, 4, and 8 mixing rounds. Ideal avalanche is ~32/64 bits (50%).
 * Good diffusion is a NECESSARY statistical property, not evidence of security:
 * a permutation can avalanche perfectly and still be trivially breakable.
 */
#include <stdio.h>
#include <stdint.h>

static uint64_t rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64u - r));
}

static uint64_t toy_permute(uint64_t x, int rounds) {
    uint64_t a = x ^ 0x6a09e667f3bcc908ULL;
    uint64_t b = 0xbb67ae8584caa73bULL;
    for (int i = 0; i < rounds; i++) {
        a += b;
        b = rotl64(b, 13) ^ a;
        a = rotl64(a, 32);
        a ^= (uint64_t)(i + 1) * 0x9e3779b97f4a7c15ULL;
    }
    return a ^ b;
}

static int popcount64(uint64_t v) {
    int c = 0;
    while (v) { c += (int)(v & 1ULL); v >>= 1; }
    return c;
}

int main(void) {
    uint64_t input_a = 0x506f73745175616eULL; /* "PostQuan" */
    uint64_t input_b = input_a ^ 1ULL;        /* 1-bit flip in LSB */
    int round_counts[4] = { 1, 2, 4, 8 };

    printf("Input A: %016llx\n", (unsigned long long)input_a);
    printf("Input B: %016llx  (1 bit flipped)\n\n", (unsigned long long)input_b);

    for (int i = 0; i < 4; i++) {
        int r = round_counts[i];
        uint64_t ha = toy_permute(input_a, r);
        uint64_t hb = toy_permute(input_b, r);
        int diff = popcount64(ha ^ hb);
        printf("Rounds = %d | H(A)=%016llx | H(B)=%016llx | flipped bits: %2d/64 (%2d%%)\n",
               r, (unsigned long long)ha, (unsigned long long)hb,
               diff, (diff * 100) / 64);
    }
    return 0;
}
