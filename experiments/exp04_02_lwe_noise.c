/* Experiment 04.02 — Noise and decoding in a toy LWE-style model
 * Educational toy ONLY: this is NOT ML-KEM and NOT a secure public-key
 * encryption scheme. The vector `a`, the secret `s` and the noise values are
 * tiny and visible, so nothing here is hidden from an attacker. The point is
 * the arithmetic of noise, modular wrap-around and decoding.
 *
 *   q = 97 (odd), codeword for bit m is  m * floor(q / 2) = m * 48
 *   b    = (a . s + e_key) mod q
 *   v    = (b + e_msg + m * 48) mod q
 *   diff = centered(v - a . s) = e_total + m * 48   (mod q),  e_total = e_key + e_msg
 *   decode: pick the closer codeword (0 or 48) in the circular distance mod q.
 *
 * Note: q / 4 = 24.25, but integer division gives 24. Because q is odd the
 * codeword 48 is not exactly q/2 = 48.5, so the two decision boundaries sit at
 * +24 | +25 and -24 | -25, and the tolerated noise window is slightly
 * asymmetric for m = 1. The sweep at the end measures it exactly.
 */
#include <stdio.h>

#define Q 97
#define HALF (Q / 2) /* 48 */

static int mod_pos(int x) {
    int r = x % Q;
    return r < 0 ? r + Q : r;
}

static int centered(int x) {
    int r = mod_pos(x);
    return r > Q / 2 ? r - Q : r;
}

static int iabs(int x) { return x < 0 ? -x : x; }

/* Nearest-codeword decoder: distance to 0 versus distance to 48 (mod q). */
static int decode(int diff) {
    int d0 = iabs(centered(diff));
    int d1 = iabs(centered(diff - HALF));
    return d1 < d0 ? 1 : 0;
}

int main(void) {
    int a[4] = { 14, 53, 29, 71 };
    int s[4] = {  3, -2,  1,  4 };

    int dot = 0;
    for (int i = 0; i < 4; i++) dot += a[i] * s[i];

    int e_key = 4;
    int b = mod_pos(dot + e_key);

    /* Try changing the noise values and the message bit below! */
    int tests[4] = { 2, 12, 19, 25 };
    int msg_bit = 1;

    printf("Toy LWE-style model in Z_%d (codeword for 1 is %d, e_key = %d)\n", Q, HALF, e_key);
    printf("Encoding bit m = %d:\n\n", msg_bit);

    for (int i = 0; i < 4; i++) {
        int e_msg = tests[i];
        int e_total = e_key + e_msg;
        int v = mod_pos(b + e_msg + msg_bit * HALF);
        int diff = centered(v - dot);
        int recovered = decode(diff);
        printf("  e_msg = %3d | e_total = %3d | diff = %3d | decoded = %d (%s)\n",
               e_msg, e_total, diff, recovered,
               recovered == msg_bit ? "OK" : "DECODE ERROR");
    }

    /* Exact tolerance: which e_total (as residues mod q) still decode correctly? */
    printf("\nExact tolerance, scanning every residue of e_total:\n");
    for (int m = 0; m <= 1; m++) {
        int lo = 0, hi = 0, good = 0;
        while (decode(m * HALF + (lo - 1)) == m) lo--;
        while (decode(m * HALF + (hi + 1)) == m) hi++;
        for (int e = 0; e < Q; e++)
            if (decode(m * HALF + e) == m) good++;
        printf("  m = %d: correct for e_total in [%d, %+d] around 0;  %d of %d residues decode correctly\n",
               m, lo, hi, good, Q);
    }

    /* Wrap-around: a large noise can land on a harmless residue. */
    int big = Q + 3; /* 100, same residue as +3 */
    printf("\nWrap-around: e_total = %d is the same residue as %d -> decoded %d (m = 0).\n",
           big, mod_pos(big), decode(0 * HALF + big));
    printf("Exceeding the threshold is therefore not always a decoding error,\n");
    printf("and staying below it is only a guarantee within the contiguous window above.\n");
    return 0;
}
