/* Experiment 05.01 — Negacyclic Polynomial Multiplication vs. NTT
 * Ring: Z_17[X] / (X^4 + 1)
 *   q = 17, n = 4.  psi = 2 is a primitive 8th root of unity mod 17:
 *   psi^4 = 2^4 = 16 = -1 (mod 17), so X^4 + 1 splits completely into
 *   (X - 2)(X - 8)(X - 15)(X - 9) mod 17!
 *
 * Compares O(n^2) schoolbook negacyclic multiplication against an NTT-based product.
 *
 * Toy vs. ML-KEM: here the ring contains an 8th root of unity, so X^4 + 1 splits
 * COMPLETELY into linear factors. Real ML-KEM works in Z_3329[X]/(X^256 + 1),
 * which has a 256th but no 512th root of unity, so its NTT is INCOMPLETE: it
 * stops at 128 quadratic factors and finishes with 128 small base multiplications.
 */
#include <stdio.h>

#define Q 17
#define N 4

static int modq(int x) {
    int r = x % Q;
    return r < 0 ? r + Q : r;
}

static void poly_mul_schoolbook(const int a[N], const int b[N], int out[N]) {
    for (int i = 0; i < N; i++) out[i] = 0;
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            int prod = a[i] * b[j];
            if (i + j < N) out[i + j] = modq(out[i + j] + prod);
            else           out[i + j - N] = modq(out[i + j - N] - prod); /* X^4 = -1 */
        }
    }
}

/* Powers of psi = 2 mod 17: 1, 2, 4, 8; inverse psi^-1 = 9 mod 17: 1, 9, 13, 15 */
static void ntt_negacyclic(const int in[N], int out[N]) {
    /* Evaluate at odd powers of psi: psi^1=2, psi^3=8, psi^5=15, psi^7=9 */
    int roots[N] = { 2, 8, 15, 9 };
    for (int k = 0; k < N; k++) {
        int acc = 0, p = 1;
        for (int i = 0; i < N; i++) {
            acc = modq(acc + in[i] * p);
            p = modq(p * roots[k]);
        }
        out[k] = acc;
    }
}

static void intt_negacyclic(const int in[N], int out[N]) {
    /* Inverse roots: (psi^1)^-1=9, (psi^3)^-1=15, (psi^5)^-1=8, (psi^7)^-1=2; N^-1 = 4^-1 = 13 mod 17 */
    int inv_roots[N] = { 9, 15, 8, 2 };
    int inv_n = 13;
    for (int i = 0; i < N; i++) {
        int acc = 0;
        for (int k = 0; k < N; k++) {
            int p = 1;
            for (int t = 0; t < i; t++) p = modq(p * inv_roots[k]);
            acc = modq(acc + in[k] * p);
        }
        out[i] = modq(acc * inv_n);
    }
}

static void print_poly(const char *label, const int p[N]) {
    printf("%-18s: [ %2d, %2d, %2d, %2d ]\n", label, p[0], p[1], p[2], p[3]);
}

int main(void) {
    /* Try editing any coefficients of a(X) or b(X) below! */
    int a[N] = { 3, 5, 2, 1 };
    int b[N] = { 4, 1, 6, 2 };
    int c_school[N], fa[N], fb[N], fc[N], c_ntt[N];

    poly_mul_schoolbook(a, b, c_school);

    ntt_negacyclic(a, fa);
    ntt_negacyclic(b, fb);
    for (int i = 0; i < N; i++) fc[i] = modq(fa[i] * fb[i]); /* pointwise mul! */
    intt_negacyclic(fc, c_ntt);

    printf("Ring Z_%d[X] / (X^%d + 1):\n", Q, N);
    print_poly("a(X)", a);
    print_poly("b(X)", b);
    print_poly("NTT(a)", fa);
    print_poly("NTT(b)", fb);
    printf("\nResult comparison:\n");
    print_poly("Schoolbook a*b", c_school);
    print_poly("INTT(NTT(a)*NTT(b))", c_ntt);

    int match = 1;
    for (int i = 0; i < N; i++) if (c_school[i] != c_ntt[i]) match = 0;
    printf("\nDifferential check: %s\n", match ? "EXACT MATCH" : "MISMATCH");
    return match ? 0 : 1;
}
