/* Experiment 06.01 — Fiat-Shamir with Aborts (Rejection Sampling)
 * Educational 1D model of ONE of the rejection conditions in ML-DSA (FIPS 204):
 * the signer retries whenever z = y + c*s leaves the inner box
 * [-(gamma1 - beta), +(gamma1 - beta)].
 *
 * Without such a check the distribution of z near the edges would depend on the
 * secret s. Real ML-DSA is richer: z is a vector of polynomials, the challenge c
 * is derived from the message AND a commitment to y (w1 = HighBits(A*y)), and
 * further checks on the low bits and on the hint (see Chapter 06) also apply.
 */
#include <stdio.h>

static int iabs(int x) { return x < 0 ? -x : x; }

int main(void) {
    int gamma1 = 100;   /* masking nonce y sampled in [-gamma1, +gamma1] */
    int beta   = 15;    /* max possible |c * s| */
    int limit  = gamma1 - beta; /* safe acceptance bound: 85 */

    int secret_s  = 5;  /* secret key coefficient */
    int challenge = 3;  /* c in {-3..+3}, so c*s = +15 */

    /* Candidate masking nonces y_k across the interval [-100, +100] */
    int y_samples[8] = { -96, -80, -40, 0, 50, 70, 75, 92 };
    int accepted = 0, rejected = 0;

    printf("ML-DSA Rejection Sampling Toy Model (gamma1=%d, beta=%d, safe |z| < %d)\n",
           gamma1, beta, limit);
    printf("Secret s = %d, challenge c = %d -> shift c*s = %+d\n\n",
           secret_s, challenge, challenge * secret_s);

    for (int i = 0; i < 8; i++) {
        int y = y_samples[i];
        int z = y + challenge * secret_s;
        int ok = (iabs(z) < limit);
        if (ok) accepted++; else rejected++;
        printf("  attempt %d: y = %4d | z = y + c*s = %4d | |z| < %d ? %s\n",
               i + 1, y, z, limit, ok ? "ACCEPT (safe)" : "ABORT & RETRY");
    }

    printf("\nAccepted: %d  |  Aborted: %d\n", accepted, rejected);
    printf("Notice: y = 75 produces z = 90 (> 85). Since y never exceeds %d, publishing\n", gamma1);
    printf("z = 90 would tell an observer that c*s >= %d -- the published z would depend on s.\n", 90 - gamma1);
    return 0;
}
