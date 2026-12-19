/* Experiment 04.01 — Modular Arithmetic
 * Educational example only (not a cryptographic implementation).
 * Try changing a, b, or q (for instance q = 3329, the ML-KEM modulus).
 *
 * C pitfalls this program avoids:
 *   - `%` keeps the sign of the dividend, so (-4) % 13 == -4; mod_pos fixes it.
 *   - A signed int product overflows (undefined behavior) when the exact
 *     result falls outside [INT32_MIN, INT32_MAX]. Products are therefore
 *     computed in 64 bits before reducing.
 *   - Keep q >= 2 and avoid INT32_MIN as an input (its negation overflows).
 */
#include <stdio.h>
#include <stdint.h>

static int mod_pos(int64_t x, int q) {
    int64_t r = x % q;
    return (int)(r < 0 ? r + q : r);
}

static int mod_centered(int64_t x, int q) {
    int r = mod_pos(x, q);
    return r > q / 2 ? r - q : r;
}

int main(void) {
    int a = 17;
    int b = 23;
    int q = 13;

    int sum  = mod_pos(a + b, q);
    int diff = mod_pos(a - b, q);
    int prod = mod_pos((int64_t)a * b, q);

    printf("Modulus q = %d  (ring Z_%d)\n", q, q);
    printf("  (%d + %d) mod %d = %d\n", a, b, q, sum);
    printf("  (%d - %d) mod %d = %d  (centered: %d)\n",
           a, b, q, diff, mod_centered(a - b, q));
    printf("  (%d * %d) mod %d = %d\n", a, b, q, prod);

    /* Same wrap-around with ML-KEM's prime q = 3329 */
    int q_kem = 3329;
    int x = 2500, y = 2100;
    printf("\nML-KEM prime q = %d:\n", q_kem);
    printf("  (%d * %d) mod %d = %d\n", x, y, q_kem, mod_pos((int64_t)x * y, q_kem));
    return 0;
}
