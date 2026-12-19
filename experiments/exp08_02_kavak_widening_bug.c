/* Experiment 08.02 — Real Compiler Bug Case Study: uint32_t -> uint64_t Widening
 * Derived from Kavak C11 commit 46cdfc8 (probe q270).
 *
 * Background: Before the fix, Kavak sign-extended uint32_t values with bit 31 set
 * when widening to uint64_t (emitting i64.extend_i32_s instead of i64.extend_i32_u).
 * Because ML-DSA Sign and Verify both ran with the same broken widening, self
 * round-trip tests PASSED — while native Clang immediately REJECTED the signatures!
 */
#include <stdio.h>
#include <stdint.h>

static uint64_t take_u64(uint64_t x) { return x; }

int main(void) {
    uint32_t u = 0x80000001u; /* bit 31 = 1 (unsigned magnitude 2,147,483,649) */
    int32_t  s = -2147483647; /* same bit pattern, but signed */

    uint64_t a = (uint64_t)u;
    uint64_t b = u;
    uint64_t c = 1ULL + u;
    uint64_t d = take_u64(u);
    uint64_t e = (uint64_t)s; /* signed: MUST sign-extend to ffffffff80000001 */

    printf("cast  (uint64_t)u : %016llx  (expected 0000000080000001)\n", (unsigned long long)a);
    printf("init  uint64_t b=u: %016llx  (expected 0000000080000001)\n", (unsigned long long)b);
    printf("uac   1ULL + u    : %016llx  (expected 0000000080000002)\n", (unsigned long long)c);
    printf("arg   take_u64(u) : %016llx  (expected 0000000080000001)\n", (unsigned long long)d);
    printf("sign  (uint64_t)s : %016llx  (expected ffffffff80000001)\n", (unsigned long long)e);

    int ok = (a == 0x0000000080000001ULL) && (b == 0x0000000080000001ULL) &&
             (c == 0x0000000080000002ULL) && (d == 0x0000000080000001ULL) &&
             (e == 0xffffffff80000001ULL);
    printf("\nDifferential oracle verdict: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
