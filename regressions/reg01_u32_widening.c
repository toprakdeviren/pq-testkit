/* Regression 01: C11 uint32_t -> uint64_t zero-extension widening check.
 *
 * Reproduces a real compiler codegen bug caught during differential testing
 * (native Clang vs. Kavak C11->WASM compiler): widening a uint32_t with bit 31
 * set into uint64_t must zero-extend (0x0000000080000001), never sign-extend
 * (0xffffffff80000001).
 *
 * When both sign() and verify() are compiled with the same buggy compiler,
 * self-tests still pass; only cross-compiler differential tests or external
 * NIST KATs expose the divergence.
 */
#include <stdint.h>
#include <stdio.h>

static uint64_t widen_via_arg(uint32_t x) {
    return (uint64_t)x;
}

/* Toy 64-bit lane mix where unsigned 32-bit widening directly alters state */
static uint64_t mix_u32_into_u64(uint32_t hi, uint32_t lo) {
    uint64_t a = (uint64_t)hi;
    uint64_t b = lo;
    return (a << 32) ^ b ^ widen_via_arg(lo);
}

int main(void) {
    uint32_t u = 0x80000001u;
    int32_t s = -2147483647;

    uint64_t w_cast = (uint64_t)u;
    uint64_t w_init = u;
    uint64_t w_add = 1ULL + u;
    uint64_t w_arg = widen_via_arg(u);
    uint64_t w_s = (uint64_t)s;
    uint64_t mixed = mix_u32_into_u64(0x90000001u, 0x80000001u);

    printf("u32->u64 cast : %016llx\n", (unsigned long long)w_cast);
    printf("u32->u64 init : %016llx\n", (unsigned long long)w_init);
    printf("1ULL + u32    : %016llx\n", (unsigned long long)w_add);
    printf("u32->u64 arg  : %016llx\n", (unsigned long long)w_arg);
    printf("i32->u64 sign : %016llx\n", (unsigned long long)w_s);
    printf("lane mix      : %016llx\n", (unsigned long long)mixed);

    int ok = (w_cast == 0x0000000080000001ULL) &&
             (w_init == 0x0000000080000001ULL) &&
             (w_add == 0x0000000080000002ULL) &&
             (w_arg == 0x0000000080000001ULL) &&
             (w_s == 0xffffffff80000001ULL) &&
             (mixed == 0x9000000100000000ULL);
    printf("Result: %s\n", ok ? "PASS (zero-extension semantics verified)" : "FAIL");
    return ok ? 0 : 1;
}
