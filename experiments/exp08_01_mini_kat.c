/* Experiment 08.01 — Mini Known Answer Test (KAT) & Negative Mutation Check
 * Demonstrates how cryptographic test suites validate exact deterministic vectors
 * AND verify that a 1-bit input mutation is detected by the comparison.
 * The mutation check validates the HARNESS (the comparison really happens);
 * FNV-1a is not a cryptographic hash and nothing here is a security claim.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* Standard FNV-1a 64-bit (non-cryptographic, used here for a compact KAT demonstration) */
static uint64_t fnv1a64(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; s[i] != '\0'; i++) {
        h ^= (uint8_t)s[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

int main(void) {
    const char *inputs[3] = { "", "a", "foobar" };
    uint64_t expected[3]  = {
        0xcbf29ce484222325ULL,
        0xaf63dc4c8601ec8cULL,
        0x85944171f73967e8ULL
    };

    int pass = 0;
    for (int i = 0; i < 3; i++) {
        uint64_t got = fnv1a64(inputs[i]);
        int ok = (got == expected[i]);
        pass += ok;
        printf("[%s] KAT(\"%s\") = %016llx\n", ok ? "PASS" : "FAIL",
               inputs[i], (unsigned long long)got);
    }

    /* Negative test: flip 1 bit in "foobar" -> must NOT match expected[2] */
    char mutated[7] = "foobar";
    mutated[5] ^= 0x01;
    int neg_ok = (fnv1a64(mutated) != expected[2]);
    pass += neg_ok;
    printf("[%s] Negative 1-bit flip (\"%s\") diverges\n",
           neg_ok ? "PASS" : "FAIL", mutated);

    printf("\nKAT summary: %d/4 checks passed.\n", pass);
    return pass == 4 ? 0 : 1;
}
