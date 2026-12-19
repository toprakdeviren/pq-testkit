/* Experiment 03.01 — KEM Contract & Implicit Rejection
 * Educational structural model (NOT ML-KEM and NOT cryptographically secure).
 * Shows the 3-function KEM API and why Decaps returns a deterministic
 * pseudorandom fallback key (using secret z) instead of an error oracle
 * when a ciphertext is tampered with on the wire.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static uint64_t toy_hash(uint64_t a, uint64_t b) {
    uint64_t x = a ^ (b * 0x9e3779b97f4a7c15ULL);
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

/* Constant-time select: returns a when mask == 0, b when mask == ~0ULL */
static uint64_t ct_select(uint64_t a, uint64_t b, uint64_t mask) {
    return (a & ~mask) | (b & mask);
}

typedef struct { uint64_t pk; uint64_t sk_trap; uint64_t z_reject; } ToyKey;

static void kem_keygen(ToyKey *k) {
    k->sk_trap  = 0x1122334455667788ULL;
    k->z_reject = 0xfeedfacecafebeefULL; /* secret fallback seed (like FIPS 203 z) */
    k->pk       = toy_hash(k->sk_trap, 0x01ULL);
}

static void kem_encaps(uint64_t pk, uint64_t seed_m, uint64_t *ct, uint64_t *ss_bob) {
    *ct     = seed_m ^ pk;              /* toy encapsulation */
    *ss_bob = toy_hash(seed_m, *ct);    /* shared secret bound to ct */
}

static void kem_decaps(const ToyKey *k, uint64_t ct, uint64_t *ss_alice) {
    uint64_t m_prime   = ct ^ k->pk;
    uint64_t re_ct     = m_prime ^ k->pk;
    /* In real ML-KEM, re-encryption checks full IND-CPA ciphertext equality.
     * Here we simulate a ciphertext integrity check against a tag bit. */
    uint64_t valid_tag = ((m_prime >> 60) == 0x0aULL) && (re_ct == ct);
    uint64_t k_good    = toy_hash(m_prime, ct);
    uint64_t k_reject  = toy_hash(k->z_reject, ct); /* deterministic fallback */
    uint64_t bad_mask  = valid_tag ? 0ULL : ~0ULL;
    *ss_alice = ct_select(k_good, k_reject, bad_mask);
}

int main(void) {
    ToyKey alice;
    kem_keygen(&alice);

    uint64_t seed_m = 0xa123456789abcdefULL; /* valid-tagged message seed (top nibble = 0xa) */
    uint64_t ct = 0, ss_bob = 0, ss_alice = 0, ss_tampered = 0;

    kem_encaps(alice.pk, seed_m, &ct, &ss_bob);
    kem_decaps(&alice, ct, &ss_alice);

    /* Attacker flips high bit of ciphertext on the wire */
    uint64_t ct_tampered = ct ^ (1ULL << 63);
    kem_decaps(&alice, ct_tampered, &ss_tampered);

    printf("Valid handshake:\n");
    printf("  ss_bob      = %016llx\n", (unsigned long long)ss_bob);
    printf("  ss_alice    = %016llx  (%s)\n",
           (unsigned long long)ss_alice, ss_alice == ss_bob ? "MATCH" : "MISMATCH");

    printf("\nTampered ciphertext (1-bit flip -> implicit rejection):\n");
    printf("  ss_tampered = %016llx  (matches Bob? %s, no error oracle!)\n",
           (unsigned long long)ss_tampered, ss_tampered == ss_bob ? "YES" : "NO");
    return (ss_alice == ss_bob && ss_tampered != ss_bob) ? 0 : 1;
}
