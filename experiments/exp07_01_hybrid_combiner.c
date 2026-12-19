/* Experiment 07.01 — Hybrid Key Combiner & Domain Separation
 * Educational model of combining a classical shared secret (e.g. X25519)
 * with a post-quantum shared secret (e.g. ML-KEM) plus an explicit context label.
 *
 * What this toy shows: the derived key reacts to a change in EITHER input and to
 * a change of the context label (domain separation).
 * What it does NOT show: security. A sound hybrid combiner aims to keep the key
 * unpredictable as long as at least one component stays secure, but that holds
 * only for a carefully designed combiner (typically binding the ciphertexts and
 * public keys too) inside an authenticated protocol -- see Chapter 07.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* Educational FNV-1a-64 + finalizer (NOT a cryptographic KDF; real systems use HKDF/SHA3-256) */
static uint64_t mix_bytes(uint64_t h, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint64_t toy_hybrid_kdf(const uint8_t *ss_classical, size_t n1,
                               const uint8_t *ss_pq, size_t n2,
                               const char *context) {
    uint64_t h = 0xcbf29ce484222325ULL;
    h = mix_bytes(h, (const uint8_t *)context, strlen(context));
    uint8_t sep = 0x00;
    h = mix_bytes(h, &sep, 1);
    h = mix_bytes(h, ss_classical, n1);
    h = mix_bytes(h, &sep, 1);
    h = mix_bytes(h, ss_pq, n2);
    h ^= h >> 33; h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33; h *= 0xc4ceb9fe1a85ec53ULL;
    return h ^ (h >> 33);
}

int main(void) {
    uint8_t ss_x25519[8] = { 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87 };
    uint8_t ss_mlkem[8]  = { 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18 };

    uint64_t k_base = toy_hybrid_kdf(ss_x25519, 8, ss_mlkem, 8, "SML-HYBRID-V1");

    /* Mutate 1 bit of classical secret */
    ss_x25519[0] ^= 0x01;
    uint64_t k_mod_cl = toy_hybrid_kdf(ss_x25519, 8, ss_mlkem, 8, "SML-HYBRID-V1");
    ss_x25519[0] ^= 0x01;

    /* Mutate 1 bit of PQ secret */
    ss_mlkem[0] ^= 0x01;
    uint64_t k_mod_pq = toy_hybrid_kdf(ss_x25519, 8, ss_mlkem, 8, "SML-HYBRID-V1");
    ss_mlkem[0] ^= 0x01;

    /* Change domain separation context label */
    uint64_t k_mod_ctx = toy_hybrid_kdf(ss_x25519, 8, ss_mlkem, 8, "SML-HYBRID-V2");

    printf("Baseline hybrid key      : %016llx\n", (unsigned long long)k_base);
    printf("1-bit classical change   : %016llx  (differs: %s)\n",
           (unsigned long long)k_mod_cl, k_mod_cl != k_base ? "YES" : "NO");
    printf("1-bit ML-KEM change      : %016llx  (differs: %s)\n",
           (unsigned long long)k_mod_pq, k_mod_pq != k_base ? "YES" : "NO");
    printf("Context label V1 -> V2   : %016llx  (differs: %s)\n",
           (unsigned long long)k_mod_ctx, k_mod_ctx != k_base ? "YES" : "NO");
    return 0;
}
