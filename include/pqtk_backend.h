#ifndef PQTK_BACKEND_H
#define PQTK_BACKEND_H

/*
 * pqtk_backend.h — Backend-independent C11 interface for pq-testkit.
 *
 * All identifiers follow NIST FIPS 202, FIPS 203 (ML-KEM), and FIPS 204 (ML-DSA)
 * standard terminology. Backends MUST NOT silently add input-validation checks
 * in the adapter that the underlying raw implementation omits; declare actual
 * raw capabilities via `caps` and adapter-level notes via `adapter_notes`.
 *
 * Return convention for all operations:
 *   0  : operation succeeded (or verification/check accepted)
 *  <0  : operation failed / rejected / invalid input
 */

#include <stddef.h>
#include <stdint.h>

typedef enum {
    PQTK_MLKEM_512 = 0,
    PQTK_MLKEM_768 = 1,
    PQTK_MLKEM_1024 = 2
} pqtk_mlkem_param_t;

typedef enum {
    PQTK_MLDSA_44 = 0,
    PQTK_MLDSA_65 = 1,
    PQTK_MLDSA_87 = 2
} pqtk_mldsa_param_t;

typedef struct {
    const char *name;
    size_t ek_bytes;
    size_t dk_bytes;
    size_t ct_bytes;
    size_t ss_bytes;
} pqtk_mlkem_sizes_t;

typedef struct {
    const char *name;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t sig_bytes;
} pqtk_mldsa_sizes_t;

static inline pqtk_mlkem_sizes_t pqtk_mlkem_sizes(pqtk_mlkem_param_t p) {
    static const pqtk_mlkem_sizes_t table[3] = {
        { "ML-KEM-512",   800, 1632,  768, 32 },
        { "ML-KEM-768",  1184, 2400, 1088, 32 },
        { "ML-KEM-1024", 1568, 3168, 1568, 32 }
    };
    return table[p];
}

static inline pqtk_mldsa_sizes_t pqtk_mldsa_sizes(pqtk_mldsa_param_t p) {
    static const pqtk_mldsa_sizes_t table[3] = {
        { "ML-DSA-44", 1312, 2560, 2420 },
        { "ML-DSA-65", 1952, 4032, 3309 },
        { "ML-DSA-87", 2592, 4896, 4627 }
    };
    return table[p];
}

/* Raw backend capability bitmask (honestly reflects underlying implementation). */
enum {
    PQTK_CAP_FIPS202           = 1u << 0, /* SHA3-256/512, SHAKE128/256 */
    PQTK_CAP_MLKEM_KAT         = 1u << 1, /* ML-KEM KeyGen_internal, Encaps_internal, Decaps */
    PQTK_CAP_MLKEM_EK_CHECK    = 1u << 2, /* Raw backend enforces FIPS 203 §7.2 ek modulus check */
    PQTK_CAP_MLKEM_DK_CHECK    = 1u << 3, /* Raw backend enforces FIPS 203 §7.3 dk hash check */
    PQTK_CAP_MLDSA_KEYGEN_SEED = 1u << 4, /* ML-DSA KeyGen from 32-byte xi seed (FIPS 204 Alg. 6) */
    PQTK_CAP_MLDSA_SIGN_EXT    = 1u << 5, /* ML-DSA External Pure Sign w/ ctx & rnd (Alg. 2) */
    PQTK_CAP_MLDSA_VERIFY_EXT  = 1u << 6, /* ML-DSA External Pure Verify w/ ctx (Alg. 3) */
    PQTK_CAP_MLDSA_INTERNAL    = 1u << 7  /* ML-DSA Internal Sign/Verify w/o domain prefix (Alg. 7/8) */
};

/* Adapter behavior disclosures (separated from raw backend capabilities). */
enum {
    /* Adapter feeds xi/rnd via test-only randombytes() hook (backend lacks native derand args). */
    PQTK_ADAPTER_MLDSA_TEST_RNG_HOOK = 1u << 0
};

typedef struct pqtk_backend {
    const char *name;           /* Short backend identifier, e.g. "pqclean" */
    const char *version;        /* Upstream commit or version string */
    const char *behavior_note;  /* Plain-language disclosure of raw vs adapter behavior */
    uint32_t caps;              /* Bitmask of PQTK_CAP_* */
    uint32_t adapter_notes;     /* Bitmask of PQTK_ADAPTER_* */

    /* ---- FIPS 202 ---- */
    int (*sha3_256)(uint8_t out[32], const uint8_t *in, size_t inlen);
    int (*sha3_512)(uint8_t out[64], const uint8_t *in, size_t inlen);
    int (*shake128)(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
    int (*shake256)(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

    /* ---- FIPS 203 (ML-KEM) ---- */
    /* KeyGen_internal(d[32], z[32]) -> (ek, dk) */
    int (*mlkem_keygen_internal)(
        pqtk_mlkem_param_t param,
        uint8_t *ek,
        uint8_t *dk,
        const uint8_t d[32],
        const uint8_t z[32]
    );
    /* Encaps_internal(ek, m[32]) -> (ct, ss[32]). Must NOT mask missing §7.2 checks in adapter. */
    int (*mlkem_encaps_internal)(
        pqtk_mlkem_param_t param,
        uint8_t *ct,
        uint8_t ss[32],
        const uint8_t *ek,
        const uint8_t m[32]
    );
    /* Decaps(dk, ct) -> ss[32]. Must NOT mask missing §7.3 checks in adapter. */
    int (*mlkem_decaps)(
        pqtk_mlkem_param_t param,
        uint8_t ss[32],
        const uint8_t *ct,
        const uint8_t *dk
    );
    /* Optional raw FIPS 203 §7.2 / §7.3 check entry points (NULL if backend omits them). */
    int (*mlkem_check_ek)(pqtk_mlkem_param_t param, const uint8_t *ek, size_t ek_len);
    int (*mlkem_check_dk)(pqtk_mlkem_param_t param, const uint8_t *dk, size_t dk_len);

    /* ---- FIPS 204 (ML-DSA) ---- */
    /* KeyGen_internal(xi[32]) -> (pk, sk) */
    int (*mldsa_keygen_seed)(
        pqtk_mldsa_param_t param,
        uint8_t *pk,
        uint8_t *sk,
        const uint8_t xi[32]
    );
    /* External Pure ML-DSA.Sign (Alg. 2): domain-separates (0x00 || len(ctx) || ctx || msg).
     * rnd[32] is all-zero for deterministic mode, explicit 32 bytes for hedged mode. */
    int (*mldsa_sign_ctx)(
        pqtk_mldsa_param_t param,
        uint8_t *sig,
        size_t *sig_len,
        const uint8_t *msg,
        size_t msg_len,
        const uint8_t *ctx,
        size_t ctx_len,
        const uint8_t rnd[32],
        const uint8_t *sk
    );
    /* External Pure ML-DSA.Verify (Alg. 3). Returns 0 if valid, <0 if invalid. */
    int (*mldsa_verify_ctx)(
        pqtk_mldsa_param_t param,
        const uint8_t *sig,
        size_t sig_len,
        const uint8_t *msg,
        size_t msg_len,
        const uint8_t *ctx,
        size_t ctx_len,
        const uint8_t *pk
    );
    /* Optional Internal ML-DSA.Sign_internal / Verify_internal (FIPS 204 Alg. 7 & 8).
     * MUST be NULL if backend only exposes external ctx API; never force-map. */
    int (*mldsa_sign_internal)(
        pqtk_mldsa_param_t param,
        uint8_t *sig,
        size_t *sig_len,
        const uint8_t *mprime,
        size_t mprime_len,
        const uint8_t rnd[32],
        const uint8_t *sk
    );
    int (*mldsa_verify_internal)(
        pqtk_mldsa_param_t param,
        const uint8_t *sig,
        size_t sig_len,
        const uint8_t *mprime,
        size_t mprime_len,
        const uint8_t *pk
    );
} pqtk_backend_t;

/* Default reference backend linked into pqtk-runner. */
const pqtk_backend_t *pqtk_get_backend(void);

#endif /* PQTK_BACKEND_H */
