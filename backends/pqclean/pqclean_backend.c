/*
 * pqclean_backend.c — Unmodified upstream PQClean reference backend adapter.
 *
 * Upstream: https://github.com/PQClean/PQClean
 * Commit:   0586a824fc0d49df0b6b6e9179d8d15d06d0974f
 *
 * Adapter honesty contract:
 *  - Calls unmodified PQClean functions directly.
 *  - Does NOT add FIPS 203 §7.2 (ek modulus) or §7.3 (dk hash) checks that
 *    upstream PQClean omits; declares PQTK_CAP_MLKEM_EK_CHECK and
 *    PQTK_CAP_MLKEM_DK_CHECK as UNSET and leaves check hooks NULL.
 *  - Does NOT force-map FIPS 204 internal Sign/Verify (Alg. 7/8) onto
 *    PQClean's external ctx API; leaves internal hooks NULL.
 *  - Feeds deterministic ML-DSA xi/rnd seeds through the test-only
 *    pqtk_test_rng_queue() hook because PQClean ML-DSA lacks native derand
 *    parameters, and discloses this via PQTK_ADAPTER_MLDSA_TEST_RNG_HOOK.
 */

#include "pqtk_backend.h"
#include "test_rng.h"

#include "upstream/common/fips202.h"
#include "upstream/ml-kem-512/api.h"
#include "upstream/ml-kem-768/api.h"
#include "upstream/ml-kem-1024/api.h"
#include "upstream/ml-dsa-44/api.h"
#include "upstream/ml-dsa-65/api.h"
#include "upstream/ml-dsa-87/api.h"

/* Upstream PQClean _derand prototypes (defined in upstream/ml-kem-star/kem.c). */
extern int PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
extern int PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
extern int PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
extern int PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);
extern int PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);
extern int PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);

#include <string.h>

/* Satisfy PQClean's PQCLEAN_randombytes symbol strictly inside test binaries. */
int PQCLEAN_randombytes(uint8_t *output, size_t n);
int PQCLEAN_randombytes(uint8_t *output, size_t n) {
    return pqtk_test_rng_randombytes(output, n);
}

/* ---- FIPS 202 ---- */

static int pq_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    sha3_256(out, in, inlen);
    return 0;
}

static int pq_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) {
    sha3_512(out, in, inlen);
    return 0;
}

static int pq_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    shake128(out, outlen, in, inlen);
    return 0;
}

static int pq_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    shake256(out, outlen, in, inlen);
    return 0;
}

/* ---- FIPS 203 (ML-KEM) — raw pass-through, NO adapter-side validation ---- */

static int pq_mlkem_keygen_internal(
    pqtk_mlkem_param_t param,
    uint8_t *ek,
    uint8_t *dk,
    const uint8_t d[32],
    const uint8_t z[32]
) {
    uint8_t coins[64];
    memcpy(coins, d, 32);
    memcpy(coins + 32, z, 32);
    switch (param) {
        case PQTK_MLKEM_512:  return PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair_derand(ek, dk, coins);
        case PQTK_MLKEM_768:  return PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair_derand(ek, dk, coins);
        case PQTK_MLKEM_1024: return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair_derand(ek, dk, coins);
    }
    return -1;
}

static int pq_mlkem_encaps_internal(
    pqtk_mlkem_param_t param,
    uint8_t *ct,
    uint8_t ss[32],
    const uint8_t *ek,
    const uint8_t m[32]
) {
    switch (param) {
        case PQTK_MLKEM_512:  return PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc_derand(ct, ss, ek, m);
        case PQTK_MLKEM_768:  return PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc_derand(ct, ss, ek, m);
        case PQTK_MLKEM_1024: return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc_derand(ct, ss, ek, m);
    }
    return -1;
}

static int pq_mlkem_decaps(
    pqtk_mlkem_param_t param,
    uint8_t ss[32],
    const uint8_t *ct,
    const uint8_t *dk
) {
    switch (param) {
        case PQTK_MLKEM_512:  return PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec(ss, ct, dk);
        case PQTK_MLKEM_768:  return PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(ss, ct, dk);
        case PQTK_MLKEM_1024: return PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(ss, ct, dk);
    }
    return -1;
}

/* ---- FIPS 204 (ML-DSA) — External Pure API only ---- */

static int pq_mldsa_keygen_seed(
    pqtk_mldsa_param_t param,
    uint8_t *pk,
    uint8_t *sk,
    const uint8_t xi[32]
) {
    int rc = -1;
    pqtk_test_rng_queue(xi, 32);
    switch (param) {
        case PQTK_MLDSA_44: rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair(pk, sk); break;
        case PQTK_MLDSA_65: rc = PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(pk, sk); break;
        case PQTK_MLDSA_87: rc = PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair(pk, sk); break;
    }
    if (pqtk_test_rng_finish_exact() != 0) {
        return -1;
    }
    return rc;
}

static int pq_mldsa_sign_ctx(
    pqtk_mldsa_param_t param,
    uint8_t *sig,
    size_t *sig_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t rnd[32],
    const uint8_t *sk
) {
    int rc = -1;
    pqtk_test_rng_queue(rnd, 32);
    switch (param) {
        case PQTK_MLDSA_44:
            rc = PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, sk);
            break;
        case PQTK_MLDSA_65:
            rc = PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, sk);
            break;
        case PQTK_MLDSA_87:
            rc = PQCLEAN_MLDSA87_CLEAN_crypto_sign_signature_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, sk);
            break;
    }
    if (rc != 0) {
        pqtk_test_rng_reset();
        return rc;
    }
    if (pqtk_test_rng_finish_exact() != 0) {
        return -1;
    }
    return 0;
}

static int pq_mldsa_verify_ctx(
    pqtk_mldsa_param_t param,
    const uint8_t *sig,
    size_t sig_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *ctx,
    size_t ctx_len,
    const uint8_t *pk
) {
    switch (param) {
        case PQTK_MLDSA_44:
            return PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, pk);
        case PQTK_MLDSA_65:
            return PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, pk);
        case PQTK_MLDSA_87:
            return PQCLEAN_MLDSA87_CLEAN_crypto_sign_verify_ctx(sig, sig_len, msg, msg_len, ctx, ctx_len, pk);
    }
    return -1;
}

static const pqtk_backend_t g_pqclean_backend = {
    .name          = "pqclean",
    .version       = "PQClean 0586a824fc0d (unmodified clean C)",
    .behavior_note = "Raw PQClean omits FIPS 203 §7.2/§7.3 key checks and FIPS 204 internal Alg. 7/8 APIs; "
                     "adapter feeds ML-DSA xi/rnd via test-only randombytes() hook without masking raw behavior.",
    .caps          = PQTK_CAP_FIPS202
                   | PQTK_CAP_MLKEM_KAT
                   | PQTK_CAP_MLDSA_KEYGEN_SEED
                   | PQTK_CAP_MLDSA_SIGN_EXT
                   | PQTK_CAP_MLDSA_VERIFY_EXT,
    .adapter_notes = PQTK_ADAPTER_MLDSA_TEST_RNG_HOOK,

    .sha3_256              = pq_sha3_256,
    .sha3_512              = pq_sha3_512,
    .shake128              = pq_shake128,
    .shake256              = pq_shake256,

    .mlkem_keygen_internal = pq_mlkem_keygen_internal,
    .mlkem_encaps_internal = pq_mlkem_encaps_internal,
    .mlkem_decaps          = pq_mlkem_decaps,
    .mlkem_check_ek        = NULL,
    .mlkem_check_dk        = NULL,

    .mldsa_keygen_seed     = pq_mldsa_keygen_seed,
    .mldsa_sign_ctx        = pq_mldsa_sign_ctx,
    .mldsa_verify_ctx      = pq_mldsa_verify_ctx,
    .mldsa_sign_internal   = NULL,
    .mldsa_verify_internal = NULL
};

const pqtk_backend_t *pqtk_get_backend(void) {
    return &g_pqclean_backend;
}
