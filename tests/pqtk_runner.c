/*
 * pqtk_runner.c — Main verification runner for pq-testkit.
 *
 * Enforces strict separation of:
 *   - Statuses   : PASS, FAIL, SKIP (unsupported API), XFAIL (observed raw non-conformance), ERROR
 *   - Categories : KAT, ROUNDTRIP, NEGATIVE, DIFFERENTIAL
 *   - Raw backend behavior vs adapter disclosures
 *   - Mandatory test profiles (SKIP or XFAIL on any mandatory test fails CI)
 */

#include "pqtk_backend.h"
#include "ref_keccak.h"
#include "test_rng.h"
#include "vec_reader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    ST_PASS  = 0,
    ST_FAIL  = 1,
    ST_SKIP  = 2, /* Unsupported API / not executed */
    ST_XFAIL = 3, /* Observed raw backend non-conformance (executed; never PASS) */
    ST_ERROR = 4,
    ST_COUNT = 5
} status_t;

typedef enum {
    CAT_KAT = 0,
    CAT_ROUNDTRIP = 1,
    CAT_NEGATIVE = 2,
    CAT_DIFFERENTIAL = 3,
    CAT_COUNT = 4
} category_t;

typedef enum {
    PROFILE_PQCLEAN = 0,
    PROFILE_STRICT_ALL = 1,
    PROFILE_NONE = 2
} require_profile_t;

static const char *status_str(status_t s) {
    switch (s) {
        case ST_PASS:  return "PASS";
        case ST_FAIL:  return "FAIL";
        case ST_SKIP:  return "SKIP";
        case ST_XFAIL: return "XFAIL";
        case ST_ERROR: return "ERROR";
        default:       return "ERROR";
    }
}

static const char *cat_str(category_t c) {
    switch (c) {
        case CAT_KAT:          return "KAT";
        case CAT_ROUNDTRIP:    return "ROUNDTRIP";
        case CAT_NEGATIVE:     return "NEGATIVE";
        case CAT_DIFFERENTIAL: return "DIFFERENTIAL";
        default:               return "UNKNOWN";
    }
}

typedef struct {
    int counts[CAT_COUNT][ST_COUNT];
    int total[ST_COUNT];
    int mandatory_violations;
    require_profile_t profile;
} summary_t;

static int is_mandatory_for_pqclean(const char *test_id) {
    /*
     * Mandatory coverage for the default unmodified PQClean backend.
     * Any SKIP, FAIL, or ERROR on these IDs fails CI.
     *
     * Intentionally excluded from pqclean mandatory profile (honestly separated
     * on raw PQClean and enforced under --strict-all):
     *   - mlkem.keycheck.ek.*   (XFAIL: raw PQClean executed & accepted invalid ek, §7.2 omitted)
     *   - mlkem.keycheck.dk.*   (XFAIL: raw PQClean executed & accepted invalid dk, §7.3 omitted)
     *   - mldsa.siggen.int.*    (SKIP: unsupported FIPS 204 Alg. 7 internal API)
     *   - mldsa.verify.int.*    (SKIP: unsupported FIPS 204 Alg. 8 internal API)
     */
    static const char *const mandatory[] = {
        "fips202.sha3_256.kat",
        "fips202.sha3_512.kat",
        "fips202.shake128.kat",
        "fips202.shake256.kat",
        "fips202.differential",
        "mlkem.512.keygen.kat",
        "mlkem.768.keygen.kat",
        "mlkem.1024.keygen.kat",
        "mlkem.512.encaps.kat",
        "mlkem.768.encaps.kat",
        "mlkem.1024.encaps.kat",
        "mlkem.512.decaps.kat",
        "mlkem.768.decaps.kat",
        "mlkem.1024.decaps.kat",
        "mlkem.512.implicit_reject.neg",
        "mlkem.768.implicit_reject.neg",
        "mlkem.1024.implicit_reject.neg",
        "mlkem.512.roundtrip",
        "mlkem.768.roundtrip",
        "mlkem.1024.roundtrip",
        "mlkem.512.mutation.neg",
        "mlkem.768.mutation.neg",
        "mlkem.1024.mutation.neg",
        "mlkem.encaps_decaps.differential",
        "mldsa.44.keygen.kat",
        "mldsa.65.keygen.kat",
        "mldsa.87.keygen.kat",
        "mldsa.44.siggen_ext.kat",
        "mldsa.65.siggen_ext.kat",
        "mldsa.87.siggen_ext.kat",
        "mldsa.44.verify_ext.kat",
        "mldsa.65.verify_ext.kat",
        "mldsa.87.verify_ext.kat",
        "mldsa.44.verify_ext.neg",
        "mldsa.65.verify_ext.neg",
        "mldsa.87.verify_ext.neg",
        "mldsa.44.roundtrip",
        "mldsa.65.roundtrip",
        "mldsa.87.roundtrip",
        "mldsa.44.mutation.neg",
        "mldsa.65.mutation.neg",
        "mldsa.87.mutation.neg",
        "mldsa.sign_verify.differential"
    };
    size_t n = sizeof(mandatory) / sizeof(mandatory[0]);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(test_id, mandatory[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static void record_result(
    summary_t *sum,
    category_t cat,
    const char *test_id,
    status_t st,
    const char *detail
) {
    sum->counts[cat][st]++;
    sum->total[st]++;

    int mandatory = 0;
    if (sum->profile == PROFILE_STRICT_ALL) {
        mandatory = 1;
    } else if (sum->profile == PROFILE_PQCLEAN) {
        mandatory = is_mandatory_for_pqclean(test_id);
    }

    int violation = (mandatory && st != ST_PASS);
    if (violation) {
        sum->mandatory_violations++;
    }

    printf("  [%-5s] [%-12s] %-34s %s%s\n",
           status_str(st),
           cat_str(cat),
           test_id,
           detail ? detail : "",
           violation ? "  <-- MANDATORY VIOLATION" : "");
}

static int parse_mlkem_param(const char *alg, pqtk_mlkem_param_t *out) {
    if (strcmp(alg, "ML-KEM-512") == 0)  { *out = PQTK_MLKEM_512;  return 0; }
    if (strcmp(alg, "ML-KEM-768") == 0)  { *out = PQTK_MLKEM_768;  return 0; }
    if (strcmp(alg, "ML-KEM-1024") == 0) { *out = PQTK_MLKEM_1024; return 0; }
    return -1;
}

static int parse_mldsa_param(const char *alg, pqtk_mldsa_param_t *out) {
    if (strcmp(alg, "ML-DSA-44") == 0) { *out = PQTK_MLDSA_44; return 0; }
    if (strcmp(alg, "ML-DSA-65") == 0) { *out = PQTK_MLDSA_65; return 0; }
    if (strcmp(alg, "ML-DSA-87") == 0) { *out = PQTK_MLDSA_87; return 0; }
    return -1;
}

static int open_vec(const char *vec_dir, const char *rel, FILE **out_fp) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", vec_dir, rel);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    *out_fp = fopen(path, "rb");
    return *out_fp ? 0 : -1;
}

/* ============================================================================
 * 1. FIPS 202 — SHA3-256, SHA3-512, SHAKE128, SHAKE256
 * ============================================================================ */

static void run_fips202_kat(
    const pqtk_backend_t *b,
    const char *vec_dir,
    const char *rel,
    const char *test_id,
    int kind, /* 0=sha3_256, 1=sha3_512, 2=shake128, 3=shake256 */
    summary_t *sum
) {
    int supported = 0;
    if (kind == 0 && b->sha3_256) supported = 1;
    if (kind == 1 && b->sha3_512) supported = 1;
    if (kind == 2 && b->shake128) supported = 1;
    if (kind == 3 && b->shake256) supported = 1;
    if (!supported) {
        record_result(sum, CAT_KAT, test_id, ST_SKIP, "backend function pointer is NULL");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, rel, &fp) != 0) {
        record_result(sum, CAT_KAT, test_id, ST_ERROR, "failed to open vector file");
        return;
    }

    pqtk_vec_record_t rec;
    int r;
    int cases = 0, failures = 0;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        const char *msg_h = pqtk_vec_get(&rec, "msg");
        const char *md_h  = pqtk_vec_get(&rec, "md");
        if (!msg_h || !md_h) {
            pqtk_vec_free(&rec);
            fclose(fp);
            record_result(sum, CAT_KAT, test_id, ST_ERROR, "missing msg/md field");
            return;
        }
        uint8_t *msg = NULL, *exp = NULL;
        size_t msg_len = 0, exp_len = 0;
        if (pqtk_hex_decode_alloc(msg_h, &msg, &msg_len) != 0 ||
            pqtk_hex_decode_alloc(md_h, &exp, &exp_len) != 0) {
            free(msg); free(exp);
            pqtk_vec_free(&rec);
            fclose(fp);
            record_result(sum, CAT_KAT, test_id, ST_ERROR, "hex decode error");
            return;
        }

        uint8_t *got = (uint8_t *)malloc(exp_len ? exp_len : 1);
        if (!got) {
            free(msg); free(exp); pqtk_vec_free(&rec); fclose(fp);
            record_result(sum, CAT_KAT, test_id, ST_ERROR, "oom");
            return;
        }

        int rc = -1;
        if (kind == 0 && exp_len == 32)      rc = b->sha3_256(got, msg, msg_len);
        else if (kind == 1 && exp_len == 64) rc = b->sha3_512(got, msg, msg_len);
        else if (kind == 2)                  rc = b->shake128(got, exp_len, msg, msg_len);
        else if (kind == 3)                  rc = b->shake256(got, exp_len, msg, msg_len);

        if (rc != 0 || memcmp(got, exp, exp_len) != 0) {
            failures++;
        }
        cases++;
        free(got); free(msg); free(exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    if (r < 0 || cases == 0) {
        record_result(sum, CAT_KAT, test_id, ST_ERROR, "vector parse failure or 0 cases");
        return;
    }

    char note[96];
    snprintf(note, sizeof(note), "(%d/%d NIST ACVP vectors)", cases - failures, cases);
    record_result(sum, CAT_KAT, test_id, failures == 0 ? ST_PASS : ST_FAIL, note);
}

static void run_fips202_differential(const pqtk_backend_t *b, summary_t *sum) {
    if (!b->sha3_256 || !b->sha3_512 || !b->shake128 || !b->shake256) {
        record_result(sum, CAT_DIFFERENTIAL, "fips202.differential", ST_SKIP,
                      "backend does not expose all four FIPS 202 functions");
        return;
    }
    static const size_t lens[] = { 0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 513 };
    size_t n_lens = sizeof(lens) / sizeof(lens[0]);
    uint8_t msg[513];
    pqtk_test_rng_seed_stream(0xF1052020ULL);
    pqtk_test_rng_fill_stream(msg, sizeof(msg));

    int checked = 0, failures = 0;
    for (size_t i = 0; i < n_lens; i++) {
        size_t L = lens[i];
        uint8_t a32[32], r32[32], a64[64], r64[64], ax[200], rx[200];

        if (b->sha3_256(a32, msg, L) != 0) failures++;
        pqtk_ref_sha3_256(r32, msg, L);
        if (memcmp(a32, r32, 32) != 0) failures++;
        checked++;

        if (b->sha3_512(a64, msg, L) != 0) failures++;
        pqtk_ref_sha3_512(r64, msg, L);
        if (memcmp(a64, r64, 64) != 0) failures++;
        checked++;

        if (b->shake128(ax, sizeof(ax), msg, L) != 0) failures++;
        pqtk_ref_shake128(rx, sizeof(rx), msg, L);
        if (memcmp(ax, rx, sizeof(ax)) != 0) failures++;
        checked++;

        if (b->shake256(ax, sizeof(ax), msg, L) != 0) failures++;
        pqtk_ref_shake256(rx, sizeof(rx), msg, L);
        if (memcmp(ax, rx, sizeof(ax)) != 0) failures++;
        checked++;
    }
    char note[96];
    snprintf(note, sizeof(note), "(%d/%d backend vs independent Keccak-f[1600])", checked - failures, checked);
    record_result(sum, CAT_DIFFERENTIAL, "fips202.differential", failures == 0 ? ST_PASS : ST_FAIL, note);
}

/* ============================================================================
 * 2. FIPS 203 — ML-KEM-512 / 768 / 1024
 * ============================================================================ */

static void run_mlkem_keygen_kat(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ids[3] = {
        "mlkem.512.keygen.kat", "mlkem.768.keygen.kat", "mlkem.1024.keygen.kat"
    };
    if (!b->mlkem_keygen_internal) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_SKIP, "mlkem_keygen_internal is NULL");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips203/mlkem_keygen.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "failed to open fips203/mlkem_keygen.vec");
        return;
    }

    int cases[3] = {0}, fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mlkem_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *d_h = pqtk_vec_get(&rec, "d");
        const char *z_h = pqtk_vec_get(&rec, "z");
        const char *ek_h = pqtk_vec_get(&rec, "ek");
        const char *dk_h = pqtk_vec_get(&rec, "dk");
        if (!alg || parse_mlkem_param(alg, &p) != 0 || !d_h || !z_h || !ek_h || !dk_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "malformed vector");
            return;
        }
        pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
        uint8_t *d = NULL, *z = NULL, *ek_exp = NULL, *dk_exp = NULL;
        size_t dl = 0, zl = 0, ekl = 0, dkl = 0;
        if (pqtk_hex_decode_alloc(d_h, &d, &dl) != 0 ||
            pqtk_hex_decode_alloc(z_h, &z, &zl) != 0 ||
            pqtk_hex_decode_alloc(ek_h, &ek_exp, &ekl) != 0 ||
            pqtk_hex_decode_alloc(dk_h, &dk_exp, &dkl) != 0 ||
            dl != 32 || zl != 32 || ekl != sz.ek_bytes || dkl != sz.dk_bytes) {
            free(d); free(z); free(ek_exp); free(dk_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "bad field length");
            return;
        }
        uint8_t *ek = (uint8_t *)malloc(sz.ek_bytes);
        uint8_t *dk = (uint8_t *)malloc(sz.dk_bytes);
        if (!ek || !dk) {
            free(ek); free(dk); free(d); free(z); free(ek_exp); free(dk_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "oom");
            return;
        }
        int rc = b->mlkem_keygen_internal(p, ek, dk, d, z);
        if (rc != 0 || memcmp(ek, ek_exp, sz.ek_bytes) != 0 || memcmp(dk, dk_exp, sz.dk_bytes) != 0) {
            fails[p]++;
        }
        cases[p]++;
        free(ek); free(dk); free(d); free(z); free(ek_exp); free(dk_exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        if (r < 0 || cases[i] == 0) {
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "parse error or 0 cases");
        } else {
            char note[64];
            snprintf(note, sizeof(note), "(%d/%d NIST ACVP vectors)", cases[i] - fails[i], cases[i]);
            record_result(sum, CAT_KAT, ids[i], fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
    }
}

static void run_mlkem_encaps_kat(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ids[3] = {
        "mlkem.512.encaps.kat", "mlkem.768.encaps.kat", "mlkem.1024.encaps.kat"
    };
    if (!b->mlkem_encaps_internal) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_SKIP, "mlkem_encaps_internal is NULL");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips203/mlkem_encaps.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "failed to open fips203/mlkem_encaps.vec");
        return;
    }

    int cases[3] = {0}, fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mlkem_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *ek_h = pqtk_vec_get(&rec, "ek");
        const char *m_h  = pqtk_vec_get(&rec, "m");
        const char *c_h  = pqtk_vec_get(&rec, "c");
        const char *k_h  = pqtk_vec_get(&rec, "k");
        if (!alg || parse_mlkem_param(alg, &p) != 0 || !ek_h || !m_h || !c_h || !k_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "malformed vector");
            return;
        }
        pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
        uint8_t *ek = NULL, *m = NULL, *c_exp = NULL, *k_exp = NULL;
        size_t ekl = 0, ml = 0, cl = 0, kl = 0;
        if (pqtk_hex_decode_alloc(ek_h, &ek, &ekl) != 0 ||
            pqtk_hex_decode_alloc(m_h, &m, &ml) != 0 ||
            pqtk_hex_decode_alloc(c_h, &c_exp, &cl) != 0 ||
            pqtk_hex_decode_alloc(k_h, &k_exp, &kl) != 0 ||
            ekl != sz.ek_bytes || ml != 32 || cl != sz.ct_bytes || kl != 32) {
            free(ek); free(m); free(c_exp); free(k_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "bad field length");
            return;
        }
        uint8_t *ct = (uint8_t *)malloc(sz.ct_bytes);
        uint8_t ss[32];
        if (!ct) {
            free(ek); free(m); free(c_exp); free(k_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "oom");
            return;
        }
        int rc = b->mlkem_encaps_internal(p, ct, ss, ek, m);
        if (rc != 0 || memcmp(ct, c_exp, sz.ct_bytes) != 0 || memcmp(ss, k_exp, 32) != 0) {
            fails[p]++;
        }
        cases[p]++;
        free(ct); free(ek); free(m); free(c_exp); free(k_exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        if (r < 0 || cases[i] == 0) {
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "parse error or 0 cases");
        } else {
            char note[64];
            snprintf(note, sizeof(note), "(%d/%d NIST ACVP vectors)", cases[i] - fails[i], cases[i]);
            record_result(sum, CAT_KAT, ids[i], fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
    }
}

static void run_mlkem_decaps_kat(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const valid_ids[3] = {
        "mlkem.512.decaps.kat", "mlkem.768.decaps.kat", "mlkem.1024.decaps.kat"
    };
    static const char *const rej_ids[3] = {
        "mlkem.512.implicit_reject.neg", "mlkem.768.implicit_reject.neg", "mlkem.1024.implicit_reject.neg"
    };
    if (!b->mlkem_decaps) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_KAT, valid_ids[i], ST_SKIP, "mlkem_decaps is NULL");
            record_result(sum, CAT_NEGATIVE, rej_ids[i], ST_SKIP, "mlkem_decaps is NULL");
        }
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips203/mlkem_decaps.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_KAT, valid_ids[i], ST_ERROR, "failed to open fips203/mlkem_decaps.vec");
            record_result(sum, CAT_NEGATIVE, rej_ids[i], ST_ERROR, "failed to open fips203/mlkem_decaps.vec");
        }
        return;
    }

    int v_cases[3] = {0}, v_fails[3] = {0};
    int r_cases[3] = {0}, r_fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mlkem_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *kind = pqtk_vec_get(&rec, "kind");
        const char *dk_h = pqtk_vec_get(&rec, "dk");
        const char *c_h  = pqtk_vec_get(&rec, "c");
        const char *k_h  = pqtk_vec_get(&rec, "k");
        if (!alg || parse_mlkem_param(alg, &p) != 0 || !kind || !dk_h || !c_h || !k_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) {
                record_result(sum, CAT_KAT, valid_ids[i], ST_ERROR, "malformed vector");
                record_result(sum, CAT_NEGATIVE, rej_ids[i], ST_ERROR, "malformed vector");
            }
            return;
        }
        pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
        uint8_t *dk = NULL, *ct = NULL, *k_exp = NULL;
        size_t dkl = 0, cl = 0, kl = 0;
        if (pqtk_hex_decode_alloc(dk_h, &dk, &dkl) != 0 ||
            pqtk_hex_decode_alloc(c_h, &ct, &cl) != 0 ||
            pqtk_hex_decode_alloc(k_h, &k_exp, &kl) != 0 ||
            dkl != sz.dk_bytes || cl != sz.ct_bytes || kl != 32) {
            free(dk); free(ct); free(k_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) {
                record_result(sum, CAT_KAT, valid_ids[i], ST_ERROR, "bad field length");
                record_result(sum, CAT_NEGATIVE, rej_ids[i], ST_ERROR, "bad field length");
            }
            return;
        }
        uint8_t ss[32];
        int rc = b->mlkem_decaps(p, ss, ct, dk);
        int bad = (rc != 0 || memcmp(ss, k_exp, 32) != 0);
        if (strcmp(kind, "valid") == 0) {
            v_cases[p]++; if (bad) v_fails[p]++;
        } else {
            r_cases[p]++; if (bad) r_fails[p]++;
        }
        free(dk); free(ct); free(k_exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        char note[96];
        if (r < 0 || v_cases[i] == 0) {
            record_result(sum, CAT_KAT, valid_ids[i], ST_ERROR, "parse error or 0 cases");
        } else {
            snprintf(note, sizeof(note), "(%d/%d NIST ACVP valid decaps)", v_cases[i] - v_fails[i], v_cases[i]);
            record_result(sum, CAT_KAT, valid_ids[i], v_fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
        if (r < 0 || r_cases[i] == 0) {
            record_result(sum, CAT_NEGATIVE, rej_ids[i], ST_ERROR, "parse error or 0 cases");
        } else {
            snprintf(note, sizeof(note), "(%d/%d NIST ACVP implicit-reject k_bar match)", r_cases[i] - r_fails[i], r_cases[i]);
            record_result(sum, CAT_NEGATIVE, rej_ids[i], r_fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
    }
}

/*
 * FIPS 203 §7.2 (ek modulus check) and §7.3 (dk hash check).
 * Strictly separates raw backend behavior from adapter behavior AND separates
 * unsupported APIs (SKIP) from observed raw non-conformance (XFAIL):
 *  - If backend claims PQTK_CAP_MLKEM_EK_CHECK / DK_CHECK, every valid/invalid
 *    vector MUST match (PASS/FAIL).
 *  - If backend omits the capability and also lacks the raw operation, report
 *    SKIP (unsupported API, not executed).
 *  - If backend omits the capability (like unmodified PQClean) and raw
 *    encaps/decaps accepts invalid keys, report XFAIL (observed raw
 *    non-conformance; NEVER PASS; rejected under --strict-all).
 */
static void run_mlkem_keychecks(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ek_ids[3] = {
        "mlkem.keycheck.ek.512.neg", "mlkem.keycheck.ek.768.neg", "mlkem.keycheck.ek.1024.neg"
    };
    static const char *const dk_ids[3] = {
        "mlkem.keycheck.dk.512.neg", "mlkem.keycheck.dk.768.neg", "mlkem.keycheck.dk.1024.neg"
    };

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips203/mlkem_keycheck.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_ERROR, "failed to open fips203/mlkem_keycheck.vec");
            record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_ERROR, "failed to open fips203/mlkem_keycheck.vec");
        }
        return;
    }

    int ek_cases[3] = {0}, ek_fails[3] = {0}, ek_invalid_total[3] = {0}, ek_raw_accepted_invalid[3] = {0};
    int dk_cases[3] = {0}, dk_fails[3] = {0}, dk_invalid_total[3] = {0}, dk_raw_accepted_invalid[3] = {0};
    int has_ek_cap = (b->caps & PQTK_CAP_MLKEM_EK_CHECK) != 0;
    int has_dk_cap = (b->caps & PQTK_CAP_MLKEM_DK_CHECK) != 0;

    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mlkem_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *chk = pqtk_vec_get(&rec, "check");
        const char *exp_s = pqtk_vec_get(&rec, "expected");
        const char *key_h = pqtk_vec_get(&rec, "key");
        if (!alg || parse_mlkem_param(alg, &p) != 0 || !chk || !exp_s || !key_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) {
                record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_ERROR, "malformed keycheck vector");
                record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_ERROR, "malformed keycheck vector");
            }
            return;
        }
        pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
        uint8_t *key = NULL;
        size_t key_len = 0;
        if (pqtk_hex_decode_alloc(key_h, &key, &key_len) != 0) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) {
                record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_ERROR, "hex error");
                record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_ERROR, "hex error");
            }
            return;
        }
        int want_valid = (strcmp(exp_s, "valid") == 0);

        if (strcmp(chk, "encapsulationKeyCheck") == 0) {
            ek_cases[p]++;
            if (!want_valid) ek_invalid_total[p]++;
            int rc = -1;
            if (b->mlkem_check_ek) {
                rc = b->mlkem_check_ek(p, key, key_len);
            } else if (b->mlkem_encaps_internal && key_len == sz.ek_bytes) {
                uint8_t *ct = (uint8_t *)malloc(sz.ct_bytes);
                uint8_t ss[32], m[32];
                memset(m, 0x42, sizeof(m));
                if (ct) {
                    rc = b->mlkem_encaps_internal(p, ct, ss, key, m);
                    free(ct);
                }
            }
            int got_valid = (rc == 0);
            if (!want_valid && got_valid) {
                ek_raw_accepted_invalid[p]++;
            }
            if (got_valid != want_valid) {
                ek_fails[p]++;
            }
        } else if (strcmp(chk, "decapsulationKeyCheck") == 0) {
            dk_cases[p]++;
            if (!want_valid) dk_invalid_total[p]++;
            int rc = -1;
            if (b->mlkem_check_dk) {
                rc = b->mlkem_check_dk(p, key, key_len);
            } else if (b->mlkem_decaps && key_len == sz.dk_bytes) {
                uint8_t *ct = (uint8_t *)calloc(1, sz.ct_bytes);
                uint8_t ss[32];
                if (ct) {
                    rc = b->mlkem_decaps(p, ss, ct, key);
                    free(ct);
                }
            }
            int got_valid = (rc == 0);
            if (!want_valid && got_valid) {
                dk_raw_accepted_invalid[p]++;
            }
            if (got_valid != want_valid) {
                dk_fails[p]++;
            }
        }
        free(key);
        pqtk_vec_free(&rec);
    }
    fclose(fp);

    for (int i = 0; i < 3; i++) {
        char note[180];
        if (r < 0 || ek_cases[i] == 0) {
            record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_ERROR, "parse error or 0 cases");
        } else if (!has_ek_cap) {
            if (!b->mlkem_encaps_internal) {
                record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_SKIP,
                              "unsupported API: mlkem_check_ek and mlkem_encaps_internal are NULL");
            } else if (ek_raw_accepted_invalid[i] > 0) {
                snprintf(note, sizeof(note),
                         "observed raw non-conformance: FIPS 203 §7.2 omitted (raw accepted %d/%d invalid ek; adapter did not mask)",
                         ek_raw_accepted_invalid[i], ek_invalid_total[i]);
                record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_XFAIL, note);
            } else {
                record_result(sum, CAT_NEGATIVE, ek_ids[i], ST_SKIP,
                              "PQTK_CAP_MLKEM_EK_CHECK unset");
            }
        } else {
            snprintf(note, sizeof(note), "(%d/%d ACVP+Wycheproof §7.2 checks)", ek_cases[i] - ek_fails[i], ek_cases[i]);
            record_result(sum, CAT_NEGATIVE, ek_ids[i], ek_fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }

        if (r < 0 || dk_cases[i] == 0) {
            record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_ERROR, "parse error or 0 cases");
        } else if (!has_dk_cap) {
            if (!b->mlkem_decaps) {
                record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_SKIP,
                              "unsupported API: mlkem_check_dk and mlkem_decaps are NULL");
            } else if (dk_raw_accepted_invalid[i] > 0) {
                snprintf(note, sizeof(note),
                         "observed raw non-conformance: FIPS 203 §7.3 omitted (raw accepted %d/%d invalid dk; adapter did not mask)",
                         dk_raw_accepted_invalid[i], dk_invalid_total[i]);
                record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_XFAIL, note);
            } else {
                record_result(sum, CAT_NEGATIVE, dk_ids[i], ST_SKIP,
                              "PQTK_CAP_MLKEM_DK_CHECK unset");
            }
        } else {
            snprintf(note, sizeof(note), "(%d/%d ACVP §7.3 checks)", dk_cases[i] - dk_fails[i], dk_cases[i]);
            record_result(sum, CAT_NEGATIVE, dk_ids[i], dk_fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
    }
}

static void run_mlkem_roundtrip_and_mutation(const pqtk_backend_t *b, summary_t *sum) {
    static const char *const rt_ids[3] = {
        "mlkem.512.roundtrip", "mlkem.768.roundtrip", "mlkem.1024.roundtrip"
    };
    static const char *const mut_ids[3] = {
        "mlkem.512.mutation.neg", "mlkem.768.mutation.neg", "mlkem.1024.mutation.neg"
    };
    if (!b->mlkem_keygen_internal || !b->mlkem_encaps_internal || !b->mlkem_decaps) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_ROUNDTRIP, rt_ids[i], ST_SKIP, "missing ML-KEM function pointer");
            record_result(sum, CAT_NEGATIVE, mut_ids[i], ST_SKIP, "missing ML-KEM function pointer");
        }
        record_result(sum, CAT_DIFFERENTIAL, "mlkem.encaps_decaps.differential", ST_SKIP,
                      "missing ML-KEM function pointer");
        return;
    }

    pqtk_test_rng_seed_stream(0x2035127681024ULL);
    int diff_ok = 0, diff_total = 0;

    for (int i = 0; i < 3; i++) {
        pqtk_mlkem_param_t p = (pqtk_mlkem_param_t)i;
        pqtk_mlkem_sizes_t sz = pqtk_mlkem_sizes(p);
        uint8_t d[32], z[32], m[32], ss_enc[32], ss_dec[32], ss_rej1[32], ss_rej2[32];
        pqtk_test_rng_fill_stream(d, 32);
        pqtk_test_rng_fill_stream(z, 32);
        pqtk_test_rng_fill_stream(m, 32);

        uint8_t *ek = (uint8_t *)malloc(sz.ek_bytes);
        uint8_t *dk = (uint8_t *)malloc(sz.dk_bytes);
        uint8_t *ct = (uint8_t *)malloc(sz.ct_bytes);
        if (!ek || !dk || !ct) {
            free(ek); free(dk); free(ct);
            record_result(sum, CAT_ROUNDTRIP, rt_ids[i], ST_ERROR, "oom");
            record_result(sum, CAT_NEGATIVE, mut_ids[i], ST_ERROR, "oom");
            continue;
        }

        int rc1 = b->mlkem_keygen_internal(p, ek, dk, d, z);
        int rc2 = b->mlkem_encaps_internal(p, ct, ss_enc, ek, m);
        int rc3 = b->mlkem_decaps(p, ss_dec, ct, dk);
        int rt_pass = (rc1 == 0 && rc2 == 0 && rc3 == 0 && memcmp(ss_enc, ss_dec, 32) == 0);
        record_result(sum, CAT_ROUNDTRIP, rt_ids[i], rt_pass ? ST_PASS : ST_FAIL,
                      rt_pass ? "(KeyGen -> Encaps -> Decaps shared secret match)" : "round-trip mismatch");

        /* 1-bit ciphertext mutation must yield deterministic implicit rejection key != ss_enc */
        ct[0] ^= 0x01u;
        int rc4 = b->mlkem_decaps(p, ss_rej1, ct, dk);
        int rc5 = b->mlkem_decaps(p, ss_rej2, ct, dk);
        int mut_pass = (rc4 == 0 && rc5 == 0 &&
                        memcmp(ss_rej1, ss_enc, 32) != 0 &&
                        memcmp(ss_rej1, ss_rej2, 32) == 0);
        record_result(sum, CAT_NEGATIVE, mut_ids[i], mut_pass ? ST_PASS : ST_FAIL,
                      mut_pass ? "(1-bit ct flip -> deterministic implicit rejection)" : "implicit reject check failed");

        /* Differential check: FIPS 203 §7.1 implicit reject must equal SHAKE256(z || ct) via independent Keccak */
        uint8_t *z_ct = (uint8_t *)malloc(32 + sz.ct_bytes);
        if (z_ct) {
            uint8_t expected_rej[32];
            memcpy(z_ct, z, 32);
            memcpy(z_ct + 32, ct, sz.ct_bytes);
            pqtk_ref_shake256(expected_rej, 32, z_ct, 32 + sz.ct_bytes);
            diff_total++;
            if (rc4 == 0 && memcmp(ss_rej1, expected_rej, 32) == 0) {
                diff_ok++;
            }
            free(z_ct);
        }

        free(ek); free(dk); free(ct);
    }

    char note[96];
    snprintf(note, sizeof(note), "(%d/%d ML-KEM implicit-reject J(z||ct) vs independent SHAKE256)", diff_ok, diff_total);
    record_result(sum, CAT_DIFFERENTIAL, "mlkem.encaps_decaps.differential",
                  (diff_total == 3 && diff_ok == 3) ? ST_PASS : ST_FAIL, note);
}

/* ============================================================================
 * 3. FIPS 204 — ML-DSA-44 / 65 / 87
 * ============================================================================ */

static void run_mldsa_keygen_kat(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ids[3] = {
        "mldsa.44.keygen.kat", "mldsa.65.keygen.kat", "mldsa.87.keygen.kat"
    };
    if (!b->mldsa_keygen_seed) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_SKIP, "mldsa_keygen_seed is NULL");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips204/mldsa_keygen.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "failed to open fips204/mldsa_keygen.vec");
        return;
    }

    int cases[3] = {0}, fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mldsa_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *seed_h = pqtk_vec_get(&rec, "seed");
        const char *pk_h = pqtk_vec_get(&rec, "pk");
        const char *sk_h = pqtk_vec_get(&rec, "sk");
        if (!alg || parse_mldsa_param(alg, &p) != 0 || !seed_h || !pk_h || !sk_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "malformed vector");
            return;
        }
        pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
        uint8_t *seed = NULL, *pk_exp = NULL, *sk_exp = NULL;
        size_t sl = 0, pkl = 0, skl = 0;
        if (pqtk_hex_decode_alloc(seed_h, &seed, &sl) != 0 ||
            pqtk_hex_decode_alloc(pk_h, &pk_exp, &pkl) != 0 ||
            pqtk_hex_decode_alloc(sk_h, &sk_exp, &skl) != 0 ||
            sl != 32 || pkl != sz.pk_bytes || skl != sz.sk_bytes) {
            free(seed); free(pk_exp); free(sk_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "bad field length");
            return;
        }
        uint8_t *pk = (uint8_t *)malloc(sz.pk_bytes);
        uint8_t *sk = (uint8_t *)malloc(sz.sk_bytes);
        if (!pk || !sk) {
            free(pk); free(sk); free(seed); free(pk_exp); free(sk_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "oom");
            return;
        }
        int rc = b->mldsa_keygen_seed(p, pk, sk, seed);
        if (rc != 0 || memcmp(pk, pk_exp, sz.pk_bytes) != 0 || memcmp(sk, sk_exp, sz.sk_bytes) != 0) {
            fails[p]++;
        }
        cases[p]++;
        free(pk); free(sk); free(seed); free(pk_exp); free(sk_exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    const char *rng_note = (b->adapter_notes & PQTK_ADAPTER_MLDSA_TEST_RNG_HOOK)
                               ? " via test-RNG seed hook"
                               : " native derand";
    for (int i = 0; i < 3; i++) {
        if (r < 0 || cases[i] == 0) {
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "parse error or 0 cases");
        } else {
            char note[96];
            snprintf(note, sizeof(note), "(%d/%d NIST ACVP vectors%s)", cases[i] - fails[i], cases[i], rng_note);
            record_result(sum, CAT_KAT, ids[i], fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
    }
}

static void run_mldsa_siggen_ext_kat(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ids[3] = {
        "mldsa.44.siggen_ext.kat", "mldsa.65.siggen_ext.kat", "mldsa.87.siggen_ext.kat"
    };
    if (!b->mldsa_sign_ctx) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_SKIP, "mldsa_sign_ctx is NULL");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips204/mldsa_siggen_ext.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "failed to open fips204/mldsa_siggen_ext.vec");
        return;
    }

    int cases[3] = {0}, fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mldsa_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *sk_h = pqtk_vec_get(&rec, "sk");
        const char *ctx_h = pqtk_vec_get(&rec, "ctx");
        const char *rnd_h = pqtk_vec_get(&rec, "rnd");
        const char *msg_h = pqtk_vec_get(&rec, "msg");
        const char *sig_h = pqtk_vec_get(&rec, "sig");
        if (!alg || parse_mldsa_param(alg, &p) != 0 || !sk_h || !ctx_h || !rnd_h || !msg_h || !sig_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "malformed vector");
            return;
        }
        pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
        uint8_t *sk = NULL, *ctx = NULL, *rnd = NULL, *msg = NULL, *sig_exp = NULL;
        size_t skl = 0, ctxl = 0, rndl = 0, msgl = 0, sigl = 0;
        if (pqtk_hex_decode_alloc(sk_h, &sk, &skl) != 0 ||
            pqtk_hex_decode_alloc(ctx_h, &ctx, &ctxl) != 0 ||
            pqtk_hex_decode_alloc(rnd_h, &rnd, &rndl) != 0 ||
            pqtk_hex_decode_alloc(msg_h, &msg, &msgl) != 0 ||
            pqtk_hex_decode_alloc(sig_h, &sig_exp, &sigl) != 0 ||
            skl != sz.sk_bytes || rndl != 32 || sigl != sz.sig_bytes) {
            free(sk); free(ctx); free(rnd); free(msg); free(sig_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "bad field length");
            return;
        }
        uint8_t *sig = (uint8_t *)malloc(sz.sig_bytes);
        size_t out_sig_len = 0;
        if (!sig) {
            free(sk); free(ctx); free(rnd); free(msg); free(sig_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "oom");
            return;
        }
        int rc = b->mldsa_sign_ctx(p, sig, &out_sig_len, msg, msgl, ctx, ctxl, rnd, sk);
        if (rc != 0 || out_sig_len != sz.sig_bytes || memcmp(sig, sig_exp, sz.sig_bytes) != 0) {
            fails[p]++;
        }
        cases[p]++;
        free(sig); free(sk); free(ctx); free(rnd); free(msg); free(sig_exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        if (r < 0 || cases[i] == 0) {
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "parse error or 0 cases");
        } else {
            char note[112];
            snprintf(note, sizeof(note), "(%d/%d ACVP external pure: deterministic + hedged w/ ctx)",
                     cases[i] - fails[i], cases[i]);
            record_result(sum, CAT_KAT, ids[i], fails[i] == 0 ? ST_PASS : ST_FAIL, note);
        }
    }
}

static void run_mldsa_siggen_int_kat(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ids[3] = {
        "mldsa.siggen.int.44.kat", "mldsa.siggen.int.65.kat", "mldsa.siggen.int.87.kat"
    };
    if (!b->mldsa_sign_internal) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_SKIP,
                          "backend omits FIPS 204 Alg. 7 Sign_internal (not force-mapped to external ctx API)");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips204/mldsa_siggen_int.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "failed to open fips204/mldsa_siggen_int.vec");
        return;
    }

    int cases[3] = {0}, fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mldsa_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *sk_h = pqtk_vec_get(&rec, "sk");
        const char *rnd_h = pqtk_vec_get(&rec, "rnd");
        const char *msg_h = pqtk_vec_get(&rec, "msg");
        const char *sig_h = pqtk_vec_get(&rec, "sig");
        if (!alg || parse_mldsa_param(alg, &p) != 0 || !sk_h || !rnd_h || !msg_h || !sig_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "malformed vector");
            return;
        }
        pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
        uint8_t *sk = NULL, *rnd = NULL, *msg = NULL, *sig_exp = NULL;
        size_t skl = 0, rndl = 0, msgl = 0, sigl = 0;
        if (pqtk_hex_decode_alloc(sk_h, &sk, &skl) != 0 ||
            pqtk_hex_decode_alloc(rnd_h, &rnd, &rndl) != 0 ||
            pqtk_hex_decode_alloc(msg_h, &msg, &msgl) != 0 ||
            pqtk_hex_decode_alloc(sig_h, &sig_exp, &sigl) != 0 ||
            skl != sz.sk_bytes || rndl != 32 || sigl != sz.sig_bytes) {
            free(sk); free(rnd); free(msg); free(sig_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "bad field length");
            return;
        }
        uint8_t *sig = (uint8_t *)malloc(sz.sig_bytes);
        size_t out_sig_len = 0;
        if (!sig) {
            free(sk); free(rnd); free(msg); free(sig_exp);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "oom");
            return;
        }
        int rc = b->mldsa_sign_internal(p, sig, &out_sig_len, msg, msgl, rnd, sk);
        if (rc != 0 || out_sig_len != sz.sig_bytes || memcmp(sig, sig_exp, sz.sig_bytes) != 0) {
            fails[p]++;
        }
        cases[p]++;
        free(sig); free(sk); free(rnd); free(msg); free(sig_exp);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        char note[80];
        snprintf(note, sizeof(note), "(%d/%d ACVP internal Alg. 7 vectors)", cases[i] - fails[i], cases[i]);
        record_result(sum, CAT_KAT, ids[i], (r >= 0 && cases[i] > 0 && fails[i] == 0) ? ST_PASS : ST_FAIL, note);
    }
}

static void run_mldsa_verify_ext(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const pos_ids[3] = {
        "mldsa.44.verify_ext.kat", "mldsa.65.verify_ext.kat", "mldsa.87.verify_ext.kat"
    };
    static const char *const neg_ids[3] = {
        "mldsa.44.verify_ext.neg", "mldsa.65.verify_ext.neg", "mldsa.87.verify_ext.neg"
    };
    if (!b->mldsa_verify_ctx) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_KAT, pos_ids[i], ST_SKIP, "mldsa_verify_ctx is NULL");
            record_result(sum, CAT_NEGATIVE, neg_ids[i], ST_SKIP, "mldsa_verify_ctx is NULL");
        }
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips204/mldsa_verify_ext.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_KAT, pos_ids[i], ST_ERROR, "failed to open fips204/mldsa_verify_ext.vec");
            record_result(sum, CAT_NEGATIVE, neg_ids[i], ST_ERROR, "failed to open fips204/mldsa_verify_ext.vec");
        }
        return;
    }

    int p_cases[3] = {0}, p_fails[3] = {0};
    int n_cases[3] = {0}, n_fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mldsa_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *exp_s = pqtk_vec_get(&rec, "expected");
        const char *pk_h = pqtk_vec_get(&rec, "pk");
        const char *ctx_h = pqtk_vec_get(&rec, "ctx");
        const char *msg_h = pqtk_vec_get(&rec, "msg");
        const char *sig_h = pqtk_vec_get(&rec, "sig");
        if (!alg || parse_mldsa_param(alg, &p) != 0 || !exp_s || !pk_h || !ctx_h || !msg_h || !sig_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) {
                record_result(sum, CAT_KAT, pos_ids[i], ST_ERROR, "malformed vector");
                record_result(sum, CAT_NEGATIVE, neg_ids[i], ST_ERROR, "malformed vector");
            }
            return;
        }
        pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
        uint8_t *pk = NULL, *ctx = NULL, *msg = NULL, *sig = NULL;
        size_t pkl = 0, ctxl = 0, msgl = 0, sigl = 0;
        if (pqtk_hex_decode_alloc(pk_h, &pk, &pkl) != 0 ||
            pqtk_hex_decode_alloc(ctx_h, &ctx, &ctxl) != 0 ||
            pqtk_hex_decode_alloc(msg_h, &msg, &msgl) != 0 ||
            pqtk_hex_decode_alloc(sig_h, &sig, &sigl) != 0 ||
            pkl != sz.pk_bytes) {
            free(pk); free(ctx); free(msg); free(sig);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) {
                record_result(sum, CAT_KAT, pos_ids[i], ST_ERROR, "bad field length");
                record_result(sum, CAT_NEGATIVE, neg_ids[i], ST_ERROR, "bad field length");
            }
            return;
        }
        int want_valid = (strcmp(exp_s, "valid") == 0);
        int rc = b->mldsa_verify_ctx(p, sig, sigl, msg, msgl, ctx, ctxl, pk);
        int got_valid = (rc == 0);
        if (want_valid) {
            p_cases[p]++; if (!got_valid) p_fails[p]++;
        } else {
            n_cases[p]++; if (got_valid) n_fails[p]++;
        }
        free(pk); free(ctx); free(msg); free(sig);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        char note[96];
        snprintf(note, sizeof(note), "(%d/%d ACVP+Wycheproof valid signatures)", p_cases[i] - p_fails[i], p_cases[i]);
        record_result(sum, CAT_KAT, pos_ids[i],
                      (r >= 0 && p_cases[i] > 0 && p_fails[i] == 0) ? ST_PASS : ST_FAIL, note);
        snprintf(note, sizeof(note), "(%d/%d ACVP+Wycheproof invalid sigs/ctx rejected)", n_cases[i] - n_fails[i], n_cases[i]);
        record_result(sum, CAT_NEGATIVE, neg_ids[i],
                      (r >= 0 && n_cases[i] > 0 && n_fails[i] == 0) ? ST_PASS : ST_FAIL, note);
    }
}

static void run_mldsa_verify_int(const pqtk_backend_t *b, const char *vec_dir, summary_t *sum) {
    static const char *const ids[3] = {
        "mldsa.verify.int.44.kat", "mldsa.verify.int.65.kat", "mldsa.verify.int.87.kat"
    };
    if (!b->mldsa_verify_internal) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_SKIP,
                          "backend omits FIPS 204 Alg. 8 Verify_internal (not force-mapped to external ctx API)");
        return;
    }

    FILE *fp = NULL;
    if (open_vec(vec_dir, "fips204/mldsa_verify_int.vec", &fp) != 0) {
        for (int i = 0; i < 3; i++)
            record_result(sum, CAT_KAT, ids[i], ST_ERROR, "failed to open fips204/mldsa_verify_int.vec");
        return;
    }

    int cases[3] = {0}, fails[3] = {0};
    pqtk_vec_record_t rec;
    int r;
    while ((r = pqtk_vec_next(fp, &rec)) == 1) {
        pqtk_mldsa_param_t p;
        const char *alg = pqtk_vec_get(&rec, "alg");
        const char *exp_s = pqtk_vec_get(&rec, "expected");
        const char *pk_h = pqtk_vec_get(&rec, "pk");
        const char *msg_h = pqtk_vec_get(&rec, "msg");
        const char *sig_h = pqtk_vec_get(&rec, "sig");
        if (!alg || parse_mldsa_param(alg, &p) != 0 || !exp_s || !pk_h || !msg_h || !sig_h) {
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "malformed vector");
            return;
        }
        uint8_t *pk = NULL, *msg = NULL, *sig = NULL;
        size_t pkl = 0, msgl = 0, sigl = 0;
        if (pqtk_hex_decode_alloc(pk_h, &pk, &pkl) != 0 ||
            pqtk_hex_decode_alloc(msg_h, &msg, &msgl) != 0 ||
            pqtk_hex_decode_alloc(sig_h, &sig, &sigl) != 0) {
            free(pk); free(msg); free(sig);
            pqtk_vec_free(&rec); fclose(fp);
            for (int i = 0; i < 3; i++) record_result(sum, CAT_KAT, ids[i], ST_ERROR, "hex error");
            return;
        }
        int want_valid = (strcmp(exp_s, "valid") == 0);
        int rc = b->mldsa_verify_internal(p, sig, sigl, msg, msgl, pk);
        if ((rc == 0) != want_valid) fails[p]++;
        cases[p]++;
        free(pk); free(msg); free(sig);
        pqtk_vec_free(&rec);
    }
    fclose(fp);
    for (int i = 0; i < 3; i++) {
        char note[80];
        snprintf(note, sizeof(note), "(%d/%d ACVP internal Alg. 8 vectors)", cases[i] - fails[i], cases[i]);
        record_result(sum, CAT_KAT, ids[i], (r >= 0 && cases[i] > 0 && fails[i] == 0) ? ST_PASS : ST_FAIL, note);
    }
}

static void run_mldsa_roundtrip_and_mutation(const pqtk_backend_t *b, summary_t *sum) {
    static const char *const rt_ids[3] = {
        "mldsa.44.roundtrip", "mldsa.65.roundtrip", "mldsa.87.roundtrip"
    };
    static const char *const mut_ids[3] = {
        "mldsa.44.mutation.neg", "mldsa.65.mutation.neg", "mldsa.87.mutation.neg"
    };
    if (!b->mldsa_keygen_seed || !b->mldsa_sign_ctx || !b->mldsa_verify_ctx) {
        for (int i = 0; i < 3; i++) {
            record_result(sum, CAT_ROUNDTRIP, rt_ids[i], ST_SKIP, "missing ML-DSA external function pointer");
            record_result(sum, CAT_NEGATIVE, mut_ids[i], ST_SKIP, "missing ML-DSA external function pointer");
        }
        record_result(sum, CAT_DIFFERENTIAL, "mldsa.sign_verify.differential", ST_SKIP,
                      "missing ML-DSA external function pointer");
        return;
    }

    pqtk_test_rng_seed_stream(0x204446587ULL);
    int diff_ok = 0, diff_total = 0;

    for (int i = 0; i < 3; i++) {
        pqtk_mldsa_param_t p = (pqtk_mldsa_param_t)i;
        pqtk_mldsa_sizes_t sz = pqtk_mldsa_sizes(p);
        uint8_t xi[32], rnd_zero[32], rnd_hedged[32];
        pqtk_test_rng_fill_stream(xi, 32);
        memset(rnd_zero, 0, 32);
        pqtk_test_rng_fill_stream(rnd_hedged, 32);

        uint8_t msg[48];
        memcpy(msg, "pq-testkit ML-DSA round-trip verification msg!!", 48);
        const uint8_t ctx[] = "pqtk-ctx";
        const uint8_t bad_ctx[] = "pqtk-BAD";

        uint8_t *pk = (uint8_t *)malloc(sz.pk_bytes);
        uint8_t *sk = (uint8_t *)malloc(sz.sk_bytes);
        uint8_t *sig1 = (uint8_t *)malloc(sz.sig_bytes);
        uint8_t *sig2 = (uint8_t *)malloc(sz.sig_bytes);
        uint8_t *sig_h = (uint8_t *)malloc(sz.sig_bytes);
        if (!pk || !sk || !sig1 || !sig2 || !sig_h) {
            free(pk); free(sk); free(sig1); free(sig2); free(sig_h);
            record_result(sum, CAT_ROUNDTRIP, rt_ids[i], ST_ERROR, "oom");
            record_result(sum, CAT_NEGATIVE, mut_ids[i], ST_ERROR, "oom");
            continue;
        }

        size_t sl1 = 0, sl2 = 0, slh = 0;
        int rc_kg = b->mldsa_keygen_seed(p, pk, sk, xi);
        int rc_s1 = b->mldsa_sign_ctx(p, sig1, &sl1, msg, sizeof(msg), ctx, sizeof(ctx) - 1, rnd_zero, sk);
        int rc_v1 = b->mldsa_verify_ctx(p, sig1, sl1, msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk);
        int rt_ok = (rc_kg == 0 && rc_s1 == 0 && sl1 == sz.sig_bytes && rc_v1 == 0);
        record_result(sum, CAT_ROUNDTRIP, rt_ids[i], rt_ok ? ST_PASS : ST_FAIL,
                      rt_ok ? "(KeyGen -> Sign(ctx) -> Verify(ctx) accepted)" : "round-trip failed");

        /* Negative mutations: 1-bit sig flip, 1-bit msg flip, wrong ctx, ctx>255 */
        sig1[0] ^= 0x01u;
        int bad_sig = b->mldsa_verify_ctx(p, sig1, sl1, msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk);
        sig1[0] ^= 0x01u;

        msg[0] ^= 0x01u;
        int bad_msg = b->mldsa_verify_ctx(p, sig1, sl1, msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk);
        msg[0] ^= 0x01u;

        int bad_c = b->mldsa_verify_ctx(p, sig1, sl1, msg, sizeof(msg), bad_ctx, sizeof(bad_ctx) - 1, pk);

        uint8_t long_ctx[256];
        memset(long_ctx, 0xAA, sizeof(long_ctx));
        int bad_lctx = b->mldsa_sign_ctx(p, sig2, &sl2, msg, sizeof(msg), long_ctx, 256, rnd_zero, sk);

        int mut_ok = (bad_sig != 0 && bad_msg != 0 && bad_c != 0 && bad_lctx != 0);
        record_result(sum, CAT_NEGATIVE, mut_ids[i], mut_ok ? ST_PASS : ST_FAIL,
                      mut_ok ? "(sig flip, msg flip, wrong ctx, ctx>255 all rejected)" : "mutation accepted");

        /* Differential determinism/hedged property: same rnd=0 -> identical sig; hedged rnd != 0 -> distinct valid sig */
        int rc_s2 = b->mldsa_sign_ctx(p, sig2, &sl2, msg, sizeof(msg), ctx, sizeof(ctx) - 1, rnd_zero, sk);
        int rc_sh = b->mldsa_sign_ctx(p, sig_h, &slh, msg, sizeof(msg), ctx, sizeof(ctx) - 1, rnd_hedged, sk);
        int rc_vh = b->mldsa_verify_ctx(p, sig_h, slh, msg, sizeof(msg), ctx, sizeof(ctx) - 1, pk);
        diff_total++;
        if (rc_s1 == 0 && rc_s2 == 0 && rc_sh == 0 && rc_vh == 0 &&
            sl1 == sl2 && memcmp(sig1, sig2, sl1) == 0 &&
            memcmp(sig1, sig_h, sl1) != 0) {
            diff_ok++;
        }

        free(pk); free(sk); free(sig1); free(sig2); free(sig_h);
    }

    char note[96];
    snprintf(note, sizeof(note), "(%d/%d deterministic repeatability & hedged divergence verified)", diff_ok, diff_total);
    record_result(sum, CAT_DIFFERENTIAL, "mldsa.sign_verify.differential",
                  (diff_total == 3 && diff_ok == 3) ? ST_PASS : ST_FAIL, note);
}

int main(int argc, char **argv) {
    const char *vec_dir = "vectors";
    require_profile_t profile = PROFILE_PQCLEAN;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--vectors") == 0 && i + 1 < argc) {
            vec_dir = argv[++i];
        } else if (strcmp(argv[i], "--require-profile=pqclean") == 0) {
            profile = PROFILE_PQCLEAN;
        } else if (strcmp(argv[i], "--strict-all") == 0) {
            profile = PROFILE_STRICT_ALL;
        } else if (strcmp(argv[i], "--no-mandatory") == 0) {
            profile = PROFILE_NONE;
        } else {
            fprintf(stderr, "Usage: %s [--vectors DIR] [--require-profile=pqclean | --strict-all | --no-mandatory]\n", argv[0]);
            return 2;
        }
    }

    const pqtk_backend_t *b = pqtk_get_backend();
    summary_t sum;
    memset(&sum, 0, sizeof(sum));
    sum.profile = profile;

    printf("===============================================================================\n");
    printf("pq-testkit v0.1 — Post-Quantum Cryptography Verification Runner\n");
    printf("===============================================================================\n");
    printf("Backend         : %s (%s)\n", b->name, b->version);
    printf("Raw caps mask   : 0x%02x  (ek_check=%s, dk_check=%s, mldsa_internal=%s)\n",
           b->caps,
           (b->caps & PQTK_CAP_MLKEM_EK_CHECK) ? "yes" : "NO",
           (b->caps & PQTK_CAP_MLKEM_DK_CHECK) ? "yes" : "NO",
           (b->caps & PQTK_CAP_MLDSA_INTERNAL) ? "yes" : "NO");
    printf("Adapter notes   : %s\n",
           (b->adapter_notes & PQTK_ADAPTER_MLDSA_TEST_RNG_HOOK)
               ? "ML-DSA xi/rnd fed via test-only randombytes() hook"
               : "direct native APIs");
    printf("Disclosure      : %s\n", b->behavior_note ? b->behavior_note : "(none)");
    printf("Profile         : %s\n",
           profile == PROFILE_PQCLEAN ? "require-profile=pqclean"
           : (profile == PROFILE_STRICT_ALL ? "strict-all (any SKIP or XFAIL fails)" : "no-mandatory"));
    printf("-------------------------------------------------------------------------------\n");

    /* FIPS 202 */
    run_fips202_kat(b, vec_dir, "fips202/sha3_256.vec", "fips202.sha3_256.kat", 0, &sum);
    run_fips202_kat(b, vec_dir, "fips202/sha3_512.vec", "fips202.sha3_512.kat", 1, &sum);
    run_fips202_kat(b, vec_dir, "fips202/shake128.vec", "fips202.shake128.kat", 2, &sum);
    run_fips202_kat(b, vec_dir, "fips202/shake256.vec", "fips202.shake256.kat", 3, &sum);
    run_fips202_differential(b, &sum);

    /* FIPS 203 (ML-KEM) */
    run_mlkem_keygen_kat(b, vec_dir, &sum);
    run_mlkem_encaps_kat(b, vec_dir, &sum);
    run_mlkem_decaps_kat(b, vec_dir, &sum);
    run_mlkem_keychecks(b, vec_dir, &sum);
    run_mlkem_roundtrip_and_mutation(b, &sum);

    /* FIPS 204 (ML-DSA) */
    run_mldsa_keygen_kat(b, vec_dir, &sum);
    run_mldsa_siggen_ext_kat(b, vec_dir, &sum);
    run_mldsa_siggen_int_kat(b, vec_dir, &sum);
    run_mldsa_verify_ext(b, vec_dir, &sum);
    run_mldsa_verify_int(b, vec_dir, &sum);
    run_mldsa_roundtrip_and_mutation(b, &sum);

    printf("-------------------------------------------------------------------------------\n");
    printf("Category Summary:\n");
    for (int c = 0; c < CAT_COUNT; c++) {
        printf("  %-13s : PASS=%-2d  FAIL=%-2d  SKIP=%-2d  XFAIL=%-2d  ERROR=%-2d\n",
               cat_str((category_t)c),
               sum.counts[c][ST_PASS],
               sum.counts[c][ST_FAIL],
               sum.counts[c][ST_SKIP],
               sum.counts[c][ST_XFAIL],
               sum.counts[c][ST_ERROR]);
    }
    printf("-------------------------------------------------------------------------------\n");
    printf("TOTAL           : PASS=%d  FAIL=%d  SKIP=%d  XFAIL=%d  ERROR=%d  MANDATORY_VIOLATIONS=%d\n",
           sum.total[ST_PASS], sum.total[ST_FAIL], sum.total[ST_SKIP], sum.total[ST_XFAIL], sum.total[ST_ERROR],
           sum.mandatory_violations);
    printf("Legend          : SKIP=unsupported API (not run); XFAIL=observed raw non-conformance (never PASS)\n");
    printf("===============================================================================\n");

    if (sum.total[ST_FAIL] > 0 || sum.total[ST_ERROR] > 0 || sum.mandatory_violations > 0) {
        return 1;
    }
    return 0;
}
