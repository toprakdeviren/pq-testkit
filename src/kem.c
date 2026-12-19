/*
 * src/kem.c — ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 CLI commands.
 *
 * Uses unmodified upstream PQClean clean implementations and enforces
 * FIPS 203 §7.2 (encapsulation key modulus check) and §7.3 (decapsulation key
 * hash check) explicitly at the CLI boundary.
 */

#include "pqtk_cli.h"

#include "upstream/common/fips202.h"
#include "upstream/ml-kem-512/api.h"
#include "upstream/ml-kem-768/api.h"
#include "upstream/ml-kem-1024/api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    size_t k;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
    size_t ss_bytes;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*enc)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
} kem_scheme_t;

static const kem_scheme_t KEM_SCHEMES[] = {
    {
        "ml-kem-512", 2,
        PQCLEAN_MLKEM512_CLEAN_CRYPTO_PUBLICKEYBYTES,
        PQCLEAN_MLKEM512_CLEAN_CRYPTO_SECRETKEYBYTES,
        PQCLEAN_MLKEM512_CLEAN_CRYPTO_CIPHERTEXTBYTES,
        PQCLEAN_MLKEM512_CLEAN_CRYPTO_BYTES,
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair,
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_enc,
        PQCLEAN_MLKEM512_CLEAN_crypto_kem_dec
    },
    {
        "ml-kem-768", 3,
        PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES,
        PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES,
        PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES,
        PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES,
        PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair,
        PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc,
        PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec
    },
    {
        "ml-kem-1024", 4,
        PQCLEAN_MLKEM1024_CLEAN_CRYPTO_PUBLICKEYBYTES,
        PQCLEAN_MLKEM1024_CLEAN_CRYPTO_SECRETKEYBYTES,
        PQCLEAN_MLKEM1024_CLEAN_CRYPTO_CIPHERTEXTBYTES,
        PQCLEAN_MLKEM1024_CLEAN_CRYPTO_BYTES,
        PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair,
        PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc,
        PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec
    }
};

static const kem_scheme_t *find_kem(const char *alg) {
    if (!alg) {
        return NULL;
    }
    for (size_t i = 0; i < sizeof(KEM_SCHEMES) / sizeof(KEM_SCHEMES[0]); i++) {
        if (strcmp(alg, KEM_SCHEMES[i].name) == 0) {
            return &KEM_SCHEMES[i];
        }
    }
    return NULL;
}

/*
 * FIPS 203 §7.2 Encapsulation Key Check:
 *   - Length must equal 384*k + 32 (verified by exact file read).
 *   - Every 12-bit packed coefficient in ek[0 .. 384*k - 1] must be < q (3329).
 */
static int validate_fips203_ek(const kem_scheme_t *s, const uint8_t *ek) {
    const size_t t_bytes = 384u * s->k;
    for (size_t i = 0; i < t_bytes; i += 3) {
        uint16_t d0 = (uint16_t)((uint16_t)ek[i] | (((uint16_t)(ek[i + 1] & 0x0fu)) << 8));
        uint16_t d1 = (uint16_t)(((uint16_t)(ek[i + 1] >> 4)) | (((uint16_t)ek[i + 2]) << 4));
        if (d0 >= 3329u || d1 >= 3329u) {
            return -1;
        }
    }
    return 0;
}

/*
 * FIPS 203 §7.3 Decapsulation Key Check:
 *   - Length must equal 768*k + 96 (verified by exact file read).
 *   - SHA3-256(ek) must equal stored H(ek) at dk[768*k + 32 .. 768*k + 63].
 *   - Embedded ek must also satisfy §7.2 modulus bounds.
 */
static int validate_fips203_dk(const kem_scheme_t *s, const uint8_t *dk) {
    const size_t ek_off = 384u * s->k;
    const size_t h_off = ek_off + s->pk_bytes;
    const uint8_t *ek = dk + ek_off;
    const uint8_t *stored_h = dk + h_off;

    uint8_t computed_h[32];
    sha3_256(computed_h, ek, s->pk_bytes);
    int hash_ok = pqtk_ct_equal(computed_h, stored_h, 32);
    pqtk_zeroize(computed_h, sizeof(computed_h));

    if (!hash_ok) {
        return -1;
    }
    if (validate_fips203_ek(s, ek) != 0) {
        return -1;
    }
    return 0;
}

static void print_kem_help(void) {
    printf(
        "Usage:\n"
        "  pqtk kem keygen --alg <alg> --pk <file> --sk <file>\n"
        "  pqtk kem encaps --alg <alg> --pk <file> --ct <file> --ss <file>\n"
        "  pqtk kem decaps --alg <alg> --sk <file> --ct <file> --ss <file>\n"
        "\n"
        "Algorithms: ml-kem-512, ml-kem-768, ml-kem-1024\n"
        "\n"
        "Notes:\n"
        "  - Secret files (--sk, --ss) are written with 0600 permissions.\n"
        "  - FIPS 203 §7.2 (ek modulus) and §7.3 (dk hash) checks are enforced.\n"
    );
}

int pqtk_cmd_kem(int argc, char **argv) {
    if (argc < 1 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        print_kem_help();
        return PQTK_EXIT_OK;
    }

    const char *op = argv[0];
    const char *alg = NULL;
    const char *pk_path = NULL;
    const char *sk_path = NULL;
    const char *ct_path = NULL;
    const char *ss_path = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_kem_help();
            return PQTK_EXIT_OK;
        } else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) {
            alg = argv[++i];
        } else if (strcmp(argv[i], "--pk") == 0 && i + 1 < argc) {
            pk_path = argv[++i];
        } else if (strcmp(argv[i], "--sk") == 0 && i + 1 < argc) {
            sk_path = argv[++i];
        } else if (strcmp(argv[i], "--ct") == 0 && i + 1 < argc) {
            ct_path = argv[++i];
        } else if (strcmp(argv[i], "--ss") == 0 && i + 1 < argc) {
            ss_path = argv[++i];
        } else {
            fprintf(stderr, "pqtk kem: unknown or incomplete option '%s'\n", argv[i]);
            return PQTK_EXIT_USAGE;
        }
    }

    const kem_scheme_t *s = find_kem(alg);
    if (!s) {
        fprintf(stderr, "pqtk kem: missing or invalid --alg (expected ml-kem-512, ml-kem-768, or ml-kem-1024)\n");
        return PQTK_EXIT_USAGE;
    }

    if (strcmp(op, "keygen") == 0) {
        if (!pk_path || !sk_path) {
            fprintf(stderr, "pqtk kem keygen: --pk and --sk are required\n");
            return PQTK_EXIT_USAGE;
        }
        uint8_t *pk = (uint8_t *)malloc(s->pk_bytes);
        uint8_t *sk = (uint8_t *)malloc(s->sk_bytes);
        if (!pk || !sk) {
            free(pk); free(sk);
            fprintf(stderr, "pqtk: error: out of memory\n");
            return PQTK_EXIT_FAIL;
        }

        int rc = s->keypair(pk, sk);
        int ok = (rc == 0) &&
                 (pqtk_write_file(pk_path, pk, s->pk_bytes, 0) == 0) &&
                 (pqtk_write_file(sk_path, sk, s->sk_bytes, 1) == 0);
        pqtk_zeroize(sk, s->sk_bytes);
        free(pk);
        free(sk);
        if (!ok) {
            return PQTK_EXIT_FAIL;
        }
        printf("ok: generated %s keypair (pk=%zu B, sk=%zu B)\n", s->name, s->pk_bytes, s->sk_bytes);
        return PQTK_EXIT_OK;
    }

    if (strcmp(op, "encaps") == 0) {
        if (!pk_path || !ct_path || !ss_path) {
            fprintf(stderr, "pqtk kem encaps: --pk, --ct, and --ss are required\n");
            return PQTK_EXIT_USAGE;
        }
        uint8_t *pk = (uint8_t *)malloc(s->pk_bytes);
        uint8_t *ct = (uint8_t *)malloc(s->ct_bytes);
        uint8_t ss[32];
        if (!pk || !ct) {
            free(pk); free(ct);
            fprintf(stderr, "pqtk: error: out of memory\n");
            return PQTK_EXIT_FAIL;
        }

        if (pqtk_read_exact(pk_path, pk, s->pk_bytes, "encapsulation key") != 0) {
            free(pk); free(ct);
            return PQTK_EXIT_FAIL;
        }
        if (validate_fips203_ek(s, pk) != 0) {
            fprintf(stderr, "pqtk kem encaps: rejected invalid encapsulation key (FIPS 203 §7.2 modulus check failed)\n");
            free(pk); free(ct);
            return PQTK_EXIT_FAIL;
        }

        int rc = s->enc(ct, ss, pk);
        int ok = (rc == 0) &&
                 (pqtk_write_file(ct_path, ct, s->ct_bytes, 0) == 0) &&
                 (pqtk_write_file(ss_path, ss, s->ss_bytes, 1) == 0);
        pqtk_zeroize(ss, sizeof(ss));
        free(pk);
        free(ct);
        if (!ok) {
            return PQTK_EXIT_FAIL;
        }
        printf("ok: encapsulated %s shared secret (ct=%zu B, ss=%zu B)\n", s->name, s->ct_bytes, s->ss_bytes);
        return PQTK_EXIT_OK;
    }

    if (strcmp(op, "decaps") == 0) {
        if (!sk_path || !ct_path || !ss_path) {
            fprintf(stderr, "pqtk kem decaps: --sk, --ct, and --ss are required\n");
            return PQTK_EXIT_USAGE;
        }
        uint8_t *sk = (uint8_t *)malloc(s->sk_bytes);
        uint8_t *ct = (uint8_t *)malloc(s->ct_bytes);
        uint8_t ss[32];
        if (!sk || !ct) {
            free(sk); free(ct);
            fprintf(stderr, "pqtk: error: out of memory\n");
            return PQTK_EXIT_FAIL;
        }

        if (pqtk_read_exact(sk_path, sk, s->sk_bytes, "decapsulation key") != 0 ||
            pqtk_read_exact(ct_path, ct, s->ct_bytes, "ciphertext") != 0) {
            pqtk_zeroize(sk, s->sk_bytes);
            free(sk); free(ct);
            return PQTK_EXIT_FAIL;
        }
        if (validate_fips203_dk(s, sk) != 0) {
            fprintf(stderr, "pqtk kem decaps: rejected invalid decapsulation key (FIPS 203 §7.3 hash/key check failed)\n");
            pqtk_zeroize(sk, s->sk_bytes);
            free(sk); free(ct);
            return PQTK_EXIT_FAIL;
        }

        int rc = s->dec(ss, ct, sk);
        int ok = (rc == 0) &&
                 (pqtk_write_file(ss_path, ss, s->ss_bytes, 1) == 0);
        pqtk_zeroize(sk, s->sk_bytes);
        pqtk_zeroize(ss, sizeof(ss));
        free(sk);
        free(ct);
        if (!ok) {
            return PQTK_EXIT_FAIL;
        }
        printf("ok: decapsulated %s shared secret (ss=%zu B)\n", s->name, s->ss_bytes);
        return PQTK_EXIT_OK;
    }

    fprintf(stderr, "pqtk kem: unknown subcommand '%s' (expected keygen, encaps, or decaps)\n", op);
    return PQTK_EXIT_USAGE;
}
