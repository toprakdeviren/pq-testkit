/*
 * src/sig.c — ML-DSA-44 / ML-DSA-65 / ML-DSA-87 CLI commands.
 *
 * Uses unmodified upstream PQClean clean implementations (FIPS 204 external
 * pure ML-DSA API with optional --ctx context string, max 255 bytes).
 */

#include "pqtk_cli.h"

#include "upstream/ml-dsa-44/api.h"
#include "upstream/ml-dsa-65/api.h"
#include "upstream/ml-dsa-87/api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t sig_bytes;
    int (*keypair)(uint8_t *pk, uint8_t *sk);
    int (*sign_ctx)(uint8_t *sig, size_t *siglen,
                    const uint8_t *m, size_t mlen,
                    const uint8_t *ctx, size_t ctxlen,
                    const uint8_t *sk);
    int (*verify_ctx)(const uint8_t *sig, size_t siglen,
                      const uint8_t *m, size_t mlen,
                      const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *pk);
} sig_scheme_t;

static const sig_scheme_t SIG_SCHEMES[] = {
    {
        "ml-dsa-44",
        PQCLEAN_MLDSA44_CLEAN_CRYPTO_PUBLICKEYBYTES,
        PQCLEAN_MLDSA44_CLEAN_CRYPTO_SECRETKEYBYTES,
        PQCLEAN_MLDSA44_CLEAN_CRYPTO_BYTES,
        PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair,
        PQCLEAN_MLDSA44_CLEAN_crypto_sign_signature_ctx,
        PQCLEAN_MLDSA44_CLEAN_crypto_sign_verify_ctx
    },
    {
        "ml-dsa-65",
        PQCLEAN_MLDSA65_CLEAN_CRYPTO_PUBLICKEYBYTES,
        PQCLEAN_MLDSA65_CLEAN_CRYPTO_SECRETKEYBYTES,
        PQCLEAN_MLDSA65_CLEAN_CRYPTO_BYTES,
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair,
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature_ctx,
        PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify_ctx
    },
    {
        "ml-dsa-87",
        PQCLEAN_MLDSA87_CLEAN_CRYPTO_PUBLICKEYBYTES,
        PQCLEAN_MLDSA87_CLEAN_CRYPTO_SECRETKEYBYTES,
        PQCLEAN_MLDSA87_CLEAN_CRYPTO_BYTES,
        PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair,
        PQCLEAN_MLDSA87_CLEAN_crypto_sign_signature_ctx,
        PQCLEAN_MLDSA87_CLEAN_crypto_sign_verify_ctx
    }
};

static const sig_scheme_t *find_sig(const char *alg) {
    if (!alg) {
        return NULL;
    }
    for (size_t i = 0; i < sizeof(SIG_SCHEMES) / sizeof(SIG_SCHEMES[0]); i++) {
        if (strcmp(alg, SIG_SCHEMES[i].name) == 0) {
            return &SIG_SCHEMES[i];
        }
    }
    return NULL;
}

static void print_sig_help(void) {
    printf(
        "Usage:\n"
        "  pqtk sig keygen --alg <alg> --pk <file> --sk <file>\n"
        "  pqtk sig sign   --alg <alg> --sk <file> --in <file> --out <file> [--ctx <string>]\n"
        "  pqtk sig verify --alg <alg> --pk <file> --in <file> --sig <file> [--ctx <string>]\n"
        "\n"
        "Algorithms: ml-dsa-44, ml-dsa-65, ml-dsa-87\n"
        "\n"
        "Notes:\n"
        "  - Secret key files (--sk) are written with 0600 permissions.\n"
        "  - Optional --ctx domain-separation string must be at most 255 bytes.\n"
    );
}

int pqtk_cmd_sig(int argc, char **argv) {
    if (argc < 1 || strcmp(argv[0], "--help") == 0 || strcmp(argv[0], "-h") == 0) {
        print_sig_help();
        return PQTK_EXIT_OK;
    }

    const char *op = argv[0];
    const char *alg = NULL;
    const char *pk_path = NULL;
    const char *sk_path = NULL;
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *sig_path = NULL;
    const char *ctx_str = "";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_sig_help();
            return PQTK_EXIT_OK;
        } else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc) {
            alg = argv[++i];
        } else if (strcmp(argv[i], "--pk") == 0 && i + 1 < argc) {
            pk_path = argv[++i];
        } else if (strcmp(argv[i], "--sk") == 0 && i + 1 < argc) {
            sk_path = argv[++i];
        } else if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--sig") == 0 && i + 1 < argc) {
            sig_path = argv[++i];
        } else if (strcmp(argv[i], "--ctx") == 0 && i + 1 < argc) {
            ctx_str = argv[++i];
        } else {
            fprintf(stderr, "pqtk sig: unknown or incomplete option '%s'\n", argv[i]);
            return PQTK_EXIT_USAGE;
        }
    }

    const sig_scheme_t *s = find_sig(alg);
    if (!s) {
        fprintf(stderr, "pqtk sig: missing or invalid --alg (expected ml-dsa-44, ml-dsa-65, or ml-dsa-87)\n");
        return PQTK_EXIT_USAGE;
    }

    size_t ctx_len = strlen(ctx_str);
    if (ctx_len > 255u) {
        fprintf(stderr, "pqtk sig: --ctx length (%zu) exceeds FIPS 204 maximum of 255 bytes\n", ctx_len);
        return PQTK_EXIT_FAIL;
    }

    if (strcmp(op, "keygen") == 0) {
        if (!pk_path || !sk_path) {
            fprintf(stderr, "pqtk sig keygen: --pk and --sk are required\n");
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

    if (strcmp(op, "sign") == 0) {
        if (!sk_path || !in_path || !out_path) {
            fprintf(stderr, "pqtk sig sign: --sk, --in, and --out are required\n");
            return PQTK_EXIT_USAGE;
        }
        uint8_t *sk = (uint8_t *)malloc(s->sk_bytes);
        uint8_t *sig = (uint8_t *)malloc(s->sig_bytes);
        uint8_t *msg = NULL;
        size_t msg_len = 0;
        if (!sk || !sig) {
            free(sk); free(sig);
            fprintf(stderr, "pqtk: error: out of memory\n");
            return PQTK_EXIT_FAIL;
        }

        if (pqtk_read_exact(sk_path, sk, s->sk_bytes, "signing key") != 0 ||
            pqtk_read_file(in_path, &msg, &msg_len) != 0) {
            pqtk_zeroize(sk, s->sk_bytes);
            free(sk); free(sig); free(msg);
            return PQTK_EXIT_FAIL;
        }

        size_t sig_len = 0;
        int rc = s->sign_ctx(sig, &sig_len, msg, msg_len,
                             (const uint8_t *)ctx_str, ctx_len, sk);
        int ok = (rc == 0 && sig_len == s->sig_bytes) &&
                 (pqtk_write_file(out_path, sig, sig_len, 0) == 0);
        pqtk_zeroize(sk, s->sk_bytes);
        free(sk);
        free(sig);
        free(msg);
        if (!ok) {
            if (rc != 0) {
                fprintf(stderr, "pqtk sig sign: signing failed\n");
            }
            return PQTK_EXIT_FAIL;
        }
        printf("ok: signed '%s' with %s (sig=%zu B)\n", in_path, s->name, sig_len);
        return PQTK_EXIT_OK;
    }

    if (strcmp(op, "verify") == 0) {
        if (!pk_path || !in_path || !sig_path) {
            fprintf(stderr, "pqtk sig verify: --pk, --in, and --sig are required\n");
            return PQTK_EXIT_USAGE;
        }
        uint8_t *pk = (uint8_t *)malloc(s->pk_bytes);
        uint8_t *sig = (uint8_t *)malloc(s->sig_bytes);
        uint8_t *msg = NULL;
        size_t msg_len = 0;
        if (!pk || !sig) {
            free(pk); free(sig);
            fprintf(stderr, "pqtk: error: out of memory\n");
            return PQTK_EXIT_FAIL;
        }

        if (pqtk_read_exact(pk_path, pk, s->pk_bytes, "public key") != 0 ||
            pqtk_read_exact(sig_path, sig, s->sig_bytes, "signature") != 0 ||
            pqtk_read_file(in_path, &msg, &msg_len) != 0) {
            free(pk); free(sig); free(msg);
            return PQTK_EXIT_FAIL;
        }

        int rc = s->verify_ctx(sig, s->sig_bytes, msg, msg_len,
                               (const uint8_t *)ctx_str, ctx_len, pk);
        free(pk);
        free(sig);
        free(msg);
        if (rc != 0) {
            fprintf(stderr, "fail: invalid %s signature\n", s->name);
            return PQTK_EXIT_FAIL;
        }
        printf("ok: valid %s signature\n", s->name);
        return PQTK_EXIT_OK;
    }

    fprintf(stderr, "pqtk sig: unknown subcommand '%s' (expected keygen, sign, or verify)\n", op);
    return PQTK_EXIT_USAGE;
}
