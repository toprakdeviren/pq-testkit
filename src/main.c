/*
 * src/main.c — Minimal post-quantum CLI entry point (pqtk).
 *
 * Educational and experimental CLI backed by unmodified upstream PQClean
 * clean implementations and the operating-system CSPRNG.
 */

#include "pqtk_cli.h"

#include <stdio.h>
#include <string.h>

static void print_help(void) {
    printf(
        "pqtk v0.1 — Minimal post-quantum cryptography CLI (ML-KEM & ML-DSA)\n"
        "\n"
        "Usage:\n"
        "  pqtk kem keygen --alg ml-kem-{512|768|1024} --pk <file> --sk <file>\n"
        "  pqtk kem encaps --alg ml-kem-{512|768|1024} --pk <file> --ct <file> --ss <file>\n"
        "  pqtk kem decaps --alg ml-kem-{512|768|1024} --sk <file> --ct <file> --ss <file>\n"
        "\n"
        "  pqtk sig keygen --alg ml-dsa-{44|65|87} --pk <file> --sk <file>\n"
        "  pqtk sig sign   --alg ml-dsa-{44|65|87} --sk <file> --in <file> --out <file> [--ctx <string>]\n"
        "  pqtk sig verify --alg ml-dsa-{44|65|87} --pk <file> --in <file> --sig <file> [--ctx <string>]\n"
        "\n"
        "Exit codes:\n"
        "  0  Success (or valid signature)\n"
        "  1  Verification, key validation, or I/O failure\n"
        "  2  Invalid CLI arguments\n"
    );
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_help();
        return PQTK_EXIT_OK;
    }

    if (strcmp(argv[1], "kem") == 0) {
        return pqtk_cmd_kem(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "sig") == 0) {
        return pqtk_cmd_sig(argc - 2, argv + 2);
    }

    fprintf(stderr, "pqtk: unknown command '%s' (run 'pqtk --help')\n", argv[1]);
    return PQTK_EXIT_USAGE;
}
