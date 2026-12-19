/*
 * custom_backend_template.c — Minimal starting template for wiring your own
 * FIPS 202 / 203 / 204 cryptography library into pq-testkit.
 *
 * Rules for honest verification:
 *   1. Set `caps` ONLY for capabilities your raw library actually implements.
 *   2. Leave unimplemented function pointers as NULL (they will report SKIP,
 *      never silently PASS).
 *   3. Do NOT add input-validation checks in this adapter that your underlying
 *      library omits. Let the negative tests expose raw library behavior.
 *   4. Never map FIPS 204 external Sign/Verify (with ctx) onto internal
 *      Sign/Verify (without domain-separation prefix) or vice versa.
 *
 * Build example:
 *   make test BACKEND=custom CUSTOM_SRCS=backends/custom/my_adapter.c \
 *             CUSTOM_CFLAGS="-I/path/to/mylib/include" \
 *             CUSTOM_LDFLAGS="-L/path/to/mylib/lib -lmylib" \
 *             RUNNER_ARGS="--no-mandatory"
 */

#include "pqtk_backend.h"

/* Replace the NULL pointers below with thin wrappers around your library. */
static const pqtk_backend_t g_custom_backend = {
    .name          = "custom-template",
    .version       = "0.0.0-template",
    .behavior_note = "Skeleton template — no primitives wired yet; all tests report SKIP.",
    .caps          = 0u,
    .adapter_notes = 0u,

    .sha3_256              = NULL,
    .sha3_512              = NULL,
    .shake128              = NULL,
    .shake256              = NULL,

    .mlkem_keygen_internal = NULL,
    .mlkem_encaps_internal = NULL,
    .mlkem_decaps          = NULL,
    .mlkem_check_ek        = NULL,
    .mlkem_check_dk        = NULL,

    .mldsa_keygen_seed     = NULL,
    .mldsa_sign_ctx        = NULL,
    .mldsa_verify_ctx      = NULL,
    .mldsa_sign_internal   = NULL,
    .mldsa_verify_internal = NULL
};

const pqtk_backend_t *pqtk_get_backend(void) {
    return &g_custom_backend;
}
