# Connecting Your Own Cryptography Library

`pq-testkit` talks to cryptography implementations exclusively through [`include/pqtk_backend.h`](../../include/pqtk_backend.h).

## Quick start

1. Copy `custom_backend_template.c` to your own file (outside or inside your workspace):
   ```sh
   cp backends/custom/custom_backend_template.c /tmp/my_backend.c
   ```
2. Implement the function pointers your library supports and declare matching `PQTK_CAP_*` flags.
3. Run the verification suite against your adapter:
   ```sh
   make test BACKEND=custom \
     CUSTOM_SRCS="/tmp/my_backend.c" \
     CUSTOM_CFLAGS="-I/path/to/your/include" \
     CUSTOM_LDFLAGS="-L/path/to/your/lib -lyourcrypto" \
     RUNNER_ARGS="--no-mandatory"
   ```
4. Once all FIPS 202 / 203 / 204 capabilities are wired (including FIPS 203 §7.2/§7.3 key checks and FIPS 204 internal Alg. 7/8 if supported), run with `--strict-all` so any `SKIP` fails the run:
   ```sh
   ./build/pqtk-runner --strict-all
   ```

## Honesty rules

- **Never mask missing validation in the adapter.** If your library does not reject a non-canonical ML-KEM encapsulation key (`coeff >= 3329`), let `mlkem_encaps_internal` return your library's raw status instead of adding a pre-check in the adapter.
- **Never conflate FIPS 204 internal and external APIs.** `mldsa_sign_ctx` / `mldsa_verify_ctx` apply the FIPS 204 Algorithm 2/3 domain prefix `0x00 || len(ctx) || ctx || msg`; `mldsa_sign_internal` / `mldsa_verify_internal` operate directly on raw `M'` (Algorithms 7/8). Leave unsupported pointers `NULL`.
- **Keep test RNG hooks strictly inside test executables.** Never ship `tests/test_rng.c` in production code.
