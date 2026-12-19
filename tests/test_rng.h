#ifndef PQTK_TEST_RNG_H
#define PQTK_TEST_RNG_H

/*
 * TEST-ONLY deterministic randomness helper.
 *
 * WARNING: Compiled ONLY into test executables (never shipped as a production
 * RNG). Used strictly for:
 *   1. Deterministic seed injection into unmodified reference backends that
 *      lack explicit _derand parameters (e.g., PQClean ML-DSA), with strict
 *      byte-count consumption verification.
 *   2. Reproducible round-trip and mutation tests.
 */

#include <stddef.h>
#include <stdint.h>

/* Queue an exact byte buffer to be consumed by subsequent randombytes() calls. */
void pqtk_test_rng_queue(const uint8_t *buf, size_t len);

/* Verify all queued bytes were consumed (returns 0 if exact, -1 if mismatch) and clear queue. */
int pqtk_test_rng_finish_exact(void);

/* Deterministic xorshift64* stream for non-KAT round-trip tests (NOT cryptographic). */
void pqtk_test_rng_seed_stream(uint64_t seed);
void pqtk_test_rng_fill_stream(uint8_t *out, size_t outlen);

/* Clear queue state (also called on error paths). */
void pqtk_test_rng_reset(void);

/* Consume from active deterministic queue (or fallback stream); for test backend hooks only. */
int pqtk_test_rng_randombytes(uint8_t *out, size_t outlen);

#endif /* PQTK_TEST_RNG_H */
