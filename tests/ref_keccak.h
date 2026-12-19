#ifndef PQTK_REF_KECCAK_H
#define PQTK_REF_KECCAK_H

/*
 * Independent minimal FIPS 202 (Keccak-f[1600]) reference used ONLY for
 * differential cross-checking against the linked backend's FIPS 202 functions.
 * Not optimized and not intended for production cryptography.
 */

#include <stddef.h>
#include <stdint.h>

void pqtk_ref_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen);
void pqtk_ref_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen);
void pqtk_ref_shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void pqtk_ref_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#endif /* PQTK_REF_KECCAK_H */
