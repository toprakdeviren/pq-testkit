# Third-Party Notices and Provenance

`pq-testkit` itself is licensed under the MIT License (see `LICENSE`).
It bundles unmodified third-party reference code and curated subsets of external
test vectors under their respective licenses, listed below.

## 1. PQClean Reference Implementations

- **Project:** PQClean (`https://github.com/PQClean/PQClean`)
- **Pinned Commit:** `0586a824fc0d49df0b6b6e9179d8d15d06d0974f`
- **Vendored Location:** `backends/pqclean/upstream/`
  - `common/fips202.c`: Public Domain (based on Ronny Van Keer's SUPERCOP `keccakc512/simple` and TweetFips202 by Gilles Van Assche, Daniel J. Bernstein, and Peter Schwabe; stated in file header).
  - `common/fips202.h`, `common/randombytes.h`, `common/compat.h`: Covered by PQClean's repository-level CC0 1.0 Universal Public Domain Dedication (per upstream PQClean `README.md` §License).
  - `ml-kem-512/`, `ml-kem-768/`, `ml-kem-1024/` (`clean` C implementations): CC0 1.0 Universal (Public Domain Dedication); upstream `LICENSE` preserved verbatim in each scheme directory.
  - `ml-dsa-44/`, `ml-dsa-65/`, `ml-dsa-87/` (`clean` C implementations): CC0 1.0 Universal (Public Domain Dedication); upstream `LICENSE` preserved verbatim in each scheme directory.
- **Modifications:** None. Upstream sources are vendored unmodified.

## 2. NIST ACVP Test Vectors

- **Project:** NIST ACVP-Server (`https://github.com/usnistgov/ACVP-Server`)
- **Pinned Commit:** `975de31eb83d87039ec88934fdc47d8c312b892d`
- **Coverage:** FIPS 202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256), FIPS 203
  (ML-KEM-512/768/1024 KeyGen, EncapDecap, EncapsulationKeyCheck,
  DecapsulationKeyCheck), FIPS 204 (ML-DSA-44/65/87 KeyGen, SigGen, SigVer).
- **License:** Public Domain (work of the United States Government, 17 U.S.C. § 105).

## 3. C2SP Wycheproof Test Vectors

- **Project:** C2SP Wycheproof (`https://github.com/C2SP/wycheproof`)
- **Pinned Commit:** `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9`
- **Coverage:** Curated ML-KEM modulus-overflow and ML-DSA negative/edge-case
  verification vectors (`mlkem_*_test.json`, `mldsa_*_verify_test.json`).
- **License:** Apache License, Version 2.0 — full license text bundled verbatim
  at [`licenses/APACHE-2.0.txt`](licenses/APACHE-2.0.txt).

## Exact Vector Provenance

Every vector file under `vectors/` is reproducible via `scripts/extract_vectors.py`,
and exact upstream file paths, SHA-256 digests, test group IDs (`tgId`), and
test case IDs (`tcId`) are recorded in `vectors/PROVENANCE.json`.
