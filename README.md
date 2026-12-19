# pq-testkit

Minimal, reproducible post-quantum cryptography verification toolkit in C11.
NIST ACVP and C2SP Wycheproof test vectors, negative tests, compiler regressions,
and pluggable cryptographic backends.

Companion repository to the interactive engineering notebook:
**<https://sml.chat/post-quantum/>**

> **Scope & Disclaimer:** `pq-testkit` is a verification harness and educational
> toolkit. It is **not** a production cryptography library, **not** a security
> audit, and **not** a NIST/CAVP/CMVP certification. The test-only deterministic
> RNG (`tests/test_rng.c`) is compiled exclusively into test executables and must
> never be used for production cryptography.

## Quick Start

Build the `./pqtk` CLI and run the verification suite:

```sh
git clone https://github.com/toprakdeviren/pq-testkit.git
cd pq-testkit
make
make test
```

### CLI Examples (`./pqtk`)

The `./pqtk` executable uses the **operating-system CSPRNG** (`arc4random_buf` on
macOS/BSD, `getrandom` on Linux) — never the test RNG — writes secret files with
`0600` permissions, never prints secrets to stdout, and enforces FIPS 203 §7.2/§7.3
key validation at the CLI boundary.

**ML-KEM key exchange (Alice & Bob):**

```sh
# Alice generates an ML-KEM-768 keypair
./pqtk kem keygen --alg ml-kem-768 --pk alice.pub --sk alice.key

# Bob encapsulates a shared secret using Alice's public key
./pqtk kem encaps --alg ml-kem-768 --pk alice.pub --ct exchange.bin --ss bob.secret

# Alice decapsulates the ciphertext to recover the same shared secret
./pqtk kem decaps --alg ml-kem-768 --sk alice.key --ct exchange.bin --ss alice.secret

cmp bob.secret alice.secret && echo "Shared secrets match!"
```

**ML-DSA file signing & verification:**

```sh
printf 'hello post-quantum\n' > message.txt

./pqtk sig keygen --alg ml-dsa-65 --pk signer.pub --sk signer.key
./pqtk sig sign   --alg ml-dsa-65 --sk signer.key --in message.txt --out message.sig
./pqtk sig verify --alg ml-dsa-65 --pk signer.pub --in message.txt --sig message.sig
```

Supported algorithms: `ml-kem-512`, `ml-kem-768`, `ml-kem-1024`, `ml-dsa-44`,
`ml-dsa-65`, `ml-dsa-87` (optional `--ctx <string>` up to 255 bytes for ML-DSA).

## Makefile Targets

| Target | Description |
| --- | --- |
| `make` | Build the `./pqtk` CLI executable (OS CSPRNG + FIPS 203 §7.2/§7.3 checks) |
| `make test` | Build and run the verification suite (`BACKEND=pqclean` by default) |
| `make cli-test` | Run positive and negative end-to-end smoke tests on `./pqtk` |
| `make sanitizers` | Build and run runner, CLI smoke tests, regressions, and experiments with ASan + UBSan |
| `make experiments` | Compile and run all 10 standalone C11 educational experiments |
| `make regressions` | Compile and run compiler/arithmetic regression tests |
| `make clean` | Remove `./pqtk` and `build/` artifacts |

## Verification Coverage

| Standard | Algorithms | Categories |
| --- | --- | --- |
| **FIPS 202** | SHA3-256, SHA3-512, SHAKE128, SHAKE256 | KAT, Differential (vs. independent Keccak-f[1600]) |
| **FIPS 203** | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | KAT (KeyGen, Encaps, Decaps + implicit reject), Round-trip, Negative (tampered CT, §7.2 `ek` / §7.3 `dk` checks) |
| **FIPS 204** | ML-DSA-44, ML-DSA-65, ML-DSA-87 | KAT (KeyGen, external & internal SigGen/SigVer), Round-trip, Negative (tampered msg/sig/pk, wrong `ctx`, `ctxlen > 255`) |

All **91 curated test vectors** across 13 `.vec` files come from independent
upstream NIST ACVP and C2SP Wycheproof releases (exact commits, SHA-256
digests, `tgId`, and `tcId` values in [`vectors/PROVENANCE.json`](vectors/PROVENANCE.json)).
The runner groups those 91 vectors into **40 vector-driven checks** (by
algorithm, parameter set, and positive/negative group) plus **15 runtime
checks** (6 round-trip, 6 mutation, 3 differential) = **55 total runner checks**.
On PQClean: 67 vectors pass, 15 key-check vectors run against raw PQClean and
expose observed non-conformance (`XFAIL`), and 9 FIPS 204 internal Alg. 7/8
vectors are skipped due to unsupported API (`SKIP`); 0 vectors are orphaned.

## Status Semantics and Honest Backend Reporting

Every check reports one of five distinct states — neither `SKIP` nor `XFAIL` is
**ever** counted as `PASS`:

- `PASS`: Expected cryptographic result or rejection verified.
- `FAIL`: Unexpected mismatch or failed check (always fails CI).
- `SKIP`: Backend does not expose this API; test not executed.
- `XFAIL`: Test **was executed** against the raw backend and observed a known standard non-conformance (never masked by the adapter).
- `ERROR`: Harness or vector I/O error.

Test categories (`KAT`, `ROUNDTRIP`, `NEGATIVE`, `DIFFERENTIAL`) are tallied separately.

### Mandatory Profile Policy

- `--require-profile=pqclean` *(default for `BACKEND=pqclean`)*: Fails CI (`exit 1`) if any of the 43 mandatory PQClean checks reports `SKIP`, `XFAIL`, `FAIL`, or `ERROR`.
- `--strict-all`: Marks all 55 checks mandatory (any `SKIP` or `XFAIL` fails CI).
- `--no-mandatory`: Reports all states without failing on `SKIP`/`XFAIL` (useful while bringing up a partial custom backend).

### Raw Backend vs. Adapter Separation

Adapters must **never** silently patch over missing validation in the underlying
implementation. With the unmodified upstream PQClean backend (`0586a824fc0d`):

- **FIPS 203 §7.2 (`ek` modulus check) & §7.3 (`dk` hash check) → `XFAIL` (6 checks, 15 vectors):** Unmodified PQClean omits these validation checks. The adapter does not inject wrapper checks; the runner probes raw PQClean on all 15 vectors, observes that raw PQClean accepts 9/9 invalid keys (`2/2` invalid `ek` and `1/1` invalid `dk` per parameter set), and reports `XFAIL`.
- **FIPS 204 Internal Alg. 7/8 (`Sign_internal` / `Verify_internal`) → `SKIP` (6 checks, 9 vectors):** Unmodified PQClean exposes only the external `ctx` API (Alg. 2/3). The adapter refuses to force-map internal vectors onto the external API and leaves those hooks `NULL`, reporting `SKIP`.
- **ML-DSA Deterministic KATs:** PQClean ML-DSA does not expose explicit `_derand` parameters; the adapter feeds exact ACVP `xi`/`rnd` bytes through the test-only `pqtk_test_rng_queue()` hook (verifying exact byte consumption) and discloses this via `PQTK_ADAPTER_MLDSA_TEST_RNG_HOOK`.

## Plugging In Your Own Backend

Implement the `pqtk_backend_t` vtable declared in [`include/pqtk_backend.h`](include/pqtk_backend.h)
(start from [`backends/custom/custom_backend_template.c`](backends/custom/custom_backend_template.c)
and [`backends/custom/README.md`](backends/custom/README.md)):

```sh
make test BACKEND=custom \
  CUSTOM_SRCS="path/to/my_backend.c" \
  CUSTOM_CFLAGS="-Ipath/to/my/include" \
  CUSTOM_LDFLAGS="-Lpath/to/my/lib -lmycrypto" \
  RUNNER_ARGS="--strict-all"
```

## Repository Layout

```text
pq-testkit/
├── src/                       # Minimal ./pqtk CLI (main, kem, sig, io, OS CSPRNG)
├── include/pqtk_backend.h     # Pluggable backend vtable & capability flags
├── backends/
│   ├── pqclean/               # Unmodified upstream PQClean + honest adapter
│   └── custom/                # Minimal template for custom implementations
├── vectors/
│   ├── PROVENANCE.json        # Upstream commits, SHA-256 digests, tgId/tcId
│   ├── fips202/               # SHA3-256/512, SHAKE128/256
│   ├── fips203/               # ML-KEM-512/768/1024 + key checks
│   └── fips204/               # ML-DSA-44/65/87 (external & internal)
├── tests/                     # Runner, vector parser, ref Keccak, test-only RNG
├── experiments/               # 10 standalone C11 notebook experiments
├── regressions/               # Compiler & arithmetic regression reproducers
├── scripts/extract_vectors.py # Reproducible vector extractor
├── licenses/APACHE-2.0.txt    # Bundled Apache 2.0 text for Wycheproof vectors
├── Makefile
├── NOTICE.md
└── LICENSE
```

## License

MIT License (see [`LICENSE`](LICENSE)). Third-party upstream sources and test
vectors retain their original licenses as documented in [`NOTICE.md`](NOTICE.md).
