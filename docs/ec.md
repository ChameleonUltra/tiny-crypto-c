<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Elliptic-curve operations

Elliptic Curve Diffie-Hellman (ECDH) derives a shared secret from your private key and a
peer's public key. The Elliptic Curve Digital Signature Algorithm (ECDSA) verifies a signature
with the signer's public key.

`<tiny_crypto/ec.h>` provides key generation, public-key derivation and validation, ECDH, and
ECDSA verification for enabled operations on P-192, P-256, P-384, P-521, and Brainpool P256r1,
P384r1, and P512r1. C and C++ also support ECDSA signing on those curves. P-192 is off
by default. Enable `TINY_CRYPTO_EC_ENABLE_P192` for protocols that require it.

Set `TINY_CRYPTO_EC_ENABLE_KEYGEN=OFF` to omit randomized key generation while keeping public-key
derivation, validation, ECDH, and ECDSA. In a custom generation-only build, set
`TINY_CRYPTO_EC_ENABLE_USE=OFF` and keep generation enabled. `TC_EC_operation_work` returns zero
for disabled operations. The C++ wrappers use the same options.

Public keys use SEC 1 uncompressed encoding, `04 || X || Y`. Coordinates and private scalars are
fixed-width big-endian values. NIST widths are 24, 32, 48, and 66 bytes. Brainpool widths are 32,
48, and 64 bytes.
`TC_EC_coordinate_bytes(curve)` returns that width, or 0 for an unknown or disabled curve. A public
key is `1 + 2 * width` bytes, a signature `2 * width` bytes and an ECDH secret `width` bytes.
`TC_EC_MAX_BYTES` is the largest width in the build.

## Verify a signed image in C

[examples/signed_image.c](../examples/signed_image.c) hashes a complete, nonempty image with
SHA-256 and checks its detached P-256 signature. The example uses the six bytes of `sample`
from RFC 6979 §A.2.5 as the image. It exits successfully when verification accepts the original
and rejects a changed image, a changed signature, a short signature and an empty image.

Build and run the example from the repository root with a C99 compiler. These settings select
P-256 verification and omit key generation, signing and ECDH.

```sh
cc -std=c99 -Os -Wall -Wextra -Werror -I src \
  -DTC_ENABLE_EC=1 -DTC_ENABLE_SHA256=1 -DTC_EC_ENABLE_KEYGEN=0 \
  -DTC_EC_ENABLE_P384=0 -DTC_EC_ENABLE_P521=0 -DTC_EC_PUBLIC_CURVES=0 \
  -DTC_EC_VALIDATE_CURVES=0 -DTC_EC_ECDH_CURVES=0 \
  -DTC_EC_SIGN_RANDOM_CURVES=0 -DTC_EC_SIGN_RFC6979_CURVES=0 \
  examples/signed_image.c src/common.c src/hash_core.c src/hash.c src/ec.c -o signed-image
./signed-image
```

The host test `test_signed_image_example` also runs this program against the multi-curve build.

For firmware, provision the 65-byte SEC 1 public key separately in protected storage. The
example key has a published private scalar. Pass the exact image bytes and the 64-byte
signature as `r || s`, with each integer encoded in 32 big-endian bytes. Keep the verified
storage stable until installation. Include the target device and version in the signed bytes
and apply the device's version policy before installing.

Give each active verification its own `TC_ECDSA_workspace`. The example uses static storage
for one verification at a time and sets the work budget with `TC_EC_operation_work`. Proceed
only when `verify_image` returns `TC_EC_OK`.

## Calling conventions

Every function returns a `TC_EC_result`:

| Status              | Meaning                                                                                                                                  |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `TC_EC_OK`          | The operation completed and its outputs were written.                                                                                    |
| `TC_EC_INVALID`     | A key or signature length that differs from the curve's, a private scalar outside `[1, n-1]`, a point off the curve, or a bad signature. |
| `TC_EC_LIMIT`       | An output buffer shorter than required, or the work budget or random-attempt limit ran out.                                              |
| `TC_EC_ARGUMENT`    | A NULL pointer, an empty digest or overlapping storage.                                                                                  |
| `TC_EC_UNSUPPORTED` | The curve is unknown or disabled in this build.                                                                                          |
| `TC_EC_ERROR`       | The random source failed, or a new signature failed its own verification.                                                                |

Each function reports the first problem in this order: `TC_EC_ARGUMENT`, `TC_EC_UNSUPPORTED`,
`TC_EC_INVALID` for input lengths, then `TC_EC_LIMIT` for output capacity and work. These checks
leave outputs, workspace, work budget and random source untouched.

Input spans must match the curve length exactly. Output buffers may be larger than required, and
each call writes exactly the required length, only on `TC_EC_OK`.

Every call takes a `TC_work_budget`. `TC_EC_operation_work(curve, operation)` returns the cost of
one operation, or one attempt of a randomized operation. The call checks the full cost before it
starts. See [work budgets](api.md#work-budgets) for the units.

Randomized operations take a `TC_EC_execution` that groups the random source, the maximum number
of random requests and the work budget. The source must be cryptographically secure and fill each
request completely.

## Keys and ECDH

`TC_EC_generate_key_pair` draws a private scalar, retries out-of-range draws within
`random_attempts`, and writes the scalar and its public key. `TC_EC_public_key` derives a public
key from a private scalar. `TC_EC_validate_public_key` checks that a public key is a point on the
curve (SEC 1 section 3.2.2.1).

`TC_ECDH` validates the peer key and writes the shared point's X coordinate, including leading
zero bytes. Pass it through the protocol's key derivation function before using it as a key.

## Full-point arithmetic

Enable `TINY_CRYPTO_ENABLE_EC` and `TINY_CRYPTO_EC_ENABLE_POINT_OPS`. Select curves with
`TINY_CRYPTO_EC_POINT_CURVES`, which defaults to all enabled curves. For a points-only build,
disable `TINY_CRYPTO_EC_ENABLE_KEYGEN` and `TINY_CRYPTO_EC_ENABLE_USE`.

`TC_EC_point_add` adds two points. The same input twice gives a doubling.
`TC_EC_point_multiply` takes a fixed-width scalar in [1, n − 1] followed by the base point.
Both validate their input points and return a full uncompressed point. A sum at infinity
returns `TC_EC_INVALID`. Treat points derived from shared secrets as sensitive and clear them
after use.

The inputs may overlap. Keep the output, workspace and budget separate from each other and
from both inputs. An invalid encoding prefix fails before charging work. Once arithmetic starts,
each call consumes its full budget and clears the workspace, including on failure.
Addition costs the curve bit length plus two units. Multiplication costs twice the bit length
plus one. The C++ wrappers are `ec_point_add` and `ec_point_multiply`.

## ECDSA

`TC_ECDSA_verify_digest` takes the public key, a precomputed digest and a fixed-width `r || s`
signature. Convert DER signatures to this form first. Hash the message with the algorithm the
protocol requires. A digest longer than the order's bit length is truncated to its leftmost bits. A
shorter one is zero-extended. High and low `s` values are both accepted. Verification establishes
signature validity only. Key identity and trust come from certificate validation. The verification
point multiplication branches on public signature and digest values.

`TC_ECDSA_sign_digest` takes the private scalar, matching public key, digest hash algorithm and a
retry bound. It derives each secret nonce with RFC 6979, so a repeated or restored random source
leaves the private key safe.

`TC_ECDSA_sign_digest_external_random` serves protocols that must supply nonces externally. Each
attempt draws an independent secret nonce from its execution object. Randomized signing and
key generation discard unused high bits before checking the candidate range. Repeating a nonce
across different digests exposes the private key.

With `TINY_CRYPTO_ECDSA_SIGN_VERIFY=ON` (the default, `TC_ECDSA_SIGN_VERIFY=1`), both signing
functions verify the new signature against the public key before writing it. A fault
during signing, or a public key from another key pair, then returns `TC_EC_ERROR` with the output
unchanged. Set `TC_ECDSA_SIGN_VERIFY=0` only where the verification cost is unacceptable and faults
are handled another way.

Key generation, public-key derivation, ECDH and signing use constant-work multiplication for secret
scalars.

## Storage

Operations use caller-owned `TC_EC_workspace` or `TC_ECDSA_workspace` scratch, sized for the
configured curves and limb width. Keep it disjoint from inputs and outputs, and give concurrent
calls separate workspaces. Once arithmetic starts, the call wipes scratch before return. Argument
rejection leaves it untouched.

`TINY_CRYPTO_EC_SMALL=ON` selects byte limbs. `TINY_CRYPTO_EC_WORD_MODE=wide` selects 64-bit limbs
where the compiler provides `unsigned __int128`. Wide mode changes `TC_EC_word` and the workspace
layout. Build consumers with the library's setting. `TINY_CRYPTO_MP_MONTGOMERY_MODE`
applies to the curve arithmetic as it does to RSA. `TINY_CRYPTO_EC_VERIFY_MODE=shamir` verifies
with one joint double-and-add over both public scalars and adds three field slots to
`TC_EC_workspace`, which also changes its layout.

On AVR the library uses byte limbs. `tests/budgets/avr.json` records an ATmega2560 ECDSA P-256
profile with P-384 disabled and `TC_ECDSA_SIGN_VERIFY` on, covering deterministic signing and
standalone verification. It allows at most 17300 bytes of flash, 1440 bytes of static RAM
(including a static 1090-byte `TC_ECDSA_workspace`) and 990 bytes of project stack. The
ATmega328P's 2 KiB RAM is too small for the measured static data and worst-case project call
chain. Check the budget with:

```sh
python3 tools/measure_avr_resources.py --check tests/budgets/avr.json
```

The file's `avr_gcc_version` names the toolchain used for the measurements. The check prints it
beside the version in use and requires the same avr-gcc major, 16, unless
`--allow-compiler-mismatch` is passed ([AVR builds and budgets](testing.md#avr-builds-and-budgets)).

## C++

`<tiny_crypto/ec.hpp>` provides C++11 equivalents, including `ec_coordinate_bytes`. They take
`bytes` inputs, fixed-size output arrays and references to the workspace and budget.
`ec_generate_key_pair` and `ecdsa_sign_digest_external_random` take an execution object, and
`ecdsa_sign_digest` takes its options after the workspace. They return the same `TC_EC_result`
values, use no heap and are `noexcept`.

## Tests

`test_ec_0` and `test_ec_1` cover each limb width, and `test_ec_integrated`, `test_ec_wide` and
`test_ec_shamir` rerun the suite under the opt-in arithmetic modes. `test_ec_p256`,
`test_ec_p384` check single-curve builds. `test_ec_rfc6979_corpus` checks all 40 RFC 6979
appendix vectors for P-192, P-256, P-384 and P-521. The
extended `test_ec_cavp`, `test_wycheproof_ec` and `test_wycheproof_ecdsa` run the NIST CAVP and
Wycheproof suites.
`test_ecdsa_sign_verify_*` injects a fault between signing and self-verification, with the check
enabled and disabled.

Configure with `-DTINY_CRYPTO_TEST_OPENSSL=ON` to build the OpenSSL 3 comparison tests, which cover
both limb widths and all three curves. Set `OPENSSL_ROOT_DIR` when the default OpenSSL is older
than 3. OpenSSL is a test dependency only.

```sh
ctest --test-dir build -R '^test_ecdsa_openssl_' --output-on-failure
```
