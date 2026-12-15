<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Changelog

## 3.0.0

Version 3.0.0 changes public C layouts and C++ block cipher interfaces. Rebuild consumers
with matching headers and configuration. See [Migrating to 3.0](docs/migration-3.0.md).

### Added

- The `tiny-crypto-rust` crate provides a safe `no_std` API. Cargo features and application
  manifests select the native operations to build. The `tiny-crypto-c-sys` crate exposes
  the C interfaces.

- C++11 wrappers cover CMS, X.509 path validation and revocation, PIV objects, TWIC
  cancellation lists and secure channels. See the [C++ guide](docs/cpp.md).

- Host ABI 3 provides a shared library for `tiny-crypto-python`, `OpenPhysical.TinyCryptoNet`
  and standalone Rust clients. It covers symmetric and public-key cryptography, certificate
  validation, secure channels and card operations.

- Added BLAKE2b, BLAKE2s, ChaCha20, Salsa20/20 and PBKDF2-HMAC. PBKDF2 callers supply
  a limit on the number of HMAC evaluations.

- Native elliptic curve operations now support P-521 and Brainpool P256r1, P384r1 and
  P512r1. `TC_EC_point_add` and `TC_EC_point_multiply` return both point coordinates.

- `TC_TLV_encoded_size` and `TC_TLV_encode` size and write definite-length TLV objects.
  APDU channels support proprietary commands and caller-driven exchanges with
  `TC_APDU_exchange_begin` and `TC_APDU_exchange_resume`.

- X.509 callers can write OCSP requests, inspect responses, prepare CRLs in memory
  and verify prepared CRL signatures. Card readers can supply OCSP evidence when
  validating a retained certificate.

- PIV-I and CIV have distinct card profiles. The new `piv_cbeff.h` header lets callers
  select biometric record readers independently of CMS verification. A separate CITE
  build selects test policy identifiers for federal test cards.

- Added optional Federal PKI, DoD external PKI and WidePoint certificate bundles.
  Host clients can decode RFC 5914 trust anchors and select anchors for path validation.

- TWIC NEXGEN supports RSA-2048 and P-384 Card Authentication. The offline SC QTL suite
  replays 32 captured cards with an optional PMO profile.

- Build options select cipher directions, one-shot and streaming interfaces, key sizes
  and key generation independently. The `mrtd` target groups the primitives for travel
  document readers. See [application targets](docs/targets.md).

- `TINY_CRYPTO_BUILD_SPLIT_SECTIONS=ON` lets the linker discard unused functions and
  data. `TINY_CRYPTO_X509_NAME_UNICODE=OFF` omits Unicode normalization tables. With
  that setting, preparing a non-ASCII directory string returns `TC_TLV_UNSUPPORTED`.

- Added support for GlobalPlatform SCP01, SCP02, SCP03 and SCP11, plus OSDP Secure Channel.

- Added 15 Flipper Zero build presets and PlatformIO package checks for embedded examples.

- `TINY_CRYPTO_ENABLE_CRC` builds `TC_CRC32_update` and `TC_CRC16_update`, the CRC-32 and
  ISO/IEC 14443-3 CRC-16 checksums over a caller-owned register. GZIP decoding shares the
  CRC-32 implementation.

- `TC_AES_CMAC_set_iv` and `TC_DES_CMAC_set_iv` load a caller-supplied chaining value into a
  streaming CMAC context for protocols that chain tags across frames.

- `TC_DES_CBC_encrypt_inverse` and `TC_DES_CBC_decrypt_inverse` run CBC with the block
  primitive swapped, as some card protocols require.

- `TINY_CRYPTO_ENABLE_AN10922` builds `TC_AN10922_diversify`, AN10922 key diversification over
  AES-128 CMAC and TDEA CMAC.

- Set `TINY_CRYPTO_RSA_WORD_MODE` or `TINY_CRYPTO_EC_WORD_MODE` to `wide` to use 64-bit
  limbs with a 128-bit intermediate product on compilers that provide `unsigned __int128`.

- `TINY_CRYPTO_MP_MONTGOMERY_MODE=integrated` combines multiplication and reduction
  in a single pass over the operands. The default uses separate passes.

- `TINY_CRYPTO_RSA_POWER_MODE=window` uses 4-bit windows for private RSA operations.
  Its masked table adds sixteen limb arrays to the caller's workspace. The binary ladder
  remains the default.

- `TINY_CRYPTO_EC_VERIFY_MODE=shamir` combines the two scalar multiplications in ECDSA
  verification and adds three field slots to `TC_EC_workspace`. The default performs
  the multiplications separately.

- `TINY_CRYPTO_AES_SBOX_MODE` gains `packed`, the algebraic S-box over four bytes in one 32-bit
  word, and `runtime-words`, the RAM table scanned one word at a time. Constant-time remains the
  default.

- `TINY_CRYPTO_KMAC_KECCAK_MODE=table` stores Keccak round constants and lane offsets in
  read-only tables. The default computes them in each round.

### Changed

- Zero-initialized CMS verification policies require DER envelopes. The numeric values
  for DER and BER are now 0 and 1 respectively. Migrate stored settings by name.
- `TC_validation_options_set_compatibility` selects CRL ordering, CMS envelope and signed
  attribute encodings, and handling of omitted RSA parameters. Each call replaces all
  four settings. See [validation options](docs/validation.md).
- PIV CRL target enumeration now excludes retired key management certificates by default.
  Zero-initialize `TC_PIV_crl_target_workspace` and set `include_retired` to 1 to include them.
- PIV card checks share storage between `scratch.gzip` and `scratch.point`. Size report
  storage using the configured `TC_PIV_CARD_CHECKS_MAX`.
- The `desfire` application target adds AES ECB, AES-CMAC, DES-CMAC, AN10922 and CRC.
- AES dynamic keys now track initialization and reject use before key setup. CMAC contexts
  retain one subkey. The GCM context and EC workspace layouts also changed.
- The AVR resource budgets in `tests/budgets/avr.json` are measured and enforced with avr-gcc 16,
  and `tools/measure_avr_resources.py --check` rejects another major version unless
  `--allow-compiler-mismatch` is passed. `--write-budgets` re-derives the ceilings from a
  measurement. The benchmark report finds the Pico SDK at `build-tools/pico-sdk` and the Arm
  compiler in the PlatformIO package without `PICO_SDK_PATH` or `PICO_TOOLCHAIN_PATH`.

### Removed

- Removed the pointer-only C++ AES and DES ECB overloads. Pass a fixed-size byte array
  or a `tiny_crypto::buffer` with the writable byte count.
- The AES CAVP block helpers are private. Use the public ECB functions for block tests.

### Fixed

- DES initialization and DRBG instantiation preserve caller inputs when an overlap
  check rejects the call. RSA CRT derivation preserves workspace contents when the
  initial work budget is insufficient.
- The DES CBC, CTR and OFB functions clear the context after a block cipher failure, as the
  AES functions do and the block cipher mode contract states.
- RSA private key validation reads the half-width fields and checks the factor widths in time
  that depends only on the key size.
- The DES round function and block cipher wipe their key-dependent intermediates before
  returning.
- Deterministic ECDSA signing runs the argument and work budget checks before deriving the
  nonce, so a rejected call leaves the workspace, signature and budget unchanged.
- DES weak-key and equal-component bundle checks run every comparison the key length selects
  and combine the results without branching.
- The Montgomery constant R² is computed with a doubling count that depends only on the
  modulus width, so a private RSA operation no longer branches on the top bit of a prime.
- The Miller-Rabin witness check masks bit zero at the limb width, so a 64-bit-limb build no
  longer resamples a witness whose low limb has only bits above 31 set.

## 2.1.0

### Added

- `TINY_CRYPTO_DES_SBOX_MODE` selects the constant-time algebraic DES S-box implementation or
  the faster combined lookup tables.
- `TC_X509_PATH_PURPOSE_TARGET_ONLY` applies the requested extended key usage purpose to the
  target certificate while continuing to parse and validate issuer extended key usages.

### Changed

- DES now defaults to constant-time S-boxes in every resource profile. Set
  `TINY_CRYPTO_DES_SBOX_MODE=fast` to use the combined lookup tables from 2.0.x.
- Fast DES builds use pre-expanded round keys to reduce round processing. Rebuild consumers
  with the same S-box configuration as the library because this setting affects DES context
  layout.

### Fixed

- Reject CRL source entries containing unparsed trailing fields.
- Apply the delegated OCSP signing purpose to the responder certificate without requiring
  that purpose on its issuing CA certificates.
- Check ECDSA curve sizes against temporary buffer capacity before processing external
  randomness.
- Generate null-argument probes for public API calls inside workflow test functions.

## 2.0.0

2.0 changes public interfaces across the library. See [migrating to 2.0](docs/migration-2.0.md).

### Added

- SP 800-90A Hash_DRBG, HMAC_DRBG and CTR_DRBG.
- AES-KW and AES-KWP.
- KMAC256, HKDF and SSKDF.
- ISO/IEC 9797-1 MAC algorithms 1 and 3.
- Raw RSA operations and RSA-4096.
- RFC 6979 deterministic ECDSA signing, with a separate external-random interface.
- The card and credential layer: ISO/IEC 7816-4 APDU handling, PIV commands, secure messaging,
  VCI, object readers, the catalog and inventory, key proofs, card inspection, OCSP, CRLs,
  trust-anchor controls, CMS validation and credential policy.
- C++ wrappers for the cryptographic operations, TLV, APDU, PIV commands, secure messaging,
  the inventory and card checks.
- `TINY_CRYPTO_TARGET` application targets: `full` builds every algorithm and format, `piv`
  builds SP 800-73-5 with the SP 800-78-5 algorithms, `twic` adds the TWIC Legacy and NEXGEN
  support, and `desfire` builds the MIFARE DESFire primitives used by dfc-core. See
  [application targets](docs/targets.md).
- `TINY_CRYPTO_ENABLE_TWIC` selects TWIC card support in the PIV modules. The TWIC rules live
  in the `twic_*` sources, so a PIV build compiles no TWIC code.
- `TINY_CRYPTO_TEST_NULL_GUARD` repeats every public C call in the tests with each pointer
  argument set to NULL under the sanitizers.

### Changed

- Byte inputs use `TC_bytes` and outputs `TC_buffer`. Operation statuses share `TC_result`.
- Workspaces, cleanup, overlap and failure behavior follow common conventions. Spans and
  written regions follow one storage rule, which also rejects ranges that wrap the address
  space.
- Short authentication tags use explicit `_short_tag` entry points. HMAC and KMAC tags meet
  the RFC 2104 and SP 800-185 length floors, with short tags down to 32 bits (SP 800-107
  Rev. 1).
- Stateful contexts clear keyed state after a failed initialization or finalization.
- Private RSA operations check the complete work budget before processing secret values.
- RSA-1024, P-192 and the TDEA-CMAC KBKDF PRF are build options that the predefined targets
  select.
- Authenticated revocation from OCSP or a CRL takes precedence over a good result.
- `TC_PIV_CMS_BIOMETRIC_LEGACY` is now `TC_PIV_CMS_BIOMETRIC_FIPS201_1`, and the
  `twic_authenticate` option `--legacy-biometric-signature` is now
  `--fips201-1-biometric-signature`.
- `TC_CHUID_PROFILE_LEGACY_KEY_MAP` is now `TC_CHUID_PROFILE_PIV_SP800_73_4`. The PIV CHUID
  profile applies the SP 800-73-5 fields and UUID versions.
- The APDU channel rejects answers longer than Ne (ISO/IEC 7816-4 section 5.1), and
  ISO/IEC 7816-4 TLV length fields above five bytes are INVALID.
- A failed SELECT or a reselection keeps the selected application and its security state
  (SP 800-73-5 Part 2 section 3.1.1).

### Removed

- `TC_ZEROIZE` and `TC_STRICT`. Argument checks and secret wiping are unconditional.
- The 1.x CMake option names. `retired_options` in `cmake/features.json` maps each to its
  replacement.
- The `piv-acu` and `piv-pd` targets. Use `piv` or `twic`.

## 1.0.1

- Adds embedded PIV/TWIC validation, PKI support, and target benchmarks.

## 1.0.0

- Initial release.
