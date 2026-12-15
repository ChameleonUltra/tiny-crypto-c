<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto · Embedded cryptography and smart card validation

[![CI](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/mistial-dev/tiny-crypto-c/actions/workflows/ci.yml)
[![License: GPL v2+](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)
[![CLA assistant](https://cla-assistant.io/readme/badge/mistial-dev/tiny-crypto-c)](https://cla-assistant.io/mistial-dev/tiny-crypto-c)

Tiny-Crypto is a family of open-source cryptography libraries for C, C++, Rust, .NET
and Python. A microcontroller and a desktop application can use the same C99 code to
protect packets with AES-GCM, verify signed firmware or validate PIV and TWIC cards offline.

Choose the operations you need at build time. A sensor can link a single SHA-256
operation. A card reader can build X.509 certificate paths and check revocation.
The C API uses caller-owned buffers and workspaces in both builds.

## Choose a language

| Library                                                               | Language      | Packages                                                                                                                                                           | How you use it                                                                                      |
| --------------------------------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| [Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/)                   | C99 and C++11 | [PlatformIO](https://registry.platformio.org/libraries/mistial/tiny-crypto-c) · [Flipper source](https://github.com/mistial-dev/tiny-crypto-c/tree/flipper-v3.0.0) | Select firmware features at compile time and budget [flash, RAM and stack](docs/benchmarks.md).     |
| [Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/)             | Rust          | crates.io · [Safe API](https://crates.io/crates/tiny-crypto-rust) · [Raw bindings](https://crates.io/crates/tiny-crypto-c-sys)                                     | Choose operations with Cargo features and use the safe `no_std` API or raw bindings.                |
| [OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/) | .NET 8        | [NuGet](https://www.nuget.org/packages/OpenPhysical.TinyCryptoNet)                                                                                                 | Pass spans to a managed assembly with no third-party managed dependencies.                          |
| [Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/)         | Python 3.9+   | [PyPI](https://pypi.org/project/tiny-crypto-python/)                                                                                                               | Import `tiny_crypto` and load a matching native library to verify signatures or run card protocols. |

[Browse the library guide](https://tiny-crypto.mistial.dev/guide/) or check which
operations each client exposes through the [host ABI](docs/ffi.md).

## Features

- **Embedded firmware.** Start with [Arduino and PlatformIO](docs/building.md#platformio),
  [ESP-IDF](docs/esp32-p4.md) or [Flipper Zero](docs/flipper.md). Compare
  [flash, RAM and stack measurements](docs/benchmarks.md) before choosing a profile.
- **Authenticated messages.** Protect packets with
  [AES-GCM or AES-CCM](docs/api.md#authenticated-encryption), authenticate data with
  [HMAC](docs/api.md#hashes-and-key-derivation) or [AES-CMAC](docs/api.md#tag-lengths),
  and derive keys with [HKDF](docs/hkdf.md).
- **Signed updates.** [Verify a firmware image](docs/ec.md#verify-a-signed-image-in-c) with
  a provisioned ECDSA public key or check an [RSA signature](docs/rsa.md).
- **Offline certificate validation.** Parse [CMS signed data](docs/cms.md), build
  [X.509 paths](docs/x509-path.md), and check [CRLs](docs/x509-revocation.md) or
  [OCSP responses](docs/x509-ocsp.md) against application-supplied trust anchors.
- **Smart card readers.** Exchange [APDUs](docs/apdu.md), establish a
  [GlobalPlatform secure channel](docs/scp.md), or check
  [PIV and TWIC credentials](docs/credential-validation.md)
  and [TWIC canceled card lists](docs/twic-ccl.md). See [OSDP Secure Channel](docs/osdp-sc.md)
  for reader-to-controller communication.

## Supported Algorithms

| Operation                    | Algorithms and modes                   |
| ---------------------------- | -------------------------------------- |
| Authenticated encryption     | AES-GCM, AES-CCM, AES-EAX, AES-SIV     |
| Digests                      | SHA-1, SHA-2, BLAKE2b, BLAKE2s         |
| Message authentication       | HMAC, AES-CMAC, KMAC                   |
| Key derivation               | HKDF, PBKDF2, KBKDF, SSKDF             |
| Signatures and key agreement | RSA PKCS #1 v1.5, RSA-PSS, ECDSA, ECDH |

Check the [configuration reference](docs/configuration.md) and your language guide
for supported combinations. Legacy protocols may require SHA-1 or DES.
For new message formats, start with authenticated encryption.

## Quick Start

Run the signed firmware example from a checkout with CMake 3.24+, Python 3 and a C/C++ toolchain.
It checks a known signature and rejects modified inputs.

```sh
cmake -S . -B build-demo -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=ON
cmake --build build-demo --config Release --target test_signed_image_example --parallel 4
ctest --test-dir build-demo -C Release -R '^test_signed_image_example$' --no-tests=error --output-on-failure
```

For a microcontroller build, use [PlatformIO](docs/building.md#platformio) with the included
Arduino Uno projects. Each sketch prints its self-test result at 115200 baud on the board.

```sh
pio run -d examples/AESCTR
pio run -d examples/SHA256
```

## API Reference

The [library guide](docs/README.md) links the [API reference](docs/api.md),
[build instructions](docs/building.md), [configuration options](docs/configuration.md)
and [examples](docs/examples.md). For a card reader,
[choose a validation workflow](docs/README.md#choose-a-credential-workflow).

## Test coverage

The full native suite checks **116,662 NIST vector cases** and **32,681 Wycheproof cases**.
For example, AES-GCM tests cover 23,625 encryption records and 23,625 decryption
records from NIST. The credential tests include 421 certificate path cases from
Limbo and BetterTLS, 55 ICAM card inventories and 32 recorded TWIC test cards.

The full build selects **2,630 C cases** across build configurations. The C++
suite runs **244 test cases**. Rust runs **1,667 tests** with all features
and extended tests enabled. The installed Python client replays **10,133** of
the Wycheproof cases. Python, .NET and Rust also test the native library under
four build profiles each.

Run `make test` for quick feedback or `make test-full` for the full native suite
with OpenSSL comparisons. See [test counts by suite and algorithm](docs/verification.md#test-counts),
[host and hardware tests](docs/testing.md) and [Rust tests](docs/rust-testing.md).

## Versioning

Releases follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). The C API
comprises the installed headers, documented behavior and status values, build options, and the
installed CMake target. Include `<tiny_crypto/common.h>` for the integer macros
`TC_VERSION_MAJOR`, `TC_VERSION_MINOR` and `TC_VERSION_PATCH`. They identify the headers at
compile time. Check the [configuration](docs/configuration.md) for enabled operations and
the [host ABI](docs/ffi.md#scope) when loading a shared library. The C and C++ library, Rust crates,
Python package and .NET assembly share one release version. The host ABI uses the major version.

For 2.x upgrades, [rebuild consumers](docs/migration-3.0.md) and review
[CMS envelope defaults](docs/migration-3.0.md#update-cms-envelope-settings) and
[DES performance](docs/migration-3.0.md#check-des-and-triple-des-performance).
Callers upgrading from 1.x follow
[Migrating to 2.0](docs/migration-2.0.md).

## License

Project code is licensed under [GPL-2.0-or-later](LICENSE), with an additional permission to link
substantially unmodified Espressif ESP-IDF libraries, including by static linking (see the top of
[LICENSE](LICENSE)). Unicode normalization tables use the
[Unicode License v3](LICENSES/Unicode-3.0.txt). Bundled test suites and corpora retain their own
licenses under `tests/` and `LICENSES/` and are excluded from installed packages and embedded
builds.

For alternate licensing terms, email [licensing@mistial.dev](mailto:licensing@mistial.dev).
