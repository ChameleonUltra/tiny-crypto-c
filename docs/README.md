<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto library guide

Choose a Tiny-Crypto library for your application.

- [Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/) for C99 firmware and C++11 wrappers.
- [Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/) for `no_std` applications and raw C bindings.
- [OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/) for .NET 8 applications.
- [Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/) for Python scripts and card readers.

All four use the same native code. The [build instructions](building.md) and
[configuration guide](configuration.md) show how to select operations. The
[C API reference](api.md) covers buffer ownership, status values and workspace sizes.

## Clients

- [C++](cpp.md) covers [CMS](cpp-cms.md), [PIV objects](cpp-piv-objects.md),
  [X.509 validation](cpp-x509-validation.md), [SCP01 and SCP02](cpp-scp-tdea.md)
  and [SCP03](cpp-scp03.md).
- [Safe Rust](rust.md) includes the [operation reference](rust-reference.md)
  and [SCP03](rust-scp03.md).
- The [host ABI](ffi.md) serves [Python](python.md), [.NET](ffi.md#net)
  and [Rust FFI](ffi.md#rust-host-abi).
- [Flipper](flipper.md), [Flipper resources](flipper-resources.md) and
  [ESP-IDF](esp32-p4.md) cover firmware integration.

## Selecting code

[features.json](../cmake/features.json) maps C macros to build options.
`value_sets` defines named choices and their numeric values. `core_sources` lists
unconditional files. `shared_sources` selects a file when any listed feature needs it.
`retired_options` identifies obsolete settings and their replacements.
Check [config.h](../src/tiny_crypto/config.h) for defaults and dependencies.

## Choose a credential workflow

| Input and decision                                              | Guide                                             |
| --------------------------------------------------------------- | ------------------------------------------------- |
| Decide whether a certificate or signed CMS object is trusted    | [Validation](validation.md)                       |
| Combine retained card evidence, trust and a live key proof      | [Credential validation](credential-validation.md) |
| Assess individual inventory checks against a required set       | [PIV card report](piv-card-check.md)              |
| Connect a PC/SC reader to inspect a card or authenticate a TWIC | [Reader commands](credential-reader.md)           |

## Examples and automated checks

[Build an example](examples.md) or [reproduce the embedded measurements](benchmarking.md).

| Example                                                                                                                              | How it is checked                                                                                                |
| ------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| [Signed image](../examples/signed_image.c)                                                                                           | [Native tests](../cmake/Tests.cmake) run `test_signed_image_example`                                             |
| [GCM packet](api.md#authenticated-encryption) and [HMAC command](api.md#message-authentication)                                      | [Documentation checks](../tests/test_doc_sync.py) compile the snippets with the configured C compiler            |
| [CMS](../examples/cms_check.c), [certificate](../examples/x509_client.c) and [credential](../examples/credential_workflow.c) helpers | [Installed consumer](../tests/cmake/installed_consumer.cmake) builds and runs tests against an installed package |
| [Arduino AES](../examples/AESCTR/AESCTR.ino), [SHA-256](../examples/SHA256/SHA256.ino) and [ESP32-P4](esp32-p4.md)                   | [CI](../.github/workflows/ci.yml) builds with PlatformIO or ESP-IDF                                              |
| [Flipper probe](flipper.md#build-a-probe)                                                                                            | [SDK workflow](../.github/workflows/flipper.yml) links each preset and runs APPCHK                               |

## Verification

Use [host checks](testing.md), [Rust tests](rust-testing.md) and [TWIC replay](twic-replay.md)
to exercise the [test cases by suite and algorithm](verification.md#test-counts).
