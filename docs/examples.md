<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Build and run Tiny-Crypto-C examples

Each standalone example has a build target and a matching test. Start with the signed image
example below to build one program and check its exit status. The table lists the source files
and target names for other tasks.

Run these commands from the root of a [full checkout](building.md#choose-a-source-package).
For board projects, see [Arduino](building.md#arduino-ide), [PlatformIO](building.md#platformio),
[ESP-IDF](esp32-p4.md), [Flipper Zero](flipper.md) or the
[Tiny-Crypto-Rust Pico example](rust-testing.md#run-aes-128-on-pico-or-pico-2).

## Standalone programs

Configure the host build using the first command in [Running the tests](testing.md).
To build and run one example with its matching feature selections, use its target name
in both commands.

```sh
cmake --build build --config Release --target test_signed_image_example
ctest --test-dir build -C Release -R '^test_signed_image_example$' --output-on-failure
```

| Task                                                           | Source with `main`                                   | Target                          |
| -------------------------------------------------------------- | ---------------------------------------------------- | ------------------------------- |
| [Verify an image](ec.md#verify-a-signed-image-in-c)            | [signed_image.c](../examples/signed_image.c)         | `test_signed_image_example`     |
| [Wrap and recover a key](aes-kw.md)                            | [aes_kw.c](../examples/aes_kw.c)                     | `test_aes_kw_example`           |
| [Derive a key](hkdf.md)                                        | [hkdf.c](../examples/hkdf.c)                         | `test_hkdf_example`             |
| [Exchange a command and response](scp.md#local-scp03-exchange) | [scp03_exchange.c](../examples/scp03_exchange.c)     | `test_scp03_exchange_example`   |
| [Run both OSDP roles](osdp-sc.md)                              | [osdp_sc_exchange.c](../examples/osdp_sc_exchange.c) | `test_osdp_sc_exchange_example` |

## Installed clients

Build the library once and point each client project at the same install prefix. The
following commands use a single-configuration generator in a POSIX shell. The
[twic target](targets.md#twic) includes the PIV and CMS operations these clients need.
For a general CMS client with the desktop algorithm set, omit `-DTINY_CRYPTO_TARGET=twic`.

```sh
cmake -S . -B build-library -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_RESOURCE_PROFILE=desktop -DTINY_CRYPTO_TARGET=twic \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_BENCHMARKS=OFF
cmake --build build-library --parallel
cmake --install build-library --prefix "$PWD/build-install"
```

Set `project` to a directory name from the table. Both reader projects use POSIX services
and PC/SC. On macOS they link the system framework. On Linux install the PC/SC
development files and `pkg-config`.

| Project                                                         | Commands                                | Usage                                                       |
| --------------------------------------------------------------- | --------------------------------------- | ----------------------------------------------------------- |
| [cms_check](../examples/cms_check/CMakeLists.txt)               | `cms_check`                             | [Validate CMS from files](cms.md#command-line-example)      |
| [credential_check](../examples/credential_check/CMakeLists.txt) | `credential_check`, `twic_authenticate` | [Inspect or authenticate a card](credential-reader.md)      |
| [piv_inspect](../examples/piv_inspect/CMakeLists.txt)           | `piv_inspect`                           | [Inspect a PIV inventory](piv-card-check.md#inspect-a-card) |

```sh
project=cms_check
cmake -S "examples/$project" -B "build/$project" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$PWD/build-install"
cmake --build "build/$project"
```

The executables are in `build/$project/`. For either reader project, run
`ctest --test-dir "build/$project" --output-on-failure` to check command-line handling
before connecting a reader.

The credential reader requires POSIX memory locking and core-file controls.
On Unix systems other than macOS, its CMake project finds `libpcsclite` through `pkg-config`.
[twic_authenticate.c](../examples/twic_authenticate.c) coordinates reader selection,
card operations and validation.

## Reusable helpers

The clients' CMake files list their supporting source files. Start with
[credential_pcsc.c](../examples/credential_pcsc.c) for transport,
[credential_system.c](../examples/credential_system.c) for host services or
[credential_validate.c](../examples/credential_validate.c) for validation. Applications
using their own platform services can call the [native APIs](api.md) directly.

[DRBG seeding](drbg.md#example), [RSA key loading](rsa.md) and
[PKI workflows](README.md#examples-and-automated-checks) also provide callable helpers.
