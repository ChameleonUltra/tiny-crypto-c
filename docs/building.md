<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Building Tiny-Crypto-C

[Tiny-Crypto-C](README-C.md) builds as a static C99 library with optional
[C++11 wrappers](cpp.md). Public headers live under `src/tiny_crypto/`, matching
the Arduino library layout.

- C code includes `<tiny_crypto/tiny_crypto.h>` or an individual module header.
- C++ code includes `<tiny_crypto/tiny_crypto.hpp>` or an individual `.hpp` wrapper in namespace
  `tiny_crypto`.

[Tiny-Crypto-Rust](rust.md) builds the C sources through Cargo. For
[Tiny-Crypto-Python](python.md), [OpenPhysical.TinyCryptoNet](../bindings/dotnet/README.md)
or [Rust FFI](ffi.md#rust-host-abi), build the [shared library](ffi.md#build-and-install).

## Choose a source package

- Use a Git checkout for tests, measurements and code generation. It includes
  `tests/`, the offline vectors and all of `tools/`.
- Use a [source archive](../.gitattributes) for a [CMake build](#cmake). It contains
  the sources, bindings, examples, documentation and three package staging scripts.
- The Arduino and PlatformIO package contains sources, public headers, package
  metadata, licenses and two sketches.
- The [Flipper Zero package](flipper.md) includes the port, generated presets and a
  uFBT template that shares the selected sources and configuration with the app.

To stage a package from a checkout or source archive, choose a new or empty directory
outside the source tree. Run the command for your platform.

```sh
python3 tools/stage_embedded_package.py ../tiny-crypto-arduino
python3 tools/stage_embedded_package.py --flipper ../tiny-crypto-flipper
```

## PlatformIO

Use PlatformIO Core 6.1.19 from the checkout or extracted library root. Each sketch
uses the [shared project configuration](../examples/platformio.ini) and links to this
copy of the library. The default board is Arduino Uno. Select an ESP32 Dev Module or
STM32 Nucleo F401RE with `-e`.

```sh
pio run -d examples/AESCTR
pio run -d examples/SHA256 -e esp32dev
pio run -d examples/AESCTR -e nucleo_f401re
```

The sketches print the self-test result at 115200 baud when run on the board.
For your own project, add the archive from the PlatformIO CI artifact to the
environment's `lib_deps`. Replace the example path with its absolute location.

```ini
[env:uno]
platform = atmelavr@5.1.0
board = uno
framework = arduino
lib_deps = file:///absolute/path/to/tiny-crypto-c.tar.gz
```

Include `<tiny_crypto/aes.h>` or `<tiny_crypto/hash.h>`. Apply any feature definitions
with environment-wide `build_flags` so the library and application agree.
Use the staged Arduino directory as the release input. Staging installs the
[C and C++ guide](README-C.md) as the package README and collects the two projects.
Packing the checkout directly selects the repository overview instead.

```sh
python3 tools/stage_embedded_package.py ../tiny-crypto-pio
pio pkg pack ../tiny-crypto-pio -o ../tiny-crypto-c.tar.gz
python3 tests/test_package_boundaries.py --archive ../tiny-crypto-c.tar.gz
```

## Make targets

Use Make to build or test the library on a host. The Makefile calls CMake and CTest.

```sh
make
make test            # quick suite, skips tests labelled extended
make test-full       # every test, including NIST CAVP and Wycheproof corpora
make test-sanitize   # address + undefined behavior sanitizers
make benchmark
make size
```

Make forwards every `TINY_CRYPTO_*` command-line variable to CMake.

```sh
make TINY_CRYPTO_ENABLE_HMAC=ON TINY_CRYPTO_AES_ENABLE_GCM=ON
```

## CMake

Use the [C quick start](README-C.md#quick-start) for a standalone archive. Add
[feature switches](configuration.md#select-operations) to its configure step. Use a
separate build directory for each configuration so cached choices stay independent.

| Build                                   | Configure and run                                 |
| --------------------------------------- | ------------------------------------------------- |
| Library and installed example clients   | [Example projects](examples.md#installed-clients) |
| Shared library for Python, .NET or Rust | [Host ABI](ffi.md#build-and-install)              |
| Routine or extended tests               | [Host checks](testing.md)                         |
| Embedded application profile            | [Targets](targets.md)                             |

To build tiny-crypto-c with your application, add it as a subproject.

```cmake
add_subdirectory(path/to/tiny-crypto-c)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

Host tests and benchmarks default to `ON` in a top-level repository checkout and to `OFF` in a
subproject or source archive.

## Installing

For the quick-start build, run
`cmake --install build-quick --config Release --prefix /path/to/install`. The install contains the
public headers, static archive, CMake package config, and generated `tiny_crypto/build_config.h`.
The generated header keeps structure layouts consistent with the archive in CMake and direct
consumers. A conflicting `-D` macro fails at compile time with
`"differs from the installed library configuration"`.

For a separate CMake project, set `CMAKE_PREFIX_PATH` to the install prefix when configuring.

```cmake
find_package(tiny-crypto-c 3.0 CONFIG REQUIRED)
target_link_libraries(firmware PRIVATE tiny-crypto-c::tiny-crypto-c)
```

Set `TINY_CRYPTO_BUILD_FFI=ON` to install the host shared library and its standalone ABI header
alongside the static package. [Building and loading the FFI](ffi.md)

## Firmware section removal

Set `TINY_CRYPTO_BUILD_SPLIT_SECTIONS=ON` to compile the static library with
`-ffunction-sections -fdata-sections` on GCC and Clang or `/Gy /Gw` on MSVC.
Enable removal of unused sections on the final executable with
`-Wl,--gc-sections` for GNU ld, `-Wl,-dead_strip` for Apple ld or `/OPT:REF`
for MSVC. The application controls the final link.

Run `bash tests/arm_sections.sh` with Arm GNU Toolchain and CMake to check
the linked Cortex-M4 flash budgets for SHA-256 and ASCII-only X.509 name
comparison. The probes use the desktop source selection and a single public
entry point per image. They measure code and read-only data without board
startup or an application.

## Direct-source builds

If you compile the C sources directly, define the [`TC_*` macros](configuration.md)
and set `TC_RESOURCE_PROFILE` to `TC_RESOURCE_MICRO`, `TC_RESOURCE_MINI` or `TC_RESOURCE_DESKTOP`.
Keep `src/tiny_crypto/` together when copying headers. [`config.h`](../src/tiny_crypto/config.h)
loads the `config_*.h` sections in dependency order and checks the resolved settings.

Set `TC_USER_CONFIG` to the same quoted header name for every C and C++ source, including
the application. For example, add `-Iconfig -DTC_USER_CONFIG='"app_crypto.h"'` to both
compiler commands in a POSIX shell. Place `app_crypto.h` in `config/`.
A definition in the sketch alone leaves separately compiled library files at their defaults.
For generated presets, copy the check header as well. Set `TC_EXPECTED_CONFIG_FINGERPRINT`
to the value in the generated manifest for every component.
[Fingerprint and configuration checks](configuration.md#direct-source-configuration)

With Microsoft Visual C++, pass `/Zc:preprocessor` when compiling against the
native C or C++ headers. The library's CMake target supplies this option.

See [Configuration](configuration.md) for all feature switches, resource profiles and tuning
options, and [Application targets](targets.md) for predefined algorithm sets.

## Arduino IDE

For the defaults, place the staged Arduino package under
`libraries/tiny-crypto-c` in your sketchbook and build its `SHA256` or `AESCTR` sketch.

For custom settings, keep a dedicated library copy in the project's sketchbook.
Create a self-contained header, such as `app_crypto.h`, with the desired definitions.
For example, enable HMAC-SHA-256 on the default profile with

```c
#define TC_ENABLE_HMAC 1
```

Stage the library with that header. Choose an empty destination outside the source tree.

```sh
python3 tools/stage_embedded_package.py --arduino-config app_crypto.h \
  ../sketchbook/libraries/tiny-crypto-c
```

The staged `build_config.h` includes a local copy of the settings in every library
source and sketch. Use one configuration method per build. The staged copy rejects
a second header selected through `TC_USER_CONFIG`. Restage and rebuild after changes.
