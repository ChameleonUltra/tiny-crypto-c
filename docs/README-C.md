<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto-C · Embedded cryptography for C99 and C++11

Tiny-Crypto-C is the C99 library behind the Tiny-Crypto family. The default build
includes AES-128 CTR and SHA-256. On an Arduino Uno, the complete AES-CTR sketch
uses 3,936 bytes of flash and 334 bytes of static RAM. For a firmware updater,
enable signature verification. For a card reader, add X.509 validation and secure
messaging.

[Quick Start](#quick-start) · [API Reference](#api-reference)

[Tiny-Crypto family](https://tiny-crypto.mistial.dev/#choose-a-language) ·
[Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/) ·
[OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/) ·
[Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/)

## Features

- **Caller-owned memory.** Supply the buffers, contexts and scratch space. The C library runs
  without heap allocation. Set parsing limits and work budgets for larger validation tasks.
- **Compile-time selection.** Choose algorithms, key sizes and operations. For example, a
  firmware updater can include signature verification and leave key generation to the signer.
- **C++11 wrappers.** Pass arrays by reference and use scoped objects that clear their
  cryptographic contexts on destruction.
- **Timing choices.** AES and DES default to constant-time S-boxes. The optional `fast` mode
  uses secret-indexed table lookups. See the [implementation choices][config].

### Arduino Uno footprint

These are complete linked sketches, including Arduino startup, serial output and self-test
vectors. PlatformIO Core 6.1.19 used Atmel AVR 5.1.0, Arduino AVR 5.2.0 and AVR GCC 7.3.0.

| Included sketch      | Flash (bytes) | Static RAM (bytes) |
| -------------------- | ------------: | -----------------: |
| [AESCTR][aes-sketch] |         3,936 |                334 |
| [SHA256][sha-sketch] |         7,358 |                272 |

Static RAM excludes the runtime stack. Measure peak stack use in your firmware. For smaller
programs that isolate individual operations, see the [Uno and Pico 2 benchmarks][bench].

### Choosing a library

| Library            | Typical use                             | Integration                                      |
| ------------------ | --------------------------------------- | ------------------------------------------------ |
| Tiny-Crypto-C      | Verify signed data or card credentials  | C sources and caller-owned buffers               |
| [Mbed TLS][mbed]   | TLS, DTLS and X.509                     | [TF-PSA-Crypto][psa] supplies the PSA Crypto API |
| [wolfCrypt][wolf]  | Hardware acceleration on selected chips | [`--enable-cryptonly`][wc]                       |
| [Monocypher][mono] | [X25519 and BLAKE2b][mono-api]          | Add `monocypher.c` and `monocypher.h`            |

## Supported Algorithms

Select the families your protocol requires. The [configuration guide][config] lists the
switches and their dependencies.

| Task                         | Available operations                                           |
| ---------------------------- | -------------------------------------------------------------- |
| Authenticated encryption     | AES-GCM, CCM, EAX, EAX′ and SIV                                |
| Encryption and key wrap      | AES-CTR, CBC, ECB, OFB, AES-KW and KWP, ChaCha20, Salsa20      |
| Hashes and authentication    | SHA-2, BLAKE2, HMAC, CMAC, KMAC and ISO 9797-1 retail MAC      |
| Key derivation               | HKDF, PBKDF2, KBKDF, SSKDF and AN10922                         |
| Random bit generation        | Hash_DRBG, HMAC_DRBG and CTR_DRBG with caller-supplied entropy |
| Public keys                  | RSA, ECDSA, ECDH and elliptic curve point operations           |
| Certificates and signed data | X.509 paths, CRLs, OCSP and CMS SignedData                     |

The library also supports [PIV and TWIC credentials][cards], [GlobalPlatform SCP][scp] and
[OSDP Secure Channel][osdp]. For legacy systems using DES, TDEA, SHA-1 or MD5, check the
[algorithm restrictions][legacy].

## Quick Start

### Arduino and PlatformIO

For Arduino IDE, place the extracted library under `libraries/tiny-crypto-c` in your
sketchbook. Open the **SHA256** or **AESCTR** example.

With PlatformIO, run these commands from the library root to build both sketches for Uno.

```sh
pio run -d examples/SHA256
pio run -d examples/AESCTR
```

After uploading a sketch, open the serial monitor at **115200 baud** and reset the board.
A successful check prints `SHA-256 self-test passed` or `AES-CTR self-test passed`.
The AES example uses public test vectors. CTR provides confidentiality only. For packets
that also require authentication, see [authenticated encryption][ae].

### C99

Save this as `digest.c` at the library root. It hashes the three bytes of `abc`.

```c
#include <stdio.h>
#include <tiny_crypto/hash.h>

int main(void)
{
  const uint8_t message[] = {'a', 'b', 'c'};
  uint8_t digest[TC_SHA256_DIGESTLEN];
  if (TC_SHA256_digest((TC_bytes){message, sizeof message}, digest) != TC_OK)
    return 1;
  for (size_t i = 0; i < sizeof digest; ++i)
    printf("%02x", (unsigned)digest[i]);
  putchar('\n');
  return 0;
}
```

Build the example with a Unix-style compiler.

```sh
cc -std=c99 -Os -Isrc digest.c src/common.c src/hash.c src/hash_core.c -o digest
./digest
```

### C++11

Save this as `stream.cpp` to hash the same message in two pieces. The destructor clears
the context on every return path.

```cpp
#include <cstdio>
#include <tiny_crypto/hash.hpp>

int main()
{
  tiny_crypto::SHA256 hash;
  const uint8_t first[] = {'a'};
  const uint8_t rest[] = {'b', 'c'};
  uint8_t digest[tiny_crypto::SHA256::digest_size];
  if (hash.update(first) != TC_OK || hash.update(rest) != TC_OK || hash.finish(digest) != TC_OK)
    return 1;
  for (uint8_t byte : digest)
    std::printf("%02x", static_cast<unsigned>(byte));
  std::putchar('\n');
  return 0;
}
```

Compile the library as C and link the objects with the C++ compiler.

```sh
cc -std=c99 -Os -Isrc -c src/common.c src/hash.c src/hash_core.c
c++ -std=c++11 -Os -Isrc stream.cpp common.o hash.o hash_core.o -o stream
./stream
```

Both programs print `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

### Select additional features

For AES-GCM and HMAC-SHA-256, add these settings to your application's PlatformIO
environment. Rebuild the library and application with the same configuration.

```ini
build_flags =
    -DTC_AES_ENABLE_GCM=1
    -DTC_ENABLE_HMAC=1
```

For Arduino IDE, use a [shared sketchbook configuration][arduino]. For direct-source builds,
set [`TC_USER_CONFIG`][ds] for all C and C++ files. In a full repository checkout,
[CMake] exposes the corresponding `TINY_CRYPTO_*` options.

## API Reference

Use individual headers such as `<tiny_crypto/hash.h>` or `<tiny_crypto/hash.hpp>`.
The umbrella headers `<tiny_crypto/tiny_crypto.h>` and `<tiny_crypto/tiny_crypto.hpp>`
expose the enabled APIs.

- [C API][api] covers result codes, input lifetimes, output capacities and failure handling.
- [C++ wrappers][cpp] lists the classes and their headers.
- [Signature verification in C][ec] shows how to check a firmware image.
- [Credential validation][cards] explains the trust inputs for a card reader.

## License

[GNU General Public License, version 2 or later][license] (`GPL-2.0-or-later`).
The package includes the license text and additional notices in `LICENSES/`.

[ae]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/api.md#authenticated-encryption
[aes-sketch]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/examples/AESCTR/AESCTR.ino
[api]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/api.md
[arduino]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/building.md#arduino-ide
[bench]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/benchmarks.md
[cards]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/credential-validation.md
[cmake]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/building.md#cmake
[config]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/configuration.md
[cpp]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/cpp.md
[ds]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/building.md#direct-source-builds
[ec]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/ec.md#verify-a-signed-image-in-c
[legacy]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/targets.md#standards-status
[license]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/LICENSE
[mbed]: https://github.com/Mbed-TLS/mbedtls
[mono]: https://monocypher.org/
[mono-api]: https://monocypher.org/manual/
[osdp]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/osdp-sc.md
[psa]: https://github.com/Mbed-TLS/TF-PSA-Crypto
[scp]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/scp.md
[sha-sketch]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/examples/SHA256/SHA256.ino
[wc]: https://www.wolfssl.com/documentation/manuals/wolfssl/chapter02.html
[wolf]: https://www.wolfssl.com/products/wolfcrypt/
