<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# OpenPhysical.TinyCryptoNet · Cryptography and smart card protocols for .NET 8

OpenPhysical.TinyCryptoNet is the .NET library in the Tiny-Crypto family.
Hash a message directly from a `ReadOnlySpan<byte>` into a buffer you own,
validate a certificate or open a secure channel to a card. The managed assembly
has no third-party dependencies. To limit deployment size, build the native
library with only the operations and key sizes your application uses.

[Quick Start](#quick-start) · [API Reference](#api-reference)

[Tiny-Crypto family](https://tiny-crypto.mistial.dev/#choose-a-language) ·
[Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/) ·
[Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/) ·
[Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/)

## Features

- Pass input and output as spans. Hash a message in one call or in chunks.
- Parse PIV and TWIC objects. Validate certificates and CMS signatures with
  explicit trust anchors and work limits.
- Read a [TWIC Privacy Key](https://tiny-crypto.mistial.dev/dotnet/twic/)
  from a card or barcode and encrypt or decrypt private objects in place.
- Manage GlobalPlatform SCP01, SCP02, SCP03, SCP11 and OSDP Secure Channel
  sessions while your application handles transport.

The NuGet package supplies `OpenPhysical.TinyCryptoNet.dll` and XML API
documentation. Build the native `tiny-crypto-c-ffi` library
from the same revision for the application's OS and process architecture.
The separate full-profile CI artifact bundles both libraries.

## Supported Algorithms

The native build selects which operations and key sizes are available.

- **Hashes and MACs** include SHA-2, BLAKE2b, BLAKE2s, HMAC, CMAC and KMAC256.
- **Encryption** includes AES-GCM, CCM, EAX, EAX-prime, SIV, ChaCha20 and
  Salsa20. The stream ciphers require separate authentication.
- **Key handling** includes HKDF, PBKDF2, KBKDF, SSKDF, AN10922 and AES
  key wrap with or without padding.
- **Signature verification** covers ECDSA and RSA PKCS #1 v1.5 and PSS.

## Quick Start

From the 3.0.0 source root on Linux or macOS, use a C compiler, CMake 3.24+
and the .NET 8 SDK. These commands create a temporary local package feed
and console project.

```sh
work=$(mktemp -d)
cmake -S . -B "$work/native" -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_ENABLE_SHA256=ON
cmake --build "$work/native" --target tiny-crypto-c-ffi
dotnet pack bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj -c Release -o "$work/feed"
dotnet new console -f net8.0 -o "$work/demo" --no-restore
dotnet add "$work/demo" package OpenPhysical.TinyCryptoNet --version 3.0.0 \
  --source "$work/feed" --package-directory "$work/packages"
```

Replace `$work/demo/Program.cs` with this example.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

int size = Digest.GetSize(DigestAlgorithm.Sha256);
if (size == 0)
    throw new NotSupportedException("Enable SHA-256 in the native library.");
byte[] digest = new byte[size];
int written = Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, digest);
Console.WriteLine(Convert.ToHexString(digest.AsSpan(0, written)));
```

The digest goes into a normal byte array. `AsSpan(0, written)` selects the
bytes the library wrote without copying them. You can reuse the same array
for the next message once you finish reading the digest.

Build and run in the same shell.

```sh
dotnet build "$work/demo" --no-restore -o "$work/app"
ext=so
if [ "$(uname -s)" = Darwin ]; then ext=dylib; fi
cp -L "$work/native/libtiny-crypto-c-ffi.$ext" "$work/app/"
dotnet "$work/app/demo.dll"
```

The program prints the SHA-256 digest of the UTF-8 bytes of `abc`.

```text
BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD
```

On Windows, place `tiny-crypto-c-ffi.dll` beside the application. The binding
checks host ABI 3 and native record layouts on first use. A mismatch raises
`PlatformNotSupportedException`.

## API Reference

The package includes `OpenPhysical.TinyCryptoNet.xml` with parameter, return value and
exception documentation. See the
[host API guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/ffi.md#net)
for profiles, error handling and installed client tests.

- Use `Digest.GetSize` and `IncrementalDigest.GetSize` to check one-shot
  and streaming availability separately. Zero means disabled.
- Use `Fascn.Read`, `Chuid.Read` and `PivSecurity.Read` for parsing.
  Use `Validation.ValidateCertificate`, `Validation.ValidateCardCertificate`
  and `Validation.ValidateCms` for trust decisions.
- Dispose streaming and session objects with `using`. A successful
  `IncrementalDigest.Finish` consumes the current message.

For the same digest in two chunks, replace `Program.cs` with the following
and repeat the build and run commands.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

using var hash = new IncrementalDigest(DigestAlgorithm.Sha256);
hash.AppendData("a"u8);
hash.AppendData("bc"u8);
byte[] digest = new byte[hash.HashLengthInBytes];
int written = hash.Finish(digest);
Console.WriteLine(Convert.ToHexString(digest.AsSpan(0, written)));
```

## Comparison

| Library                                                                                                                | Typical uses                                                                    | Deployment footprint                                                                                            |
| ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| OpenPhysical.TinyCryptoNet                                                                                             | Share C implementations of SCP03, SCP11, OSDP and AN10922 with embedded clients | Managed assembly plus a native build for each OS and architecture. CMake selects operations and key sizes.      |
| [System.Security.Cryptography](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography) | Hashes, symmetric encryption and signatures using .NET APIs                     | Included in .NET. Algorithm availability depends on the underlying OS libraries.                                |
| [Bouncy Castle .NET](https://www.bouncycastle.org/documentation/documentation-c/)                                      | CMS, OpenPGP, TLS and X.509 certificate generation                              | Add the [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography/) managed package. |

When you compare deployment sizes, include the application and every native
library it needs on the target system.

## License

The package includes the project's [GPL-2.0-or-later license][license]
and its additional permission for linking Espressif ESP-IDF libraries.

[license]: https://github.com/mistial-dev/tiny-crypto-c/blob/master/LICENSE
