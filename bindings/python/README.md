<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto-Python

Use Python 3.9+ to verify signatures, hash files in chunks or exchange commands
with smart cards. Tiny-Crypto-Python calls the same native code as the other
members of the Tiny-Crypto family.

[Tiny-Crypto family](https://tiny-crypto.mistial.dev/#choose-a-language) ·
[Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/) ·
[Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/) ·
[OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/)

## Features

Install the `tiny-crypto-python` distribution and import `tiny_crypto`. The wheel
includes the Python modules. [Build the native library](https://tiny-crypto.mistial.dev/python/#install)
for the same architecture as your interpreter. When you load it, `Crypto` checks
the host ABI and workspace layout.

## Supported Algorithms

The native build determines which operations you can call. The
[signature example](https://tiny-crypto.mistial.dev/python/#hash-and-verify)
uses SHA-256 and P-256 ECDSA. The full profile also supports RSA-PSS, AES-GCM,
HMAC, HKDF, GlobalPlatform secure channels and OSDP Secure Channel.

## Quick Start

Save this as `hash.py`. Run `python hash.py /absolute/path/to/libtiny-crypto-c-ffi.so`
with the path to your trusted ABI 3 shared library built with SHA-256 enabled.

```python
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
print(crypto.digest(Digest.SHA256, b"abc").hex())
```

The expected digest is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

## API Reference

The [Python guide](https://tiny-crypto.mistial.dev/python/) covers buffer ownership,
exceptions and session cleanup. See the [host ABI](https://tiny-crypto.mistial.dev/ffi/)
for native build profiles.

## License

[GPL-2.0-or-later with the ESP-IDF linking exception](https://github.com/mistial-dev/tiny-crypto-c/blob/master/LICENSE).
