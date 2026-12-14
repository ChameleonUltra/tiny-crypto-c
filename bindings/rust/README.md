<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto-Rust · Heap-free cryptography for `no_std`

Tiny-Crypto-Rust wraps the Tiny-Crypto family's C99 code in a safe Rust API.
Cargo builds the native code for your target. Both crates start with an empty
feature set. For firmware verification, pair `sha256` with `p256-ecdsa-verify-prehashed`.
For a card reader, select secure channels, certificate validation and PIV or TWIC support.

[Quick Start](#quick-start) · [API Reference](#api-reference)

[Tiny-Crypto family](https://tiny-crypto.mistial.dev/#choose-a-language) ·
[Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/) ·
[OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/) ·
[Tiny-Crypto-Python](https://tiny-crypto.mistial.dev/python/)

## Features

- **`tiny-crypto-rust` 3.0.0** provides the safe API. Rust values own keys and
  contexts. You supply output buffers and reusable workspaces for larger operations.
- **`tiny-crypto-c-sys` 3.0.0** builds the native archive and generates raw
  bindings with bindgen. Use it directly when you need the C interface and
  can uphold its pointer, lifetime and buffer requirements. The safe crate
  depends on this exact version.

Select features by operation. For example, a receiver can request
`aes128-gcm-open` independently of `aes128-gcm-seal`.

Cargo combines requests from all dependencies. Inspect `cargo tree -e features`
and `tiny_crypto_rust::BUILD_REPORT` to see what the build selected. An
[application manifest](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#application-builds)
can restrict the allowed operations and set flash and RAM budgets. Check
those budgets against the linked firmware image.

## Supported Algorithms

| Task                                 | Examples                                                          |
| ------------------------------------ | ----------------------------------------------------------------- |
| Hash and authenticate messages       | SHA-2, HMAC-SHA-256, AES-CMAC                                     |
| Encrypt and authenticate records     | AES-GCM, AES-CCM                                                  |
| Establish keys and verify signatures | ECDH, ECDSA, RSA-PSS                                              |
| Protect card and reader traffic      | GlobalPlatform SCP01, SCP02, SCP03 and SCP11, OSDP Secure Channel |

Enable `osdp-sc` for OSDP Secure Channel or select `scp01`, `scp02`, `scp03`
or `scp11` for GlobalPlatform. Use the application manifest for finer choices
such as `piv-get-data`, `twic-get-data` and `twic-uuid-match`.

## Quick Start

Use the matching 3.0.0 checkout. Install Rust 1.85 or newer, CMake 3.24 or newer,
a C compiler for your target
and [libclang for bindgen](https://rust-lang.github.io/rust-bindgen/requirements.html).
If bindgen cannot locate libclang, set `LIBCLANG_PATH` to its directory.

### Hash a message with the safe crate

Run these commands in the parent directory of your
[tiny-crypto-c](https://github.com/mistial-dev/tiny-crypto-c) checkout.

```sh
cargo new hash-demo
cd hash-demo
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features sha256
```

Save this as `src/main.rs` and run `cargo run` on the host.

```rust
use tiny_crypto_rust::{hash::Sha256, Error};

fn main() -> Result<(), Error> {
    let digest = Sha256::digest(b"abc")?;
    for byte in digest {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
```

The expected digest is `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`.

### Inspect a raw binding build

From the same parent directory, create a separate application for the sys crate.

```sh
cargo new native-demo
cd native-demo
cargo add --path ../tiny-crypto-c --features sha256
```

Save this as `src/main.rs` and run `cargo run` to print the native settings
and selected operations as JSON.

```rust
fn main() {
    println!("{}", tiny_crypto_c_sys::BUILD_REPORT);
}
```

## API Reference

The [Rust guide](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust.md)
links to examples for common tasks. See the
[Rust selector reference](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md)
for safe methods and the [C API](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/api.md)
for raw buffer contracts.

The [credential APIs](https://github.com/mistial-dev/tiny-crypto-c/blob/master/docs/rust-reference.md#cards-certificates-and-wire-formats)
borrow fields from card responses. Treat parsed data as untrusted until you
authenticate the signed content and validate the signer's X.509 path, usage
and revocation status under your trust policy.

### Choosing a Rust API

| Library                                            | How you select operations                                                                             | Example use                                                              |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Tiny-Crypto-Rust                                   | Cargo features and an optional application manifest configure the C build.                            | Share card protocols and cryptography across Rust and C firmware.        |
| [RustCrypto](https://github.com/RustCrypto/traits) | Combine algorithm crates through shared traits such as [`Digest`](https://docs.rs/sha2/latest/sha2/). | Write a generic hash function and supply `Sha256` as its implementation. |
| [ring](https://docs.rs/ring/latest/ring/)          | Choose algorithms through modules such as `aead`, `agreement` and `signature` in one crate.           | Use one API for key agreement, authenticated encryption and signatures.  |

## License

Both crates use [GPL-2.0-or-later with the ESP-IDF linking exception](https://github.com/mistial-dev/tiny-crypto-c/blob/master/LICENSE).
