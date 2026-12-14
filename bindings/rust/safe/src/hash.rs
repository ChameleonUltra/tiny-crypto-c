// SPDX-License-Identifier: GPL-2.0-or-later
//! One-shot digests and incremental hashers.
//!
//! Choose a digest such as `sha256` to enable both operations. An application
//! manifest can select `sha256-oneshot` or `sha256-stream` independently.

#![cfg_attr(
    all(tc_capability = "sha256-oneshot", not(tc_capability = "sha256-stream")),
    doc = r#"
A one-shot SHA-256 build provides `digest` without a streaming context.

```compile_fail,E0599
use tiny_crypto_rust::hash::Sha256;
let _ = Sha256::new();
```
"#
)]
#![cfg_attr(
    all(tc_capability = "sha256-stream", not(tc_capability = "sha256-oneshot")),
    doc = r#"
A streaming SHA-256 build provides `new`, `update`, and `finalize`.

```
use tiny_crypto_rust::hash::Sha256;
# fn main() -> Result<(), tiny_crypto_rust::Error> {
let mut hash = Sha256::new()?;
hash.update(b"abc")?;
assert_eq!(hash.finalize()?[..4], [0xba, 0x78, 0x16, 0xbf]);
# Ok(())
# }
```

```compile_fail,E0599
use tiny_crypto_rust::hash::Sha256;
let _ = Sha256::digest(b"abc");
```
"#
)]

use crate::{span, status, Error};
#[cfg(tc_hash_stream)]
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

macro_rules! hasher {
    ($(#[$attribute:meta])* $oneshot:literal, $stream:literal, $name:ident, $size:literal, $context:ident, $init:ident,
     $update:ident, $final:ident, $clear:ident, $digest:ident) => {
        #[cfg(tc_capability = $stream)]
        $(#[$attribute])*
        /// Incremental digest state for the selected hash algorithm.
        /// Dropping the hasher clears its native context.
        pub struct $name(sys::$context);

        #[cfg(all(tc_capability = $oneshot, not(tc_capability = $stream)))]
        $(#[$attribute])*
        pub struct $name {
            _private: (),
        }

        #[cfg(tc_capability = $stream)]
        impl $name {
            /// Create a new hasher with an empty message.
            pub fn new() -> Result<Self, Error> {
                let mut context = MaybeUninit::<sys::$context>::zeroed();
                // SAFETY: The output points to aligned storage of the selected hash type.
                status(unsafe { sys::$init(context.as_mut_ptr()) })?;
                // SAFETY: The selected hash initialized its full native context.
                Ok(Self(unsafe { context.assume_init() }))
            }

            /// Add the next part of the message.
            ///
            /// Call this method in message order. Any number of chunks may be
            /// supplied before [`finalize`](Self::finalize).
            pub fn update(&mut self, input: &[u8]) -> Result<(), Error> {
                // SAFETY: The byte slice cannot overlap the exclusively borrowed state.
                status(unsafe { sys::$update(&mut self.0, span(input)) })
            }

            /// Finish hashing and return the complete digest.
            ///
            /// This consumes the hasher, so it cannot accept more input.
            pub fn finalize(mut self) -> Result<[u8; $size], Error> {
                let mut output = [0; $size];
                // SAFETY: The output has the full digest size and is disjoint from the state.
                status(unsafe { sys::$final(&mut self.0, output.as_mut_ptr()) })?;
                Ok(output)
            }
        }

        #[cfg(tc_capability = $oneshot)]
        impl $name {
            /// Hash one complete message and return its digest.
            pub fn digest(input: &[u8]) -> Result<[u8; $size], Error> {
                let mut output = [0; $size];
                // SAFETY: The output has the full digest size and is disjoint from input.
                status(unsafe { sys::$digest(span(input), output.as_mut_ptr()) })?;
                Ok(output)
            }
        }

        #[cfg(tc_capability = $stream)]
        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: The hasher owns the writable native context.
                unsafe { sys::$clear(&mut self.0) }
            }
        }
    };
}

hasher!(
    /// MD5 checksums for compatibility with existing formats.
    /// Use authenticated transport or an independent trust check for the input.
    "md5-oneshot",
    "md5-stream",
    Md5,
    16,
    TC_MD5_ctx,
    TC_MD5_init,
    TC_MD5_update,
    TC_MD5_final,
    TC_MD5_ctx_clear,
    TC_MD5_digest
);
hasher!(
    /// SHA-1 digests for compatibility with existing formats and protocols.
    "sha1-oneshot",
    "sha1-stream",
    Sha1,
    20,
    TC_SHA1_ctx,
    TC_SHA1_init,
    TC_SHA1_update,
    TC_SHA1_final,
    TC_SHA1_ctx_clear,
    TC_SHA1_digest
);
hasher!(
    /// SHA-224 digests.
    "sha224-oneshot",
    "sha224-stream",
    Sha224,
    28,
    TC_SHA224_ctx,
    TC_SHA224_init,
    TC_SHA224_update,
    TC_SHA224_final,
    TC_SHA224_ctx_clear,
    TC_SHA224_digest
);
hasher!(
    /// SHA-256 digests.
    "sha256-oneshot",
    "sha256-stream",
    Sha256,
    32,
    TC_SHA256_ctx,
    TC_SHA256_init,
    TC_SHA256_update,
    TC_SHA256_final,
    TC_SHA256_ctx_clear,
    TC_SHA256_digest
);
hasher!(
    /// SHA-384 digests.
    "sha384-oneshot",
    "sha384-stream",
    Sha384,
    48,
    TC_SHA384_ctx,
    TC_SHA384_init,
    TC_SHA384_update,
    TC_SHA384_final,
    TC_SHA384_ctx_clear,
    TC_SHA384_digest
);
hasher!(
    /// SHA-512 digests.
    "sha512-oneshot",
    "sha512-stream",
    Sha512,
    64,
    TC_SHA512_ctx,
    TC_SHA512_init,
    TC_SHA512_update,
    TC_SHA512_final,
    TC_SHA512_ctx_clear,
    TC_SHA512_digest
);
