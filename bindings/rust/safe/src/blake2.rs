// SPDX-License-Identifier: GPL-2.0-or-later
//! Sequential BLAKE2b and BLAKE2s with optional keys (RFC 7693).
//!
//! Select the digest size before the first update. The length is part of
//! the computation, so a shorter digest requires its own initialization.
//!
//! ```
//! use tiny_crypto_rust::blake2::Blake2s;
//! # fn main() -> Result<(), tiny_crypto_rust::Error> {
//! let mut digest = [0; 32];
//! let mut hash = Blake2s::new(digest.len())?;
//! hash.update(b"a")?;
//! hash.update(b"bc")?;
//! hash.finalize_into(&mut digest)?;
//! assert_eq!(digest[..4], [0x50, 0x8c, 0x5e, 0x8c]);
//! # Ok(())
//! # }
//! ```

use crate::{buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

macro_rules! blake2 {
    ($name:ident, $ctx:ident, $init:ident, $update:ident, $final:ident, $clear:ident,
     $digest_bytes:ident, $key_bytes:ident, $block_bytes:ident) => {
        /// Streaming hash state. Dropping the hasher wipes its native context.
        pub struct $name(sys::$ctx);

        impl $name {
            /// Maximum digest length in bytes.
            pub const MAX_DIGEST_BYTES: usize = sys::$digest_bytes as usize;
            /// Maximum key length in bytes.
            pub const MAX_KEY_BYTES: usize = sys::$key_bytes as usize;
            /// Number of bytes in one compression block.
            pub const BLOCK_BYTES: usize = sys::$block_bytes as usize;

            /// Start an unkeyed digest of 1 to [`MAX_DIGEST_BYTES`](Self::MAX_DIGEST_BYTES) bytes.
            pub fn new(digest_length: usize) -> Result<Self, Error> {
                Self::start(digest_length, &[])
            }

            /// Start a keyed digest. The key must contain 1 to [`MAX_KEY_BYTES`](Self::MAX_KEY_BYTES)
            /// bytes. Select a digest length appropriate for the protocol.
            pub fn new_keyed(digest_length: usize, key: &[u8]) -> Result<Self, Error> {
                if key.is_empty() {
                    return Err(Error::Argument);
                }
                Self::start(digest_length, key)
            }

            fn start(digest_length: usize, key: &[u8]) -> Result<Self, Error> {
                let mut state = MaybeUninit::zeroed();
                // SAFETY: key is borrowed for this call. Only its length and
                // the requested digest length can fail native initialization.
                status(unsafe { sys::$init(state.as_mut_ptr(), digest_length, span(key)) })
                    .map_err(|_| Error::Argument)?;
                // SAFETY: successful initialization writes the whole context.
                Ok(Self(unsafe { state.assume_init() }))
            }

            /// Append a chunk. Exceeding the native byte counter returns
            /// [`Error::Limit`] and leaves the existing message intact.
            pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
                // SAFETY: the owned context is active and separate from the input.
                status(unsafe { sys::$update(&mut self.0, span(chunk)) }).map_err(|_| Error::Limit)
            }

            /// Consume the stream. A length different from the one selected
            /// at initialization returns [`Error::Argument`] and preserves the output.
            pub fn finalize_into(mut self, output: &mut [u8]) -> Result<(), Error> {
                // SAFETY: output is exclusive and native code checks its length.
                status(unsafe { sys::$final(&mut self.0, buffer(output)) })
                    .map_err(|_| Error::Argument)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: this object owns the writable native context.
                unsafe { sys::$clear(&mut self.0) }
            }
        }
    };
}

blake2!(
    Blake2b,
    TC_BLAKE2B_ctx,
    TC_BLAKE2B_init,
    TC_BLAKE2B_update,
    TC_BLAKE2B_final,
    TC_BLAKE2B_ctx_clear,
    TC_BLAKE2B_MAX_DIGESTLEN,
    TC_BLAKE2B_MAX_KEYLEN,
    TC_BLAKE2B_BLOCKLEN
);
blake2!(
    Blake2s,
    TC_BLAKE2S_ctx,
    TC_BLAKE2S_init,
    TC_BLAKE2S_update,
    TC_BLAKE2S_final,
    TC_BLAKE2S_ctx_clear,
    TC_BLAKE2S_MAX_DIGESTLEN,
    TC_BLAKE2S_MAX_KEYLEN,
    TC_BLAKE2S_BLOCKLEN
);
