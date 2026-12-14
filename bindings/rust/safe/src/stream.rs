// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! In-place stream encryption and decryption with a 256-bit key.
//!
//! Use a unique nonce for each message under a given key. These ciphers
//! provide confidentiality only. Authenticate each message separately.
//! Keep one stream for successive chunks of the same message. Dropping it
//! clears the native key state and any unused keystream.

use crate::{buffer, span, status, Error};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

macro_rules! stream {
    ($(#[$doc:meta])* $name:ident, $ctx:ident, $nonce:literal, $counter:ty,
     $init:ident, $apply:ident, $clear:ident) => {
        $(#[$doc])*
        pub struct $name {
            state: MaybeUninit<sys::$ctx>,
        }

        impl $name {
            /// Start at the given 64-byte block number. The stream stores its
            /// own key and nonce and retains no references to the inputs.
            pub fn new(
                key: &[u8; 32],
                nonce: &[u8; $nonce],
                counter: $counter,
            ) -> Result<Self, Error> {
                let mut stream = Self {
                    state: MaybeUninit::uninit(),
                };
                // SAFETY: The native initializer writes the entire disjoint context.
                status(unsafe {
                    sys::$init(stream.state.as_mut_ptr(), span(key), span(nonce), counter)
                })?;
                Ok(stream)
            }

            /// XOR the next keystream bytes into the message in place.
            /// A request beyond the final block returns [Error::Limit] and
            /// preserves both the input and the stream position.
            pub fn apply_keystream(&mut self, message: &mut [u8]) -> Result<(), Error> {
                // SAFETY: Both mutable borrows are exclusive for this call.
                status(unsafe { sys::$apply(self.state.as_mut_ptr(), buffer(message)) })
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: The clear operation only writes the owned state.
                unsafe { sys::$clear(self.state.as_mut_ptr()) }
            }
        }
    };
}

#[cfg(tc_capability = "chacha20")]
stream!(
    /// RFC 8439 ChaCha20 with a 12-byte nonce and a 32-bit block counter.
    ChaCha20,
    TC_ChaCha20_ctx,
    12,
    u32,
    TC_ChaCha20_init,
    TC_ChaCha20_xor,
    TC_ChaCha20_ctx_clear
);

#[cfg(tc_capability = "salsa20")]
stream!(
    /// Salsa20/20 with an 8-byte nonce and a 64-bit block counter.
    Salsa20,
    TC_Salsa20_ctx,
    8,
    u64,
    TC_Salsa20_init,
    TC_Salsa20_xor,
    TC_Salsa20_ctx_clear
);
