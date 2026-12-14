// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-CBC, CTR and OFB for protocols that specify a confidentiality mode.
//!
//! These modes provide confidentiality. The protocol must authenticate the
//! ciphertext separately. Use a fresh unpredictable IV for CBC, distinct
//! feedback IVs for OFB, and nonoverlapping counter ranges for CTR.

#![cfg_attr(
    tc_capability = "aes128-ctr",
    doc = r#"
With `aes128-ctr`, borrow the schedule and apply keystream to successive chunks.

```
use tiny_crypto_rust::modes::Aes128;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new(&[0; 16])?;
let mut stream = key.ctr([0xff; 16]);
let mut last_block = [0; 16];
stream.apply_keystream(&mut last_block[..7])?;
stream.apply_keystream(&mut last_block[7..])?;
assert_eq!(
    stream.apply_keystream(&mut [0]),
    Err(tiny_crypto_rust::Error::Limit)
);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cbc-encrypt",
        tc_capability = "aes256-cbc-decrypt",
        not(tc_capability = "aes128-cbc-decrypt")
    ),
    doc = r#"
A mixed-width build can expose AES-128 CBC encryption and AES-256 CBC decryption.

```compile_fail,E0599
use tiny_crypto_rust::modes::Aes128;

let key = Aes128::new(&[0; 16]).unwrap();
let _decoder = key.cbc_decryptor([0; 16]);
```
"#
)]

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

pub use crate::aes_key::AesKey as Key;

#[cfg(tc_aes_cbc_encrypt)]
/// Incremental in-place CBC encryption over whole blocks.
pub struct CbcEncryptor<'key> {
    schedule: &'key [u8],
    stream: sys::tc_aes_cbc_stream,
}

#[cfg(tc_aes_cbc_encrypt)]
impl CbcEncryptor<'_> {
    /// Encrypt one or more complete blocks. The caller handles any padding.
    pub fn encrypt_in_place(&mut self, blocks: &mut [u8]) -> Result<(), Error> {
        // SAFETY: Rust lends distinct, live storage for the schedule, IV and payload.
        status(unsafe {
            sys::tc_aes_iv_cbc_encrypt(span(self.schedule), &mut self.stream, buffer(blocks))
        })
    }
}

#[cfg(tc_aes_cbc_decrypt)]
/// Incremental in-place CBC decryption over whole blocks.
pub struct CbcDecryptor<'key> {
    schedule: &'key [u8],
    stream: sys::tc_aes_cbc_stream,
}

#[cfg(tc_aes_cbc_decrypt)]
impl CbcDecryptor<'_> {
    /// Decrypt one or more complete blocks. The caller handles any padding.
    pub fn decrypt_in_place(&mut self, blocks: &mut [u8]) -> Result<(), Error> {
        // SAFETY: Rust lends distinct, live storage for the schedule, IV and payload.
        status(unsafe {
            sys::tc_aes_iv_cbc_decrypt(span(self.schedule), &mut self.stream, buffer(blocks))
        })
    }
}

#[cfg(tc_aes_ctr)]
/// CTR stream. The initial block and subsequent counter values are big-endian.
pub struct Ctr<'key> {
    schedule: &'key [u8],
    stream: sys::tc_aes_ctr_stream,
}

#[cfg(tc_aes_ctr)]
impl Ctr<'_> {
    /// XOR the next bytes of keystream with the payload in place.
    ///
    /// An operation that would wrap beyond the last counter returns
    /// `Error::Limit` and preserves the payload and stream.
    pub fn apply_keystream(&mut self, payload: &mut [u8]) -> Result<(), Error> {
        // SAFETY: The schedule and mutable stream and payload are separate live regions.
        status(unsafe {
            sys::tc_aes_iv_ctr_apply(span(self.schedule), &mut self.stream, buffer(payload))
        })
    }
}

#[cfg(tc_aes_ofb)]
/// OFB stream with an application-supplied feedback IV.
pub struct Ofb<'key> {
    schedule: &'key [u8],
    stream: sys::tc_aes_ofb_stream,
}

#[cfg(tc_aes_ofb)]
impl Ofb<'_> {
    /// XOR the next bytes of keystream with the payload in place.
    pub fn apply_keystream(&mut self, payload: &mut [u8]) -> Result<(), Error> {
        // SAFETY: The schedule and mutable stream and payload are separate live regions.
        status(unsafe {
            sys::tc_aes_iv_ofb_apply(span(self.schedule), &mut self.stream, buffer(payload))
        })
    }
}

macro_rules! wipe_stream {
    ($capability:ident, $session:ident, $state:ty) => {
        #[cfg($capability)]
        impl Drop for $session<'_> {
            fn drop(&mut self) {
                // SAFETY: The stream owns its mutable native state. The borrowed key
                // outlives it and is cleared by its own Drop implementation.
                unsafe {
                    sys::TC_secure_zero(
                        (&mut self.stream as *mut $state).cast(),
                        core::mem::size_of::<$state>(),
                    )
                }
            }
        }
    };
}
wipe_stream!(tc_aes_cbc_encrypt, CbcEncryptor, sys::tc_aes_cbc_stream);
wipe_stream!(tc_aes_cbc_decrypt, CbcDecryptor, sys::tc_aes_cbc_stream);
wipe_stream!(tc_aes_ctr, Ctr, sys::tc_aes_ctr_stream);
wipe_stream!(tc_aes_ofb, Ofb, sys::tc_aes_ofb_stream);

macro_rules! key_width {
    ($name:ident, $schedule_len:literal, $cbc_encrypt:literal, $cbc_decrypt:literal, $ctr:literal, $ofb:literal) => {
        #[cfg(any(tc_capability = $cbc_encrypt, tc_capability = $cbc_decrypt, tc_capability = $ctr, tc_capability = $ofb))]
        /// Key for AES block cipher modes.
        pub type $name = Key<$schedule_len>;

        #[cfg(any(tc_capability = $cbc_encrypt, tc_capability = $cbc_decrypt, tc_capability = $ctr, tc_capability = $ofb))]
        impl Key<$schedule_len> {
            #[cfg(tc_capability = $cbc_encrypt)]
            /// Start a CBC encryptor with an unpredictable IV.
            pub fn cbc_encryptor(&self, iv: [u8; 16]) -> CbcEncryptor<'_> {
                CbcEncryptor { schedule: &self.0, stream: sys::tc_aes_cbc_stream { iv, active: 1 } }
            }

            #[cfg(tc_capability = $cbc_decrypt)]
            /// Start a CBC decryptor with the message's authenticated IV.
            pub fn cbc_decryptor(&self, iv: [u8; 16]) -> CbcDecryptor<'_> {
                CbcDecryptor { schedule: &self.0, stream: sys::tc_aes_cbc_stream { iv, active: 1 } }
            }

            #[cfg(tc_capability = $ctr)]
            /// Start a CTR stream at the first counter block of a distinct range.
            pub fn ctr(&self, counter: [u8; 16]) -> Ctr<'_> {
                Ctr {
                    schedule: &self.0,
                    stream: sys::tc_aes_ctr_stream {
                        counter,
                        keystream: [0; 16],
                        used: 16,
                        exhausted: 0,
                    },
                }
            }

            #[cfg(tc_capability = $ofb)]
            /// Start an OFB stream with a distinct IV under this key.
            pub fn ofb(&self, iv: [u8; 16]) -> Ofb<'_> {
                Ofb {
                    schedule: &self.0,
                    stream: sys::tc_aes_ofb_stream {
                        feedback: iv,
                        used: 16,
                    },
                }
            }
        }
    };
}

key_width!(
    Aes128,
    176,
    "aes128-cbc-encrypt",
    "aes128-cbc-decrypt",
    "aes128-ctr",
    "aes128-ofb"
);
key_width!(
    Aes192,
    208,
    "aes192-cbc-encrypt",
    "aes192-cbc-decrypt",
    "aes192-ctr",
    "aes192-ofb"
);
key_width!(
    Aes256,
    240,
    "aes256-cbc-encrypt",
    "aes256-cbc-decrypt",
    "aes256-ctr",
    "aes256-ofb"
);
