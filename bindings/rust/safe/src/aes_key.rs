// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// An expanded AES key, sized for one key width and cleared on drop.
pub struct AesKey<const STORAGE_BYTES: usize>(pub(crate) [u8; STORAGE_BYTES]);

impl<const S: usize> AesKey<S> {
    /// Number of bytes occupied by this expanded key.
    pub const STORAGE_BYTES: usize = S;

    fn expand(key: &[u8]) -> Result<Self, Error> {
        let mut schedule = Self([0; S]);
        // SAFETY: The writable schedule belongs to this call and is separate from the key.
        status(unsafe { sys::tc_aes_binding_key_init(buffer(&mut schedule.0), span(key)) })?;
        Ok(schedule)
    }
}

impl<const S: usize> Drop for AesKey<S> {
    fn drop(&mut self) {
        // SAFETY: This object owns the complete writable schedule.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), S) }
    }
}

macro_rules! key_width {
    ($key:literal, $storage:literal, $($feature:literal),+ $(,)?) => {
        #[cfg(any($(tc_capability = $feature),+))]
        impl AesKey<$storage> {
            /// Expand raw AES key bytes into a reusable schedule.
            pub fn new(key: &[u8; $key]) -> Result<Self, Error> {
                Self::expand(key)
            }
        }
    };
}

key_width!(
    16,
    176,
    "aes128-block-encrypt",
    "aes128-block-decrypt",
    "aes128-cbc-encrypt",
    "aes128-cbc-decrypt",
    "aes128-ctr",
    "aes128-ofb",
);
key_width!(
    24,
    208,
    "aes192-block-encrypt",
    "aes192-block-decrypt",
    "aes192-cbc-encrypt",
    "aes192-cbc-decrypt",
    "aes192-ctr",
    "aes192-ofb",
);
key_width!(
    32,
    240,
    "aes256-block-encrypt",
    "aes256-block-decrypt",
    "aes256-cbc-encrypt",
    "aes256-cbc-decrypt",
    "aes256-ctr",
    "aes256-ofb",
);
