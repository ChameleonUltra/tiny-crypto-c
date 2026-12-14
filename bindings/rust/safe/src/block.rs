// SPDX-License-Identifier: GPL-2.0-or-later
//! AES single-block primitives for implementing or integrating a protocol.

#![cfg_attr(
    all(
        tc_capability = "aes128-block-encrypt",
        tc_capability = "aes256-block-decrypt",
        not(tc_capability = "aes128-block-decrypt")
    ),
    doc = r#"
AES-128 encryption and AES-256 decryption can coexist in one build.

```compile_fail,E0599
use tiny_crypto_rust::block::Aes128;

let key = Aes128::new(&[0; 16]).unwrap();
key.decrypt_block(&mut [0; 16]).unwrap();
```
"#
)]

pub use crate::aes_key::AesKey;
use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

macro_rules! key_width {
    ($name:ident, $storage:literal, $encrypt:literal, $decrypt:literal) => {
        #[cfg(any(tc_capability = $encrypt, tc_capability = $decrypt))]
        /// Key for encrypting or decrypting individual AES blocks.
        pub type $name = AesKey<$storage>;

        #[cfg(any(tc_capability = $encrypt, tc_capability = $decrypt))]
        impl AesKey<$storage> {
            #[cfg(tc_capability = $encrypt)]
            /// Encrypt one complete block in place.
            pub fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Error> {
                // SAFETY: The initialized key and exclusively borrowed block are disjoint.
                status(unsafe { sys::tc_aes_binding_encrypt_block(span(&self.0), buffer(block)) })
            }

            #[cfg(tc_capability = $decrypt)]
            /// Decrypt one complete block in place.
            pub fn decrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Error> {
                // SAFETY: The initialized key and exclusively borrowed block are disjoint.
                status(unsafe { sys::tc_aes_binding_decrypt_block(span(&self.0), buffer(block)) })
            }
        }
    };
}

key_width!(Aes128, 176, "aes128-block-encrypt", "aes128-block-decrypt");
key_width!(Aes192, 208, "aes192-block-encrypt", "aes192-block-decrypt");
key_width!(Aes256, 240, "aes256-block-encrypt", "aes256-block-decrypt");
