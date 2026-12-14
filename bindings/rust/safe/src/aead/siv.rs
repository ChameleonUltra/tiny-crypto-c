// SPDX-License-Identifier: GPL-2.0-or-later
//! RFC 5297 AES-SIV with ordered associated data and a detached synthetic IV.
//!
//! SIV is deterministic. Identical plaintext and associated data under a key
//! produce identical output. For nonce-based use, pass the nonce as the last
//! associated-data component and follow the protocol's nonce rules.

#![cfg_attr(
    tc_capability = "aes128-siv-seal",
    doc = r#"
Seal a message when `aes128-siv-seal` is enabled.

```
use tiny_crypto_rust::aead::siv::{Aes128, AssociatedData};

# fn seal_message(key: [u8; 32], nonce: &[u8]) -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new(key);
let associated_data = [AssociatedData::new(b"header"), nonce.into()];
let mut payload = *b"packet";
let tag = key.seal_in_place(&associated_data, &mut payload)?;
assert_eq!(tag.len(), 16);
# Ok(())
# }
# seal_message([0; 32], b"nonce").unwrap();
```
"#
)]

use super::KeyMaterial;
use crate::{borrowed_in_place, buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// The maximum number of associated-data components per message.
pub const MAX_ASSOCIATED_DATA: usize = sys::TC_AES_SIV_MAX_AD as usize;

/// The detached synthetic IV that authenticates a message.
pub type Tag = [u8; sys::TC_AES_SIV_V_LEN as usize];

/// One borrowed associated-data component. Empty components count and their
/// order matters.
pub use crate::byte_part::BytePart as AssociatedData;

/// Fixed-length compound key material, cleared on drop.
pub struct Key<const N: usize>(KeyMaterial<N>);

fn validate_lengths(
    associated_count: usize,
    text_length: usize,
    output_capacity: usize,
) -> Result<(), Error> {
    if associated_count > MAX_ASSOCIATED_DATA || text_length > output_capacity {
        return Err(Error::Limit);
    }
    Ok(())
}

#[cfg(tc_aes_siv_seal)]
fn seal(
    key: &[u8],
    associated_data: &[AssociatedData<'_>],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
) -> Result<Tag, Error> {
    validate_lengths(associated_data.len(), input.length, output.capacity)?;
    let mut tag = Tag::default();
    // SAFETY: AssociatedData is transparent over TC_bytes. Its slice borrows the
    // immutable data for this call. Text buffers are disjoint or exactly in place.
    status(unsafe {
        sys::TC_AES_SIV_encrypt(
            span(key),
            AssociatedData::native_parts(associated_data),
            associated_data.len(),
            input,
            buffer(&mut tag),
            output,
        )
    })?;
    Ok(tag)
}

#[cfg(tc_aes_siv_open)]
fn open(
    key: &[u8],
    associated_data: &[AssociatedData<'_>],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    tag: &Tag,
) -> Result<(), Error> {
    validate_lengths(associated_data.len(), input.length, output.capacity)?;
    // SAFETY: AssociatedData is transparent over TC_bytes. The descriptors, key and
    // tag are immutable. Text buffers are disjoint or exactly in place.
    status(unsafe {
        sys::TC_AES_SIV_decrypt(
            span(key),
            AssociatedData::native_parts(associated_data),
            associated_data.len(),
            span(tag),
            input,
            output,
        )
    })
}

macro_rules! width {
    ($name:ident, $bytes:literal, $seal:literal, $open:literal, $description:literal) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        #[doc = $description]
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        impl Key<$bytes> {
            /// Take ownership of the CMAC key followed by the CTR key.
            pub fn new(key: [u8; $bytes]) -> Self {
                Self(KeyMaterial(key))
            }

            #[cfg(tc_capability = $seal)]
            /// Write ciphertext into a distinct buffer and return its tag.
            pub fn seal_into(
                &self,
                associated_data: &[AssociatedData<'_>],
                plaintext: &[u8],
                ciphertext: &mut [u8],
            ) -> Result<Tag, Error> {
                seal(
                    self.0.as_bytes(),
                    associated_data,
                    span(plaintext),
                    buffer(ciphertext),
                )
            }

            #[cfg(tc_capability = $seal)]
            /// Replace plaintext with ciphertext and return its tag.
            pub fn seal_in_place(
                &self,
                associated_data: &[AssociatedData<'_>],
                payload: &mut [u8],
            ) -> Result<Tag, Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                seal(self.0.as_bytes(), associated_data, input, output)
            }

            #[cfg(tc_capability = $open)]
            /// Authenticate and decrypt into a distinct buffer. A tag mismatch
            /// clears the written prefix and returns `Error::Invalid`.
            pub fn open_into(
                &self,
                associated_data: &[AssociatedData<'_>],
                ciphertext: &[u8],
                plaintext: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                open(
                    self.0.as_bytes(),
                    associated_data,
                    span(ciphertext),
                    buffer(plaintext),
                    tag,
                )
            }

            #[cfg(tc_capability = $open)]
            /// Authenticate and decrypt in place. A tag mismatch clears the
            /// payload and returns `Error::Invalid`.
            pub fn open_in_place(
                &self,
                associated_data: &[AssociatedData<'_>],
                payload: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                open(self.0.as_bytes(), associated_data, input, output, tag)
            }
        }
    };
}

width!(
    Aes128,
    32,
    "aes128-siv-seal",
    "aes128-siv-open",
    "AES-SIV with two AES-128 keys."
);
width!(
    Aes192,
    48,
    "aes192-siv-seal",
    "aes192-siv-open",
    "AES-SIV with two AES-192 keys."
);
width!(
    Aes256,
    64,
    "aes256-siv-seal",
    "aes256-siv-open",
    "AES-SIV with two AES-256 keys."
);
