// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-EAX with detached tags. Use a distinct nonce for each message sealed
//! under a key. Follow the protocol's nonce and tag length requirements.

#![cfg_attr(
    tc_capability = "aes128-eax-seal",
    doc = r#"
Seal a message with a full-length tag when `aes128-eax-seal` is enabled.

```
use tiny_crypto_rust::aead::eax::{Aes128, TagLength};

# fn seal_message(key: [u8; 16], nonce: &[u8; 16]) -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new(key);
let mut message = *b"packet";
let tag = key.seal_in_place(nonce, b"header", &mut message, TagLength::FULL)?;
assert_eq!(tag.as_bytes().len(), 16);
# Ok(())
# }
# seal_message([0; 16], &[0; 16]).unwrap();
```
"#
)]

use super::KeyMaterial;
use crate::{borrowed_in_place, buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

define_tag_length!(
    /// The number of bytes in a detached EAX tag.
    ///
    /// Truncation requires limits on failed verification attempts and on data
    /// processed per key. Prefer the longest tag the protocol supports.
    tc_aes_eax_tag_class
);

/// A detached EAX authentication tag.
///
/// Equality compares the tag contents in constant time for public lengths.
#[derive(Clone, Debug, Eq)]
pub struct Tag {
    bytes: [u8; 16],
    length: TagLength,
}

impl PartialEq for Tag {
    fn eq(&self, other: &Self) -> bool {
        crate::constant_time_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Tag {
    /// Copy a tag received alongside ciphertext.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let length = TagLength::try_from(bytes.len())?;
        let mut tag = Self {
            bytes: [0; 16],
            length,
        };
        tag.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(tag)
    }

    /// Borrow the authenticated tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length.bytes()]
    }
}

/// Fixed-length AES key material, cleared on drop.
pub struct Key<const N: usize>(KeyMaterial<N>);

#[cfg(tc_aes_eax_seal)]
fn seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    length: TagLength,
) -> Result<Tag, Error> {
    if input.length > output.capacity {
        return Err(Error::Limit);
    }
    let mut tag = Tag {
        bytes: [0; 16],
        length,
    };
    let tag_out = buffer(&mut tag.bytes[..length.bytes()]);
    let operation = if length.is_short() {
        sys::TC_AES_EAX_encrypt_short_tag
    } else {
        sys::TC_AES_EAX_encrypt
    };
    // SAFETY: Each caller provides disjoint buffers or the exact in-place layout.
    // The tag lives in distinct storage.
    status(unsafe { operation(span(key), span(nonce), span(aad), input, output, tag_out) })?;
    Ok(tag)
}

#[cfg(tc_aes_eax_open)]
fn open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    tag: &Tag,
) -> Result<(), Error> {
    if input.length > output.capacity {
        return Err(Error::Limit);
    }
    let operation = if tag.length.is_short() {
        sys::TC_AES_EAX_decrypt_short_tag
    } else {
        sys::TC_AES_EAX_decrypt
    };
    // SAFETY: The output is disjoint from the read-only key, nonce, AAD and tag.
    // Its overlap with the payload, when in place, is exact.
    status(unsafe {
        operation(
            span(key),
            span(nonce),
            span(aad),
            input,
            span(tag.as_bytes()),
            output,
        )
    })
}

macro_rules! width {
    ($name:ident, $bytes:literal, $seal:literal, $open:literal) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        /// Key for EAX authenticated encryption.
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        impl Key<$bytes> {
            /// Take ownership of the key bytes.
            pub fn new(key: [u8; $bytes]) -> Self {
                Self(KeyMaterial(key))
            }

            #[cfg(tc_capability = $seal)]
            /// Write ciphertext into a distinct buffer and return its tag.
            pub fn seal_into(
                &self,
                nonce: &[u8],
                aad: &[u8],
                plaintext: &[u8],
                ciphertext: &mut [u8],
                tag_length: TagLength,
            ) -> Result<Tag, Error> {
                seal(
                    self.0.as_bytes(),
                    nonce,
                    aad,
                    span(plaintext),
                    buffer(ciphertext),
                    tag_length,
                )
            }

            #[cfg(tc_capability = $seal)]
            /// Replace plaintext with ciphertext and return its tag.
            pub fn seal_in_place(
                &self,
                nonce: &[u8],
                aad: &[u8],
                payload: &mut [u8],
                tag_length: TagLength,
            ) -> Result<Tag, Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                seal(self.0.as_bytes(), nonce, aad, input, output, tag_length)
            }

            #[cfg(tc_capability = $open)]
            /// Verify the tag and decrypt into a distinct buffer. A tag
            /// mismatch clears the output prefix and returns `Error::Invalid`.
            pub fn open_into(
                &self,
                nonce: &[u8],
                aad: &[u8],
                ciphertext: &[u8],
                plaintext: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                open(
                    self.0.as_bytes(),
                    nonce,
                    aad,
                    span(ciphertext),
                    buffer(plaintext),
                    tag,
                )
            }

            #[cfg(tc_capability = $open)]
            /// Verify the tag and decrypt in place. A tag mismatch clears
            /// the payload and returns `Error::Invalid`.
            pub fn open_in_place(
                &self,
                nonce: &[u8],
                aad: &[u8],
                payload: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                open(self.0.as_bytes(), nonce, aad, input, output, tag)
            }
        }
    };
}

width!(Aes128, 16, "aes128-eax-seal", "aes128-eax-open");
width!(Aes192, 24, "aes192-eax-seal", "aes192-eax-open");
width!(Aes256, 32, "aes256-eax-seal", "aes256-eax-open");
