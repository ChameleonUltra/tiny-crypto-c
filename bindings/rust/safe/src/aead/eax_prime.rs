// SPDX-License-Identifier: GPL-2.0-or-later
//! ANSI C12.22 EAX-prime with a fixed four-byte authentication tag.
//!
//! The cleartext header is authenticated and serves as the nonce. Follow
//! C12.22's header construction and limits on use of each key.

use super::KeyMaterial;
use crate::{borrowed_in_place, buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// The four-byte C12.22 authentication tag, in wire order.
pub type Tag = [u8; sys::TC_AES_EAX_PRIME_TAG_LEN as usize];

/// Fixed-length AES key material, cleared on drop.
pub struct Key<const N: usize>(KeyMaterial<N>);

#[cfg(tc_aes_eax_prime_seal)]
fn seal(
    key: &[u8],
    header: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
) -> Result<Tag, Error> {
    if input.length > output.capacity {
        return Err(Error::Limit);
    }
    let mut tag = Tag::default();
    // SAFETY: Text buffers are disjoint or exactly in place. The tag has independent storage.
    status(unsafe {
        sys::TC_AES_EAX_PRIME_encrypt(span(key), span(header), input, output, buffer(&mut tag))
    })?;
    Ok(tag)
}

#[cfg(tc_aes_eax_prime_open)]
fn open(
    key: &[u8],
    header: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    tag: &Tag,
) -> Result<(), Error> {
    if input.length > output.capacity {
        return Err(Error::Limit);
    }
    // SAFETY: Text buffers are disjoint or exactly in place. All other inputs are read-only.
    status(unsafe {
        sys::TC_AES_EAX_PRIME_decrypt(span(key), span(header), input, span(tag), output)
    })
}

macro_rules! width {
    ($name:ident, $bytes:literal, $seal:literal, $open:literal) => {
        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        /// Key for EAX-prime authenticated encryption.
        pub type $name = Key<$bytes>;

        #[cfg(any(tc_capability = $seal, tc_capability = $open))]
        impl Key<$bytes> {
            /// Take ownership of the key bytes.
            pub fn new(key: [u8; $bytes]) -> Self {
                Self(KeyMaterial(key))
            }

            #[cfg(tc_capability = $seal)]
            /// Encrypt the payload into a distinct buffer and return its tag.
            pub fn seal_into(
                &self,
                header: &[u8],
                plaintext: &[u8],
                ciphertext: &mut [u8],
            ) -> Result<Tag, Error> {
                seal(
                    self.0.as_bytes(),
                    header,
                    span(plaintext),
                    buffer(ciphertext),
                )
            }

            #[cfg(tc_capability = $seal)]
            /// Replace the payload with ciphertext and return its tag.
            pub fn seal_in_place(&self, header: &[u8], payload: &mut [u8]) -> Result<Tag, Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                seal(self.0.as_bytes(), header, input, output)
            }

            #[cfg(tc_capability = $open)]
            /// Verify the tag and decrypt into a distinct buffer. A tag
            /// mismatch clears the output prefix and returns `Error::Invalid`.
            pub fn open_into(
                &self,
                header: &[u8],
                ciphertext: &[u8],
                plaintext: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                open(
                    self.0.as_bytes(),
                    header,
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
                header: &[u8],
                payload: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                let (input, output) = borrowed_in_place(payload, payload.len());
                open(self.0.as_bytes(), header, input, output, tag)
            }
        }
    };
}

width!(Aes128, 16, "aes128-eax-prime-seal", "aes128-eax-prime-open");
width!(Aes192, 24, "aes192-eax-prime-seal", "aes192-eax-prime-open");
width!(Aes256, 32, "aes256-eax-prime-seal", "aes256-eax-prime-open");
