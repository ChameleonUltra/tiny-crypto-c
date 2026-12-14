// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticated encryption with detached tags. Declare beside `ffi` and `parse`.
//! Protect the header as associated data and use a unique nonce per message
//! under a given key. For C12.22 EAX-prime, pass the header as the nonce, empty
//! associated data and a four-byte tag with [`Aead::with_short_tag`].
//!
//! ```
//! use tiny_crypto_host::aead::{Aead, Error, Mode};
//!
//! # fn main() -> Result<(), Error> {
//! // Public test values. Supply a fresh nonce for each packet under a real key.
//! let nonce = [0; 12];
//! let cipher = Aead::new(Mode::Gcm, &[0; 16]);
//! let mut packet = *b"hello";
//! let mut tag = [0; 16];
//! cipher.seal_in_place(&nonce, b"v1", &mut packet, &mut tag)?;
//! cipher.open_in_place(&nonce, b"v1", &mut packet, &tag)?;
//! assert_eq!(&packet, b"hello");
//! # Ok(())
//! # }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    parse::{buffers, check, BAD_LAYOUT},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
/// Authenticated encryption mode for sealing and opening a message.
pub enum Mode {
    /// AES-GCM with associated data and a separate authentication tag.
    Gcm = ffi::TC_FFI_AES_GCM,
    /// AES-CCM with nonce-dependent message length limits.
    Ccm = ffi::TC_FFI_AES_CCM,
    /// AES-EAX with separate nonce, header and message inputs.
    Eax = ffi::TC_FFI_AES_EAX,
    /// ANSI C12.22 EAX′ with a four-byte tag.
    EaxPrime = ffi::TC_FFI_AES_EAX_PRIME,
}

impl Mode {
    /// Check encryption support for a key length in bytes.
    pub fn can_seal(self, key_length: usize) -> bool {
        // SAFETY: scalar capability query.
        unsafe { ffi::TC_FFI_aead_can_seal(self as u32, key_length) != 0 }
    }

    /// Check decryption support independently of encryption.
    pub fn can_open(self, key_length: usize) -> bool {
        // SAFETY: scalar capability query.
        unsafe { ffi::TC_FFI_aead_can_open(self as u32, key_length) != 0 }
    }
}

/// A borrowed key and protocol choice. The caller owns and clears the key.
pub struct Aead<'a> {
    mode: Mode,
    key: &'a [u8],
    policy: u32,
}

impl<'a> Aead<'a> {
    /// Select the default tag policy. Each operation checks its own direction and key size.
    pub fn new(mode: Mode, key: &'a [u8]) -> Self {
        Self {
            mode,
            key,
            policy: ffi::TC_FFI_AEAD_DEFAULT,
        }
    }

    /// Select a short tag only when the protocol specifies it. Set the tag
    /// length from trusted protocol settings before receiving a packet.
    #[must_use]
    pub fn with_short_tag(mut self) -> Self {
        self.policy = ffi::TC_FFI_AEAD_SHORT;
        self
    }

    /// Write the tag and return the ciphertext prefix of `output`.
    pub fn seal<'o>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        output: &'o mut [u8],
        tag: &mut [u8],
    ) -> Result<&'o [u8], Error> {
        self.encrypt(nonce, aad, Some(plaintext), output, tag)?;
        output.get(..plaintext.len()).ok_or(BAD_LAYOUT)
    }

    /// Replace the plaintext with ciphertext, writing the tag separately.
    pub fn seal_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        text: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        self.encrypt(nonce, aad, None, text, tag)
    }

    fn encrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        input: Option<&[u8]>,
        output: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        let (src, len, dest, capacity) = buffers(input, output);
        // SAFETY: inputs remain borrowed, text aliases exactly or is disjoint,
        // and the tag has its own exclusive slice for the synchronous call.
        check(unsafe {
            ffi::TC_FFI_aead_seal(
                self.mode as u32,
                self.policy,
                self.key.as_ptr(),
                self.key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                src,
                len,
                dest,
                capacity,
                tag.as_mut_ptr(),
                tag.len(),
            )
        })
    }

    /// Return only authenticated plaintext. A tag mismatch clears the
    /// corresponding prefix of `output` and reports `TC_FFI_INVALID`.
    pub fn open<'o>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
        output: &'o mut [u8],
    ) -> Result<&'o [u8], Error> {
        self.decrypt(nonce, aad, Some(ciphertext), tag, output)?;
        output.get(..ciphertext.len()).ok_or(BAD_LAYOUT)
    }

    /// Replace ciphertext with plaintext on success. Discard the buffer on error.
    pub fn open_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        text: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        self.decrypt(nonce, aad, None, tag, text)
    }

    fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        input: Option<&[u8]>,
        tag: &[u8],
        output: &mut [u8],
    ) -> Result<(), Error> {
        let (src, len, dest, capacity) = buffers(input, output);
        // SAFETY: the only writable region is the exclusive output slice.
        // Native decryption supports the exact in-place layout from buffers.
        check(unsafe {
            ffi::TC_FFI_aead_open(
                self.mode as u32,
                self.policy,
                self.key.as_ptr(),
                self.key.len(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                src,
                len,
                tag.as_ptr(),
                tag.len(),
                dest,
                capacity,
            )
        })
    }
}
