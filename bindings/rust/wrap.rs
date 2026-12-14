// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Wrap key bytes with a separate key-encryption key. Declare beside `ffi` and `parse`.
//! Choose the format specified by the protocol. KWP encodes the original
//! length even when the plaintext already fills whole eight-byte blocks.
//!
//! ```
//! use tiny_crypto_host::wrap::{Error, Mode};
//!
//! # fn main() -> Result<(), Error> {
//! // Public example data. An application supplies separate secret keys.
//! let kek = [0x11; 16];
//! let key = [0x22; 13];
//! let mut record = [0; 24];
//! let mut work = [0; 16];
//! let wrapped = Mode::Kwp.wrap(&kek, &key, &mut record)?;
//! // Recovery needs all 16 working bytes. Only 13 belong to the key.
//! let recovered = Mode::Kwp.unwrap(&kek, wrapped, &mut work)?;
//! assert_eq!(recovered, key);
//! # Ok(())
//! # }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    parse::{buffers, check, BAD_LAYOUT},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
/// Select padded or unpadded AES key wrap to match the peer.
pub enum Mode {
    /// RFC 3394. Input is at least 16 bytes and a multiple of eight.
    Kw = ffi::TC_FFI_AES_KW,
    /// RFC 5649. Wrap a nonempty input with padding.
    Kwp = ffi::TC_FFI_AES_KWP,
}

impl Mode {
    /// Check wrapping support for this key-encryption key size in bytes.
    pub fn can_wrap(self, kek_length: usize) -> bool {
        // SAFETY: scalar capability query.
        unsafe { ffi::TC_FFI_key_can_wrap(self as u32, kek_length) != 0 }
    }

    /// Check unwrapping support separately for the same key size.
    pub fn can_unwrap(self, kek_length: usize) -> bool {
        // SAFETY: scalar capability query.
        unsafe { ffi::TC_FFI_key_can_unwrap(self as u32, kek_length) != 0 }
    }

    /// Required ciphertext bytes, or `None` for an unsupported length or build.
    pub fn wrapped_size(self, length: usize) -> Option<usize> {
        // SAFETY: scalar length query.
        let size = unsafe { ffi::TC_FFI_key_wrap_size(self as u32, length) };
        (size != 0).then_some(size)
    }

    /// Required output capacity, including padding. The recovered key can be shorter.
    pub fn unwrapped_capacity(self, length: usize) -> Option<usize> {
        // SAFETY: scalar length query.
        let size = unsafe { ffi::TC_FFI_key_unwrap_size(self as u32, length) };
        (size != 0).then_some(size)
    }

    /// Return the wrapped record at the start of `output`.
    pub fn wrap<'a>(self, kek: &[u8], key: &[u8], output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        self.write(kek, Some(key), key.len(), output)
    }

    /// Wrap the first `key_length` bytes, using the rest for expansion.
    pub fn wrap_in_place<'a>(
        self,
        kek: &[u8],
        buffer: &'a mut [u8],
        key_length: usize,
    ) -> Result<&'a [u8], Error> {
        self.write(kek, None, key_length, buffer)
    }

    fn write<'a>(
        self,
        kek: &[u8],
        key: Option<&[u8]>,
        length: usize,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let (src, available, dest, capacity) = buffers(key, output);
        if length > available {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        // SAFETY: length matches the separate key or fits in the shared buffer.
        // SP 800-38F wrappers allow overlapping data and output. The KEK is separate.
        check(unsafe {
            ffi::TC_FFI_key_wrap(
                self as u32,
                kek.as_ptr(),
                kek.len(),
                src,
                length,
                dest,
                capacity,
            )
        })?;
        let count = self.wrapped_size(length).ok_or(BAD_LAYOUT)?;
        output.get(..count).ok_or(BAD_LAYOUT)
    }

    /// Verify the integrity check and return only the key bytes. A mismatch
    /// clears the working area. Clear the output after using the key.
    pub fn unwrap<'a>(
        self,
        kek: &[u8],
        record: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.read(kek, Some(record), output)
    }

    /// Pass exactly the wrapped record. The returned slice excludes padding.
    pub fn unwrap_in_place<'a>(self, kek: &[u8], record: &'a mut [u8]) -> Result<&'a [u8], Error> {
        self.read(kek, None, record)
    }

    fn read<'a>(
        self,
        kek: &[u8],
        record: Option<&[u8]>,
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let (src, length, dest, capacity) = buffers(record, output);
        let mut written = 0;
        // SAFETY: all buffers outlive this call. The ABI permits exact aliasing
        // for the record. The count has separate stack storage.
        check(unsafe {
            ffi::TC_FFI_key_unwrap(
                self as u32,
                kek.as_ptr(),
                kek.len(),
                src,
                length,
                dest,
                capacity,
                &mut written,
            )
        })?;
        output.get(..written).ok_or(BAD_LAYOUT)
    }
}
