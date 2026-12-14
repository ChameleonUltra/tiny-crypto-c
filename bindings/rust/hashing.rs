// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Hash a complete message or supply it a piece at a time. Declare this module
//! alongside `ffi` and `parse`. The installed library selects the one-shot and
//! streaming algorithms independently.
//!
//! With both SHA-256 operations enabled, splitting the message gives the same digest.
//!
//! ```
//! use tiny_crypto_host::hashing::{Algorithm, Error};
//! # fn main() -> Result<(), Error> {
//! let mut message = [0; 32];
//! let mut chunks = [0; 32];
//! let mut stream = Algorithm::Sha256.start()?;
//! stream.update(b"a")?;
//! stream.update(b"bc")?;
//! assert_eq!(stream.finish(&mut chunks)?, Algorithm::Sha256.digest(b"abc", &mut message)?);
//! # Ok(())
//! # }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, workspace, Storage, BAD_LAYOUT},
};

/// A fixed-length digest. Choose the algorithm specified by the file or protocol.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// SHA-1 for legacy profiles.
    Sha1 = ffi::TC_FFI_SHA1,
    /// SHA-224 with a 28-byte digest.
    Sha224 = ffi::TC_FFI_SHA224,
    /// SHA-256 with a 32-byte digest.
    Sha256 = ffi::TC_FFI_SHA256,
    /// SHA-384 with a 48-byte digest.
    Sha384 = ffi::TC_FFI_SHA384,
    /// SHA-512 with a 64-byte digest.
    Sha512 = ffi::TC_FFI_SHA512,
    /// Legacy file checksums.
    Md5 = ffi::TC_FFI_MD5,
}

impl Algorithm {
    /// Digest bytes for one-shot hashing. `None` means the operation is unavailable.
    pub fn digest_size(self) -> Option<usize> {
        // SAFETY: The selector is passed by value.
        let size = unsafe { ffi::TC_FFI_digest_size(self as u32) };
        (size != 0).then_some(size)
    }

    /// Return the written prefix. Errors leave the destination unchanged.
    pub fn digest<'a>(self, input: &[u8], output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let size = self.digest_size().ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        // SAFETY: Both slices remain live and output is uniquely borrowed.
        check(unsafe {
            ffi::TC_FFI_digest(
                self as u32,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
            )
        })?;
        output.get(..size).ok_or(BAD_LAYOUT)
    }

    /// Digest bytes for a stream, or `None` when streaming is disabled.
    pub fn stream_size(self) -> Option<usize> {
        // SAFETY: The selector is passed by value.
        let size = unsafe { ffi::TC_FFI_hash_size(self as u32) };
        (size != 0).then_some(size)
    }

    /// Private bytes required by one active stream.
    pub fn workspace_size(self) -> Option<usize> {
        // SAFETY: The selector is passed by value.
        let size = unsafe { ffi::TC_FFI_hash_workspace_size(self as u32) };
        (size != 0).then_some(size)
    }

    /// Start a new message with private storage that is cleared on drop.
    pub fn start(self) -> Result<Stream, Error> {
        let size = self.stream_size().ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        let mut stream = Stream::new(self.workspace_size(), size)?;
        // SAFETY: The fresh allocation is exclusive and byte-aligned.
        check(unsafe { ffi::TC_FFI_hash_init(self as u32, &stream.workspace()) })?;
        Ok(stream)
    }
}

/// The BLAKE2 digest and key length limits depend on the variant.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blake2 {
    /// BLAKE2b supports up to 64 bytes each for digest and key.
    B = ffi::TC_FFI_BLAKE2B,
    /// BLAKE2s supports up to 32 bytes each for digest and key.
    S = ffi::TC_FFI_BLAKE2S,
}

impl Blake2 {
    /// Private bytes per active stream, or `None` when the variant is disabled.
    pub fn workspace_size(self) -> Option<usize> {
        // SAFETY: The selector is passed by value.
        let size = unsafe { ffi::TC_FFI_blake2_workspace_size(self as u32) };
        (size != 0).then_some(size)
    }

    /// Select a positive digest length in bytes. An empty key selects unkeyed
    /// hashing. The caller can clear the key immediately after initialization.
    pub fn start(self, digest_length: usize, key: &[u8]) -> Result<Stream, Error> {
        let mut stream = Stream::new(self.workspace_size(), digest_length)?;
        // SAFETY: The key is borrowed only for this call and disjoint from storage.
        check(unsafe {
            ffi::TC_FFI_blake2_init(
                self as u32,
                digest_length,
                key.as_ptr(),
                key.len(),
                &stream.workspace(),
            )
        })?;
        Ok(stream)
    }
}

/// One streaming message. Dropping an unfinished stream wipes its private state.
pub struct Stream {
    storage: Storage,
    digest_length: usize,
}

impl Stream {
    fn new(size: Option<usize>, digest_length: usize) -> Result<Self, Error> {
        Ok(Self {
            storage: Storage::new(size.ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?, 1)?,
            digest_length,
        })
    }

    fn workspace(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.storage.as_mut_slice())
    }

    /// Append a chunk. The native library consumes all input before returning.
    pub fn update(&mut self, input: &[u8]) -> Result<(), Error> {
        // SAFETY: The exclusive stream owns storage disjoint from the input.
        check(unsafe { ffi::TC_FFI_hash_update(&self.workspace(), input.as_ptr(), input.len()) })
    }

    /// Return the digest and wipe the stream. A short output yields
    /// `TC_FFI_LIMIT` and allows another attempt with a larger buffer.
    pub fn finish<'a>(&mut self, output: &'a mut [u8]) -> Result<&'a [u8], Error> {
        // SAFETY: The stream and output have disjoint exclusive borrows.
        check(unsafe {
            ffi::TC_FFI_hash_final(&self.workspace(), output.as_mut_ptr(), output.len())
        })?;
        output.get(..self.digest_length).ok_or(BAD_LAYOUT)
    }

    /// Erase and invalidate the stream. Repeated calls are safe.
    pub fn clear(&mut self) -> Result<(), Error> {
        // SAFETY: The allocation remains exclusive until after the last clear.
        check(unsafe { ffi::TC_FFI_hash_clear(&self.workspace()) })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}

/// Return the updated 16-bit register. Start CRC_A with `0x6363`.
pub fn crc16_update(mut register: u16, data: &[u8]) -> Result<u16, Error> {
    // SAFETY: The local register cannot overlap the borrowed data.
    check(unsafe { ffi::TC_FFI_crc16_update(&mut register, data.as_ptr(), data.len()) })?;
    Ok(register)
}

/// Return the updated 32-bit register. For IEEE CRC-32 start with
/// `u32::MAX` and complement the result once after the last chunk.
pub fn crc32_update(mut register: u32, data: &[u8]) -> Result<u32, Error> {
    // SAFETY: The local register cannot overlap the borrowed data.
    check(unsafe { ffi::TC_FFI_crc32_update(&mut register, data.as_ptr(), data.len()) })?;
    Ok(register)
}
