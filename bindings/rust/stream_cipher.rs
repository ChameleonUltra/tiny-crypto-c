// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Unauthenticated stream ciphers on the installed host ABI. Declare beside `ffi`.
//! Use a unique nonce for each message under a key. Authenticate data separately.

use super::ffi;

/// Native status code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(pub i32);

/// Select the nonce and counter layout used by the protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Algorithm {
    /// RFC 8439 with a 12-byte nonce and a 32-bit block counter.
    ChaCha20 = ffi::TC_FFI_CHACHA20,
    /// Salsa20/20 with an 8-byte nonce and a 64-bit block counter.
    Salsa20 = ffi::TC_FFI_SALSA20,
}

/// An ordered stream. Dropping it clears its private key and cached keystream.
pub struct StreamCipher {
    storage: Vec<u8>,
}

impl StreamCipher {
    /// Check whether this cipher is available in the installed library.
    pub fn is_available(algorithm: Algorithm) -> bool {
        unsafe { ffi::TC_FFI_stream_cipher_workspace_size(algorithm as u32) != 0 }
    }

    /// Borrow the key and nonce for initialization at the specified block counter.
    pub fn new(
        algorithm: Algorithm,
        key: &[u8; 32],
        nonce: &[u8],
        counter: u64,
    ) -> Result<Self, Error> {
        let id = algorithm as u32;
        let size = unsafe { ffi::TC_FFI_stream_cipher_workspace_size(id) };
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let mut stream = Self {
            storage: vec![0; size],
        };
        let bytes = |data: &[u8]| ffi::TC_FFI_bytes {
            data: data.as_ptr(),
            length: data.len(),
        };
        // Both inputs remain borrowed and disjoint from the private storage.
        let status = unsafe {
            ffi::TC_FFI_stream_cipher_init(
                id,
                bytes(key),
                bytes(nonce),
                counter,
                &stream.workspace(),
            )
        };
        if status == ffi::TC_FFI_OK {
            Ok(stream)
        } else {
            Err(Error(status))
        }
    }

    /// XOR in place. Counter exhaustion returns LIMIT before processing any bytes.
    pub fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), Error> {
        // The private workspace and input are exclusively borrowed for this call.
        let status =
            unsafe { ffi::TC_FFI_cipher_update(&self.workspace(), data.as_mut_ptr(), data.len()) };
        if status == ffi::TC_FFI_OK {
            Ok(())
        } else {
            Err(Error(status))
        }
    }

    fn workspace(&mut self) -> ffi::TC_FFI_workspace {
        ffi::TC_FFI_workspace {
            data: self.storage.as_mut_ptr().cast(),
            capacity: self.storage.len(),
        }
    }
}

impl Drop for StreamCipher {
    fn drop(&mut self) {
        // The allocation remains live and exclusive until this call returns.
        unsafe { ffi::TC_FFI_cipher_clear(&self.workspace()) };
    }
}
