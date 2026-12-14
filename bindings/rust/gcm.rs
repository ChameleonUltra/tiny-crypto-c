// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-GCM streaming encryption on the installed host ABI. Declare beside `ffi`.
//! Use a fresh nonce under the key for every message (SP 800-38D section 8).

use super::ffi;

/// Native status code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(pub i32);

fn check(status: i32) -> Result<(), Error> {
    if status == ffi::TC_FFI_OK {
        Ok(())
    } else {
        Err(Error(status))
    }
}

/// A single message. Finishing or abandoning the stream wipes its workspace.
pub struct GcmSealer {
    storage: Vec<u8>,
    tag_length: usize,
}

impl GcmSealer {
    /// Check streaming encryption support for a key width in bytes.
    pub fn is_available(key_length: usize) -> bool {
        unsafe { ffi::TC_FFI_gcm_workspace_size(key_length) != 0 }
    }

    /// Start a message with a 12–16 byte tag.
    pub fn new(key: &[u8], nonce: &[u8], tag_length: usize) -> Result<Self, Error> {
        Self::start(ffi::TC_FFI_AEAD_DEFAULT, key, nonce, tag_length)
    }

    /// Start with a 4 or 8 byte tag under the packet and key-use limits of
    /// SP 800-38D Appendix C.
    pub fn with_short_tag(key: &[u8], nonce: &[u8], tag_length: usize) -> Result<Self, Error> {
        Self::start(ffi::TC_FFI_AEAD_SHORT, key, nonce, tag_length)
    }

    fn start(policy: u32, key: &[u8], nonce: &[u8], tag_length: usize) -> Result<Self, Error> {
        let size = unsafe { ffi::TC_FFI_gcm_workspace_size(key.len()) };
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let mut stream = Self {
            storage: vec![0; size],
            tag_length,
        };
        let bytes = |data: &[u8]| ffi::TC_FFI_bytes {
            data: data.as_ptr(),
            length: data.len(),
        };
        // The key and nonce remain borrowed only during initialization.
        check(unsafe {
            ffi::TC_FFI_gcm_init(
                policy,
                bytes(key),
                bytes(nonce),
                tag_length,
                &stream.workspace(),
            )
        })?;
        Ok(stream)
    }

    /// Supply associated data before the first plaintext update.
    pub fn update_aad(&mut self, aad: &[u8]) -> Result<(), Error> {
        check(unsafe { ffi::TC_FFI_gcm_aad_update(&self.workspace(), aad.as_ptr(), aad.len()) })
    }

    /// Encrypt in place. Even an empty update ends the associated data phase.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        check(unsafe { ffi::TC_FFI_gcm_update(&self.workspace(), data.as_mut_ptr(), data.len()) })
    }

    /// Consume the stream and return its authentication tag.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        // Initialization checked the tag length against the selected policy.
        let mut tag = vec![0; self.tag_length];
        check(unsafe { ffi::TC_FFI_gcm_finish(&self.workspace(), tag.as_mut_ptr(), tag.len()) })?;
        Ok(tag)
    }

    fn workspace(&mut self) -> ffi::TC_FFI_workspace {
        ffi::TC_FFI_workspace {
            data: self.storage.as_mut_ptr().cast(),
            capacity: self.storage.len(),
        }
    }
}

impl Drop for GcmSealer {
    fn drop(&mut self) {
        // The allocation stays live and exclusively borrowed for this call.
        unsafe { ffi::TC_FFI_gcm_clear(&self.workspace()) };
    }
}
