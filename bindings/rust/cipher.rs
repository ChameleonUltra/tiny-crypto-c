// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! In-place block modes on the host ABI. Declare beside `ffi` and `parse`.
//! These modes provide confidentiality alone. Follow your protocol's separate
//! authentication rules. For a new packet format, consider authenticated encryption.
//!
//! ```
//! use tiny_crypto_host::cipher::{Cipher, Direction, Error, Mode};
//!
//! fn decrypt_blocks(key: &[u8; 16], iv: &[u8; 16], blocks: &mut [u8]) -> Result<(), Error> {
//!     let mut cipher = Cipher::new(Mode::AesCbc, Direction::Decrypt, key)?;
//!     cipher.set_iv(iv)?;
//!     cipher.update(blocks)
//! }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, workspace, Storage},
};

/// DES modes also select two-key or three-key TDEA through key length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Mode {
    /// Process independent 16-byte AES blocks.
    AesEcb = ffi::TC_FFI_AES_ECB,
    /// Chain complete AES blocks using a 16-byte IV.
    AesCbc = ffi::TC_FFI_AES_CBC,
    /// Apply the AES counter-mode keystream.
    AesCtr = ffi::TC_FFI_AES_CTR,
    /// Apply the AES output-feedback keystream.
    AesOfb = ffi::TC_FFI_AES_OFB,
    /// Select the AES block key width at runtime.
    AesDynamicBlock = ffi::TC_FFI_AES_DYNAMIC_BLOCK,
    /// Select the CBC key width at runtime.
    AesDynamicCbc = ffi::TC_FFI_AES_DYNAMIC_CBC,
    /// Process independent eight-byte DES or TDEA blocks.
    DesEcb = ffi::TC_FFI_DES_ECB,
    /// Chain complete DES or TDEA blocks using an eight-byte IV.
    DesCbc = ffi::TC_FFI_DES_CBC,
    /// CBC with the direction of the block primitive reversed.
    DesCbcInverse = ffi::TC_FFI_DES_CBC_INVERSE,
    /// Apply the DES or TDEA counter-mode keystream.
    DesCtr = ffi::TC_FFI_DES_CTR,
    /// Apply the DES or TDEA output-feedback keystream.
    DesOfb = ffi::TC_FFI_DES_OFB,
    /// Feed back one ciphertext bit per step.
    DesCfb1 = ffi::TC_FFI_DES_CFB1,
    /// Feed back one ciphertext byte per step.
    DesCfb8 = ffi::TC_FFI_DES_CFB8,
    /// Feed back one full DES block per step.
    DesCfb64 = ffi::TC_FFI_DES_CFB64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
/// Select which direction to apply the block cipher.
pub enum Direction {
    /// Transform plaintext into ciphertext.
    Encrypt = ffi::TC_FFI_ENCRYPT,
    /// Recover plaintext from ciphertext.
    Decrypt = ffi::TC_FFI_DECRYPT,
}

impl Mode {
    /// Private state in bytes for the selected direction and key size.
    /// `None` means the installed library lacks that combination.
    pub fn workspace_size(self, direction: Direction, key_length: usize) -> Option<usize> {
        // SAFETY: scalar size query.
        let size =
            unsafe { ffi::TC_FFI_cipher_workspace_size(self as u32, direction as u32, key_length) };
        (size != 0).then_some(size)
    }
}

/// One ordered cipher stream. Dropping it wipes its key schedule and mode state.
pub struct Cipher {
    storage: Storage,
}

impl Cipher {
    /// Initialize a key schedule. Call [`Self::set_iv`] before processing
    /// data in every mode except ECB and AES dynamic block.
    pub fn new(mode: Mode, direction: Direction, key: &[u8]) -> Result<Self, Error> {
        let size = mode
            .workspace_size(direction, key.len())
            .ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        let mut cipher = Self {
            storage: Storage::new(size, 1)?,
        };
        // SAFETY: byte-aligned storage is fresh, private and disjoint from the key.
        check(unsafe {
            ffi::TC_FFI_cipher_init(
                mode as u32,
                direction as u32,
                key.as_ptr(),
                key.len(),
                &cipher.workspace(),
            )
        })?;
        Ok(cipher)
    }

    fn workspace(&mut self) -> ffi::TC_FFI_workspace {
        workspace(self.storage.as_mut_slice())
    }

    /// Begin a message with an AES (16-byte) or DES (8-byte) IV. In CTR mode
    /// assign disjoint counter ranges to messages encrypted under one key.
    pub fn set_iv(&mut self, iv: &[u8]) -> Result<(), Error> {
        // SAFETY: the borrowed IV is distinct from private cipher state.
        check(unsafe { ffi::TC_FFI_cipher_set_iv(&self.workspace(), iv.as_ptr(), iv.len()) })
    }

    /// Process the entire slice. ECB and AES dynamic block take one block.
    /// CBC takes whole blocks and leaves padding to the caller.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        // SAFETY: data and state are exclusive and disjoint for the call.
        check(unsafe {
            ffi::TC_FFI_cipher_update(&self.workspace(), data.as_mut_ptr(), data.len())
        })
    }

    /// For DES CFB1 only, process the first `bits` bits, most significant bit
    /// first. Later bits in the final byte keep their original values.
    pub fn update_bits(&mut self, data: &mut [u8], bits: usize) -> Result<(), Error> {
        // SAFETY: the ABI receives the full available byte count along with
        // the requested bit count. It checks capacity before touching data.
        check(unsafe {
            ffi::TC_FFI_cipher_update_bits(&self.workspace(), data.as_mut_ptr(), data.len(), bits)
        })
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        // SAFETY: clearing needs exclusive storage and also accepts failed initialization.
        unsafe { ffi::TC_FFI_cipher_clear(&self.workspace()) };
    }
}
