// SPDX-License-Identifier: GPL-2.0-or-later
//! AES for protocols that choose the key width at runtime.
//!
//! Select each width and operation in the application manifest with names such
//! as `aes128-dynamic-block-encrypt` or `aes256-dynamic-cmac-verify`. The
//! constructors accept 16, 24, and 32-byte keys as selected for each operation.
//! The largest schedule in the native build determines the size of the state.
//! Each value owns its native state and clears it when dropped.

#![cfg_attr(
    tc_aes_dynamic_block_encrypt = "128",
    doc = r#"
Encrypt one block with a key whose width arrives at runtime.

```
use tiny_crypto_rust::aes_dynamic::Key;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let received_key: &[u8] = &[0; 16];
let key = Key::new(received_key)?;
let mut block = [0; 16];
key.encrypt_block(&mut block)?;
assert_eq!(block[..4], [0x66, 0xe9, 0x4b, 0xd4]);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(tc_aes_dynamic_block_encrypt, not(tc_aes_dynamic_block_decrypt)),
    doc = r#"
An encrypt-only build leaves out block decryption.

```compile_fail,E0599
use tiny_crypto_rust::aes_dynamic::Key;

let key = Key::new(&[0; 16]).unwrap();
key.decrypt_block(&mut [0; 16]).unwrap();
```
"#
)]
#![cfg_attr(
    all(tc_aes_dynamic_cmac_generate, not(tc_aes_dynamic_key)),
    doc = r#"
CMAC generation can be the only dynamic AES operation.

```compile_fail,E0432
use tiny_crypto_rust::aes_dynamic::Key;
```
"#
)]
#![cfg_attr(
    all(tc_aes_dynamic_cmac_verify, not(tc_aes_dynamic_cmac_generate)),
    doc = r#"
A verification-only build leaves out the generator.

```compile_fail,E0432
use tiny_crypto_rust::aes_dynamic::Cmac;
```
"#
)]

use core::mem::{size_of, MaybeUninit};

#[cfg(any(tc_aes_dynamic_cipher, tc_aes_dynamic_cmac_generate))]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

#[derive(Clone, Copy)]
enum Width {
    Aes128 = 16,
    Aes192 = 24,
    Aes256 = 32,
}

impl Width {
    fn from_key(key: &[u8]) -> Result<Self, Error> {
        match key.len() {
            16 => Ok(Self::Aes128),
            24 => Ok(Self::Aes192),
            32 => Ok(Self::Aes256),
            _ => Err(Error::Argument),
        }
    }
}

macro_rules! supports {
    ($width:expr, $operation:ident) => {
        match $width {
            Width::Aes128 => cfg!($operation = "128"),
            Width::Aes192 => cfg!($operation = "192"),
            Width::Aes256 => cfg!($operation = "256"),
        }
    };
}

/// An expanded AES key for the selected block, CBC, and CMAC verification operations.
/// Dropping the key clears its native schedule.
#[cfg(tc_aes_dynamic_key)]
pub struct Key {
    state: sys::TC_AES_dynamic_key,
    width: Width,
}

#[cfg(tc_aes_dynamic_key)]
impl Key {
    /// Storage occupied by the expanded key, in bytes.
    pub const BYTES: usize = size_of::<Self>();

    /// Expand a 16-, 24-, or 32-byte key and release the input borrow.
    ///
    /// Returns [`Error::Argument`] for other lengths and [`Error::Unsupported`]
    /// when this width has no selected block, CBC, or verification operation.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let width = Width::from_key(key)?;
        let operations = [
            supports!(width, tc_aes_dynamic_block_encrypt),
            supports!(width, tc_aes_dynamic_block_decrypt),
            supports!(width, tc_aes_dynamic_cbc_encrypt),
            supports!(width, tc_aes_dynamic_cbc_decrypt),
            supports!(width, tc_aes_dynamic_cmac_verify),
        ];
        if !operations.contains(&true) {
            return Err(Error::Unsupported);
        }
        let mut state = MaybeUninit::zeroed();
        // SAFETY: The schedule and key are disjoint, and the initializer retains no borrow.
        status(unsafe { sys::TC_AES_dynamic_key_init(state.as_mut_ptr(), span(key)) })?;
        Ok(Self {
            // SAFETY: The initializer succeeded and all backing bytes started at zero.
            state: unsafe { state.assume_init() },
            width,
        })
    }

    /// Size of the original key in bits.
    pub const fn key_bits(&self) -> usize {
        self.width as usize * 8
    }

    /// Encrypt one block in place. Returns [`Error::Unsupported`] if this
    /// key's width was excluded from block encryption.
    #[cfg(tc_aes_dynamic_block_encrypt)]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Error> {
        if !supports!(self.width, tc_aes_dynamic_block_encrypt) {
            return Err(Error::Unsupported);
        }
        // SAFETY: The fixed-size output is disjoint from the borrowed schedule.
        status(unsafe { sys::TC_AES_dynamic_encrypt(&self.state, buffer(block)) })
    }

    /// Decrypt one block in place. Returns [`Error::Unsupported`] if this
    /// key's width was excluded from block decryption.
    #[cfg(tc_aes_dynamic_block_decrypt)]
    pub fn decrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Error> {
        if !supports!(self.width, tc_aes_dynamic_block_decrypt) {
            return Err(Error::Unsupported);
        }
        // SAFETY: The fixed-size output is disjoint from the borrowed schedule.
        status(unsafe { sys::TC_AES_dynamic_decrypt(&self.state, buffer(block)) })
    }

    /// Encrypt complete CBC blocks in place without padding or authentication.
    ///
    /// Start each message with a fresh, unpredictable IV. This method writes
    /// the final ciphertext block to `iv` for the next chunk. Empty input
    /// leaves `iv` unchanged. A partial block returns [`Error::Argument`]. A
    /// width excluded from CBC encryption returns [`Error::Unsupported`].
    #[cfg(tc_aes_dynamic_cbc_encrypt)]
    pub fn encrypt_cbc_in_place(&self, iv: &mut [u8; 16], data: &mut [u8]) -> Result<(), Error> {
        if !supports!(self.width, tc_aes_dynamic_cbc_encrypt) {
            return Err(Error::Unsupported);
        }
        if data.len() % 16 != 0 {
            return Err(Error::Argument);
        }
        // SAFETY: The two exclusive buffers and the shared schedule cannot overlap.
        status(unsafe { sys::TC_AES_dynamic_CBC_encrypt(&self.state, buffer(iv), buffer(data)) })
    }

    /// Decrypt complete CBC blocks in place without removing padding.
    ///
    /// Authenticate the ciphertext and IV before decryption. This method writes
    /// the final ciphertext block to `iv` for the next chunk. Empty input
    /// leaves `iv` unchanged. A partial block returns [`Error::Argument`]. A
    /// width excluded from CBC decryption returns [`Error::Unsupported`].
    #[cfg(tc_aes_dynamic_cbc_decrypt)]
    pub fn decrypt_cbc_in_place(&self, iv: &mut [u8; 16], data: &mut [u8]) -> Result<(), Error> {
        if !supports!(self.width, tc_aes_dynamic_cbc_decrypt) {
            return Err(Error::Unsupported);
        }
        if data.len() % 16 != 0 {
            return Err(Error::Argument);
        }
        // SAFETY: The two exclusive buffers and the shared schedule cannot overlap.
        status(unsafe { sys::TC_AES_dynamic_CBC_decrypt(&self.state, buffer(iv), buffer(data)) })
    }

    /// Verify a full CMAC tag with a constant-time comparison.
    /// Returns [`Error::Invalid`] for a mismatch and [`Error::Unsupported`]
    /// for a width excluded from CMAC verification.
    #[cfg(tc_aes_dynamic_cmac_verify)]
    pub fn verify_cmac(&self, message: &[u8], tag: &[u8; 16]) -> Result<(), Error> {
        if !supports!(self.width, tc_aes_dynamic_cmac_verify) {
            return Err(Error::Unsupported);
        }
        // SAFETY: Both input spans and the schedule remain readable for the whole call.
        status(unsafe { sys::TC_AES_dynamic_CMAC_verify(&self.state, span(message), span(tag)) })
    }
}

#[cfg(tc_aes_dynamic_key)]
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: This value owns the native schedule.
        unsafe { sys::TC_AES_dynamic_key_clear(&mut self.state) };
    }
}

/// An incremental AES-CMAC generator with a runtime key width.
/// Dropping the stream clears its schedule and buffered state.
#[cfg_attr(
    tc_aes_dynamic_cmac_generate = "128",
    doc = r#"
```
use tiny_crypto_rust::aes_dynamic::Cmac;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let mut mac = Cmac::new(&[0x2b; 16])?; // Use a provisioned MAC key.
mac.update(b"record header")?;
mac.update(b"record payload")?;
let tag = mac.finalize()?;
# assert_eq!(tag.len(), 16);
# Ok(())
# }
```
"#
)]
#[cfg(tc_aes_dynamic_cmac_generate)]
pub struct Cmac(sys::TC_AES_dynamic_CMAC);

#[cfg(tc_aes_dynamic_cmac_generate)]
impl Cmac {
    /// Storage occupied by the stream, in bytes.
    pub const BYTES: usize = size_of::<Self>();

    /// Start a stream with a 16-, 24-, or 32-byte key.
    ///
    /// Returns [`Error::Argument`] for other lengths and [`Error::Unsupported`]
    /// for a width excluded from CMAC generation.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let width = Width::from_key(key)?;
        if !supports!(width, tc_aes_dynamic_cmac_generate) {
            return Err(Error::Unsupported);
        }
        let mut state = MaybeUninit::zeroed();
        // SAFETY: The native stream retains no borrow and writes only to its own state.
        status(unsafe { sys::TC_AES_dynamic_CMAC_init(state.as_mut_ptr(), span(key)) })?;
        // SAFETY: A successful initializer has keyed the state. Its backing bytes started at zero.
        Ok(Self(unsafe { state.assume_init() }))
    }

    /// Absorb the next chunk. An empty slice leaves the message unchanged.
    pub fn update(&mut self, message: &[u8]) -> Result<(), Error> {
        // SAFETY: The readable input cannot overlap the exclusively borrowed stream.
        status(unsafe { sys::TC_AES_dynamic_CMAC_update(&mut self.0, span(message)) })
    }

    /// Consume the stream, clear its state, and return the full 16-byte tag.
    pub fn finalize(mut self) -> Result<[u8; 16], Error> {
        let mut tag = [0; 16];
        // SAFETY: The fixed-size output is separate from the stream.
        status(unsafe { sys::TC_AES_dynamic_CMAC_final(&mut self.0, buffer(&mut tag)) })?;
        Ok(tag)
    }
}

#[cfg(tc_aes_dynamic_cmac_generate)]
impl Drop for Cmac {
    fn drop(&mut self) {
        // SAFETY: This value owns the native stream, even after an error.
        unsafe { sys::TC_AES_dynamic_CMAC_clear(&mut self.0) };
    }
}
