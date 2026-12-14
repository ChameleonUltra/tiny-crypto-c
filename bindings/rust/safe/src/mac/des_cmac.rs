// SPDX-License-Identifier: GPL-2.0-or-later
//! DES and TDEA CMAC for compatibility with existing protocols.
//!
//! Select generation and verification independently for DES, two-key TDEA,
//! or three-key TDEA. Use a full tag unless the protocol fixes a shorter
//! length and limits failed verifications per key.

#![cfg_attr(
    all(
        tc_capability = "tdea2-cmac-generate-oneshot",
        tc_capability = "tdea2-cmac-generate-stream"
    ),
    doc = r#"
Authenticate a card message with the `tdea2-cmac-generate` feature.

```
use tiny_crypto_rust::mac::des_cmac::Tdea2Key;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
// Replace this example key with the key provisioned for the application.
let key = Tdea2Key::new([
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
]);
let mut stream = key.authenticator()?;
stream.update(b"card")?;
stream.update(b" message")?;
assert_eq!(stream.finalize()?, key.authenticate(b"card message")?);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "des-cmac-generate-oneshot",
        tc_capability = "tdea2-cmac-verify",
        not(tc_capability = "des-cmac-verify")
    ),
    doc = r#"
DES generation and two-key TDEA verification leave DES verification unavailable.

```compile_fail,E0599
use tiny_crypto_rust::mac::des_cmac::Des;

Des::new([0; 8]).verify(b"message", &[0; 8]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "des-cmac-generate-oneshot",
        not(tc_capability = "des-cmac-generate-stream")
    ),
    doc = r#"
The one-shot selector exposes `authenticate` on the DES key.

```compile_fail,E0599
use tiny_crypto_rust::mac::des_cmac::Des;

Des::new([0; 8]).authenticator().unwrap();
```
"#
)]

#[cfg(any(tc_des_cmac_generate_oneshot, tc_des_cmac_verify))]
use super::cmac_tag_length;
use super::cmac_width;
#[cfg(any(tc_des_cmac_generate_oneshot, tc_des_cmac_generate_stream))]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// Full CMAC authentication tag.
pub type Tag = [u8; 8];

/// Smallest tag length accepted by the regular truncated-tag API.
pub const MIN_TAG_BYTES: usize = sys::TC_MIN_TAG_LEN as usize;

/// DES/TDEA-CMAC key material. The owned bytes are wiped on drop.
pub struct Key<const N: usize>([u8; N]);

impl<const N: usize> Drop for Key<N> {
    fn drop(&mut self) {
        // SAFETY: The key owns the writable byte array.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}

#[cfg(tc_des_cmac_generate_oneshot)]
fn authenticate(key: &[u8], message: &[u8], tag: &mut [u8], short: bool) -> Result<(), Error> {
    cmac_tag_length(tag.len(), MIN_TAG_BYTES, 8, short)?;
    let operation = if short {
        sys::TC_DES_CMAC_short_tag
    } else {
        sys::TC_DES_CMAC
    };
    // SAFETY: Key and message are readable for this call and separate from the output.
    status(unsafe { operation(span(key), span(message), buffer(tag)) })
}

#[cfg(tc_des_cmac_verify)]
fn verify(key: &[u8], message: &[u8], tag: &[u8], short: bool) -> Result<(), Error> {
    cmac_tag_length(tag.len(), MIN_TAG_BYTES, 8, short)?;
    let operation = if short {
        sys::TC_DES_CMAC_verify_short_tag
    } else {
        sys::TC_DES_CMAC_verify
    };
    // SAFETY: The three input slices remain readable during the native comparison.
    status(unsafe { operation(span(key), span(message), span(tag)) })
}

/// An incremental authenticator. Finishing consumes the stream and returns a
/// full tag. Dropping the stream clears the expanded key and buffered state.
#[cfg(tc_des_cmac_generate_stream)]
pub struct Authenticator(sys::TC_DES_CMAC_ctx);

#[cfg(tc_des_cmac_generate_stream)]
impl Authenticator {
    /// Storage occupied by the Rust streaming state.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    fn new(key: &[u8]) -> Result<Self, Error> {
        let mut state = core::mem::MaybeUninit::zeroed();
        // SAFETY: The key remains readable and disjoint from the fresh context.
        status(unsafe { sys::TC_DES_CMAC_init(state.as_mut_ptr(), span(key)) })?;
        // SAFETY: The DES schedule and CMAC state are initialized on success.
        Ok(Self(unsafe { state.assume_init() }))
    }

    /// Replace the zero initial chaining block before the first nonempty update.
    ///
    /// Use this only for a protocol that specifies chained CMAC. Derive the
    /// chaining block from trusted session state, and keep CMAC and cipher keys
    /// separate.
    pub fn set_chaining_value(&mut self, value: &[u8; 8]) -> Result<(), Error> {
        // SAFETY: The chaining block is readable and separate from the exclusive state.
        status(unsafe { sys::TC_DES_CMAC_set_iv(&mut self.0, span(value)) })
    }

    /// Absorb the next piece of the message.
    pub fn update(&mut self, message: &[u8]) -> Result<(), Error> {
        // SAFETY: The input slice cannot overlap the exclusive stream.
        status(unsafe { sys::TC_DES_CMAC_update(&mut self.0, span(message)) })
    }

    /// Return the full tag and clear the state.
    pub fn finalize(mut self) -> Result<Tag, Error> {
        let mut tag = [0; 8];
        // SAFETY: The stack output has full tag capacity and is separate from the state.
        status(unsafe { sys::TC_DES_CMAC_final(&mut self.0, buffer(&mut tag)) })?;
        Ok(tag)
    }
}

#[cfg(tc_des_cmac_generate_stream)]
impl Drop for Authenticator {
    fn drop(&mut self) {
        // SAFETY: The stream owns the native state.
        unsafe { sys::TC_DES_CMAC_ctx_clear(&mut self.0) }
    }
}

cmac_width!(
    Des,
    8,
    8,
    "des-cmac-generate-oneshot",
    "des-cmac-generate-stream",
    "des-cmac-verify"
);
cmac_width!(
    Tdea2Key,
    16,
    8,
    "tdea2-cmac-generate-oneshot",
    "tdea2-cmac-generate-stream",
    "tdea2-cmac-verify"
);
cmac_width!(
    Tdea3Key,
    24,
    8,
    "tdea3-cmac-generate-oneshot",
    "tdea3-cmac-generate-stream",
    "tdea3-cmac-verify"
);
