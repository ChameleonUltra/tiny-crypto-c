// SPDX-License-Identifier: GPL-2.0-or-later
//! AES-CMAC authentication as specified by SP 800-38B.
//!
//! Choose one-shot generation, streaming generation, and verification by AES key width.
//! Use a full tag unless the protocol specifies a truncated one.
//! Short tags require limits on failed verification attempts per key.

#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-oneshot",
        tc_capability = "aes128-cmac-generate-stream"
    ),
    doc = r#"
Generate a tag with the `aes128-cmac-generate` feature.

```
use tiny_crypto_rust::mac::cmac::Aes128;

# fn main() -> Result<(), tiny_crypto_rust::Error> {
let key = Aes128::new([0x2b; 16]); // Use an application-provisioned key.
let mut stream = key.authenticator()?;
stream.update(b"first chunk")?;
stream.update(b"second chunk")?;
let tag = stream.finalize()?;
assert_eq!(tag, key.authenticate(b"first chunksecond chunk")?);
# Ok(())
# }
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-oneshot",
        tc_capability = "aes256-cmac-verify",
        not(tc_capability = "aes128-cmac-verify")
    ),
    doc = r#"
An AES-128 generation-only key has no verification method.

```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new([0; 16]);
key.verify(b"message", &[0; 16]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-oneshot",
        not(tc_capability = "aes128-cmac-generate-stream")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new([0; 16]);
key.authenticator().unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "aes128-cmac-generate-stream",
        not(tc_capability = "aes128-cmac-generate-oneshot")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::mac::cmac::Aes128;

let key = Aes128::new([0; 16]);
key.authenticate(b"message").unwrap();
```
"#
)]

#[cfg(any(tc_aes_cmac_generate_oneshot, tc_aes_cmac_verify))]
use super::cmac_tag_length;
use super::cmac_width;
#[cfg(any(tc_aes_cmac_generate_oneshot, tc_aes_cmac_generate_stream))]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// Full CMAC authentication tag.
pub type Tag = [u8; 16];

/// Smallest tag length accepted by the regular truncated-tag API.
pub const MIN_TAG_BYTES: usize = sys::TC_MIN_TAG_LEN as usize;

/// AES-CMAC key material. The owned bytes are wiped on drop.
pub struct Key<const N: usize>([u8; N]);

impl<const N: usize> Drop for Key<N> {
    fn drop(&mut self) {
        // SAFETY: The key owns the writable byte array.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}

#[cfg(tc_aes_cmac_generate_oneshot)]
fn authenticate(key: &[u8], message: &[u8], tag: &mut [u8], short: bool) -> Result<(), Error> {
    cmac_tag_length(tag.len(), MIN_TAG_BYTES, 16, short)?;
    let operation = if short {
        sys::TC_AES_CMAC_short_tag
    } else {
        sys::TC_AES_CMAC
    };
    // SAFETY: Key and message are readable for this call and separate from the output.
    status(unsafe { operation(span(key), span(message), buffer(tag)) })
}

#[cfg(tc_aes_cmac_verify)]
fn verify(key: &[u8], message: &[u8], tag: &[u8], short: bool) -> Result<(), Error> {
    cmac_tag_length(tag.len(), MIN_TAG_BYTES, 16, short)?;
    let operation = if short {
        sys::TC_AES_CMAC_verify_short_tag
    } else {
        sys::TC_AES_CMAC_verify
    };
    // SAFETY: The three input slices remain readable during the native comparison.
    status(unsafe { operation(span(key), span(message), span(tag)) })
}

/// An incremental authenticator. Finishing consumes the stream and returns a
/// full tag. Dropping the stream clears the expanded key and buffered state.
#[cfg(tc_aes_cmac_generate_stream)]
pub struct Authenticator(sys::TC_AES_CMAC_ctx);

#[cfg(tc_aes_cmac_generate_stream)]
impl Authenticator {
    /// Storage occupied by the Rust streaming state.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    fn new(key: &[u8]) -> Result<Self, Error> {
        let mut state = core::mem::MaybeUninit::zeroed();
        // SAFETY: The key remains readable and disjoint from the fresh context.
        status(unsafe { sys::TC_AES_CMAC_init(state.as_mut_ptr(), span(key)) })?;
        // SAFETY: The keyed CMAC initializer returned success.
        Ok(Self(unsafe { state.assume_init() }))
    }

    /// Replace the zero initial chaining block before the first nonempty update.
    ///
    /// Use this only for a protocol that specifies chained CMAC. Derive the
    /// chaining block from trusted session state, and keep CMAC and cipher keys
    /// separate.
    pub fn set_chaining_value(&mut self, value: &[u8; 16]) -> Result<(), Error> {
        // SAFETY: The chaining block is readable and separate from the exclusive state.
        status(unsafe { sys::TC_AES_CMAC_set_iv(&mut self.0, span(value)) })
    }

    /// Absorb the next piece of the message.
    pub fn update(&mut self, message: &[u8]) -> Result<(), Error> {
        // SAFETY: The input slice cannot overlap the exclusive stream.
        status(unsafe { sys::TC_AES_CMAC_update(&mut self.0, span(message)) })
    }

    /// Return the full tag and clear the state.
    pub fn finalize(mut self) -> Result<Tag, Error> {
        let mut tag = [0; 16];
        // SAFETY: The stack output has full tag capacity and is separate from the state.
        status(unsafe { sys::TC_AES_CMAC_final(&mut self.0, buffer(&mut tag)) })?;
        Ok(tag)
    }
}

#[cfg(tc_aes_cmac_generate_stream)]
impl Drop for Authenticator {
    fn drop(&mut self) {
        // SAFETY: The stream owns the native state.
        unsafe { sys::TC_AES_CMAC_ctx_clear(&mut self.0) }
    }
}

cmac_width!(
    Aes128,
    16,
    16,
    "aes128-cmac-generate-oneshot",
    "aes128-cmac-generate-stream",
    "aes128-cmac-verify"
);
cmac_width!(
    Aes192,
    24,
    16,
    "aes192-cmac-generate-oneshot",
    "aes192-cmac-generate-stream",
    "aes192-cmac-verify"
);
cmac_width!(
    Aes256,
    32,
    16,
    "aes256-cmac-generate-oneshot",
    "aes256-cmac-generate-stream",
    "aes256-cmac-verify"
);
