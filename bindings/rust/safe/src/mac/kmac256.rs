// SPDX-License-Identifier: GPL-2.0-or-later
//! Fixed-output KMAC256 with optional customization.
//!
//! The tag length is part of the computation. To use a shorter tag, compute
//! a new tag at that length. Use the length specified by the protocol.

#![cfg_attr(
    all(
        tc_capability = "kmac256-generate-oneshot",
        tc_capability = "kmac256-generate-stream"
    ),
    doc = r#"
Authenticate a message in chunks when `kmac256-generate` is enabled.

```
use tiny_crypto_rust::mac::kmac256::{self, Authenticator};

# fn authenticate(key: &[u8]) -> Result<(), tiny_crypto_rust::Error> {
let mut state = Authenticator::new(key, b"protocol v1")?;
state.update(b"header")?;
state.update(b"payload")?;
let mut tag = [0; 32];
state.finalize_into(&mut tag)?;
let mut one_shot = [0; 32];
kmac256::authenticate_into(key, b"headerpayload", b"protocol v1", &mut one_shot)?;
assert_eq!(tag, one_shot);
# Ok(())
# }
# authenticate(&[0; 32]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "kmac256-verify",
        not(tc_capability = "kmac256-generate-oneshot"),
        not(tc_capability = "kmac256-generate-stream")
    ),
    doc = r#"
A verification-only consumer uses `verify` or `verify_short_tag`.

```compile_fail,E0432
use tiny_crypto_rust::mac::kmac256::Authenticator;
```
"#
)]
#![cfg_attr(
    all(
        any(
            tc_capability = "kmac256-generate-oneshot",
            tc_capability = "kmac256-generate-stream"
        ),
        not(tc_capability = "kmac256-verify")
    ),
    doc = r#"
Select verification separately to check received tags.

```compile_fail,E0432
use tiny_crypto_rust::mac::kmac256::verify;
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "kmac256-generate-oneshot",
        not(tc_capability = "kmac256-generate-stream")
    ),
    doc = r#"
```compile_fail,E0432
use tiny_crypto_rust::mac::kmac256::Authenticator;
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "kmac256-generate-stream",
        not(tc_capability = "kmac256-generate-oneshot")
    ),
    doc = r#"
```compile_fail,E0432
use tiny_crypto_rust::mac::kmac256::authenticate_into;
```
"#
)]

#[cfg(any(
    tc_capability = "kmac256-generate-oneshot",
    tc_capability = "kmac256-generate-stream"
))]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// Minimum output length of the regular operations, in bytes.
pub const MIN_TAG_BYTES: usize = sys::TC_MIN_TAG_LEN as usize;

/// Minimum output length of the explicit short-tag operations, in bytes.
pub const SHORT_TAG_MIN_BYTES: usize = sys::TC_HASH_MAC_MIN_TAG_LEN as usize;

/// Largest tag length that fits KMAC256's encoded bit length.
pub const MAX_TAG_BYTES: u64 = u64::MAX / 8;

fn check_tag_length(length: usize, short: bool) -> Result<(), Error> {
    if length as u64 > MAX_TAG_BYTES {
        return Err(Error::Limit);
    }
    let valid = if short {
        (SHORT_TAG_MIN_BYTES..MIN_TAG_BYTES).contains(&length)
    } else {
        length >= MIN_TAG_BYTES
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Argument)
    }
}

#[cfg(tc_capability = "kmac256-generate-oneshot")]
/// Authenticate the whole message and fill the output slice with its tag.
/// Pass an empty customization slice when the protocol omits customization.
pub fn authenticate_into(
    key: &[u8],
    message: &[u8],
    customization: &[u8],
    tag: &mut [u8],
) -> Result<(), Error> {
    check_tag_length(tag.len(), false)?;
    // SAFETY: All inputs are readable and separate from the writable tag.
    status(unsafe {
        sys::TC_KMAC256_digest(span(key), span(message), span(customization), buffer(tag))
    })
}

#[cfg(tc_capability = "kmac256-generate-oneshot")]
/// Compute a tag shorter than the regular minimum for a protocol that
/// specifies short tags.
pub fn authenticate_short_tag(
    key: &[u8],
    message: &[u8],
    customization: &[u8],
    tag: &mut [u8],
) -> Result<(), Error> {
    check_tag_length(tag.len(), true)?;
    // SAFETY: All inputs are readable and separate from the writable tag.
    status(unsafe {
        sys::TC_KMAC256_digest_short_tag(span(key), span(message), span(customization), buffer(tag))
    })
}

#[cfg(tc_capability = "kmac256-verify")]
/// Verify a tag in constant time. A mismatch returns `Error::Invalid`.
pub fn verify(key: &[u8], message: &[u8], customization: &[u8], tag: &[u8]) -> Result<(), Error> {
    check_tag_length(tag.len(), false)?;
    // SAFETY: All spans borrow readable inputs for this call.
    status(unsafe {
        sys::TC_KMAC256_verify(span(key), span(message), span(customization), span(tag))
    })
}

#[cfg(tc_capability = "kmac256-verify")]
/// Verify a tag shorter than the regular minimum in constant time.
pub fn verify_short_tag(
    key: &[u8],
    message: &[u8],
    customization: &[u8],
    tag: &[u8],
) -> Result<(), Error> {
    check_tag_length(tag.len(), true)?;
    // SAFETY: All spans borrow readable inputs for this call.
    status(unsafe {
        sys::TC_KMAC256_verify_short_tag(span(key), span(message), span(customization), span(tag))
    })
}

#[cfg(tc_capability = "kmac256-generate-stream")]
/// Keyed state for incremental KMAC256. Dropping it clears the state.
pub struct Authenticator(sys::TC_KMAC256_ctx);

#[cfg(tc_capability = "kmac256-generate-stream")]
impl Authenticator {
    /// Storage occupied by the streaming state.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    /// Absorb the key and customization string and start a message.
    pub fn new(key: &[u8], customization: &[u8]) -> Result<Self, Error> {
        let mut state = core::mem::MaybeUninit::zeroed();
        // SAFETY: C borrows the key and customization only during this call.
        status(unsafe {
            sys::TC_KMAC256_init(state.as_mut_ptr(), span(key), span(customization))
        })?;
        // SAFETY: The initialized sponge now owns all state needed for streaming.
        Ok(Self(unsafe { state.assume_init() }))
    }

    /// Absorb a chunk of message bytes.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
        // SAFETY: The readable chunk is separate from the exclusive context.
        status(unsafe { sys::TC_KMAC256_update(&mut self.0, span(chunk)) })
    }

    /// Consume the state and write a tag of the length of the output slice.
    pub fn finalize_into(mut self, tag: &mut [u8]) -> Result<(), Error> {
        check_tag_length(tag.len(), false)?;
        // SAFETY: The output slice is separate from the exclusive context.
        status(unsafe { sys::TC_KMAC256_final(&mut self.0, buffer(tag)) })
    }

    /// Consume the state and write a tag shorter than the regular minimum.
    pub fn finalize_short_tag(mut self, tag: &mut [u8]) -> Result<(), Error> {
        check_tag_length(tag.len(), true)?;
        // SAFETY: The output slice is separate from the exclusive context.
        status(unsafe { sys::TC_KMAC256_final_short_tag(&mut self.0, buffer(tag)) })
    }
}

#[cfg(tc_capability = "kmac256-generate-stream")]
impl Drop for Authenticator {
    fn drop(&mut self) {
        // SAFETY: The authenticator owns this writable context.
        unsafe { sys::TC_KMAC256_ctx_clear(&mut self.0) }
    }
}
