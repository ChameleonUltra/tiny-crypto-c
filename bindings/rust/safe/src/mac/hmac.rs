// SPDX-License-Identifier: GPL-2.0-or-later
//! Hash-based message authentication (HMAC).
//!
//! Select the digest and the operations your protocol uses. Prefer full tags.
//! A protocol that truncates tags needs limits on failed verification attempts.

#![cfg_attr(
    all(
        tc_capability = "hmac-sha256-generate-oneshot",
        tc_capability = "hmac-sha256-generate-stream"
    ),
    doc = r#"
Authenticate a message in pieces when `hmac-sha256-generate` is enabled.

```
use tiny_crypto_rust::mac::hmac::Sha256;

# fn authenticate(key: &[u8]) -> Result<(), tiny_crypto_rust::Error> {
let mut authenticator = Sha256::authenticator(key)?;
authenticator.update(b"header")?;
authenticator.update(b"payload")?;
assert_eq!(authenticator.finalize()?, Sha256::authenticate(key, b"headerpayload")?);
# Ok(())
# }
# authenticate(&[0; 32]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "hmac-sha384-verify",
        not(tc_capability = "hmac-sha384-generate-oneshot")
    ),
    doc = r#"
This profile can verify tags.

```compile_fail,E0599
use tiny_crypto_rust::mac::hmac::Sha384;

Sha384::authenticate(b"key", b"message").unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "hmac-sha256-generate-oneshot",
        not(tc_capability = "hmac-sha256-verify")
    ),
    doc = r#"
This profile can generate tags.

```compile_fail,E0599
use tiny_crypto_rust::mac::hmac::Sha256;

Sha256::verify(b"key", b"message", &[0; 32]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "hmac-sha256-generate-oneshot",
        not(tc_capability = "hmac-sha256-generate-stream")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::mac::hmac::Sha256;

Sha256::authenticator(b"key").unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "hmac-sha256-generate-stream",
        not(tc_capability = "hmac-sha256-generate-oneshot")
    ),
    doc = r#"
```compile_fail,E0599
use tiny_crypto_rust::mac::hmac::Sha256;

Sha256::authenticate(b"key", b"message").unwrap();
```
"#
)]

#[cfg(tc_hmac_generate_oneshot)]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// Absolute minimum of the explicit short-tag API, in bytes.
pub const SHORT_TAG_MIN_BYTES: usize = sys::TC_HASH_MAC_MIN_TAG_LEN as usize;

const fn default_minimum(digest_bytes: usize) -> usize {
    let hmac_floor = sys::TC_HMAC_MIN_TAG_LEN as usize;
    let shared_floor = sys::TC_MIN_TAG_LEN as usize;
    let floor = if hmac_floor > shared_floor {
        hmac_floor
    } else {
        shared_floor
    };
    if floor > digest_bytes / 2 {
        floor
    } else {
        digest_bytes / 2
    }
}

#[cfg(tc_hmac_check_length)]
fn validate_length(length: usize, ceiling: usize, short: bool) -> Result<(), Error> {
    let minimum = default_minimum(ceiling);
    let allowed = if short {
        (SHORT_TAG_MIN_BYTES..minimum).contains(&length)
    } else {
        (minimum..=ceiling).contains(&length)
    };
    if allowed {
        Ok(())
    } else {
        Err(Error::Argument)
    }
}

macro_rules! algorithm {
    ($name:ident, $stream:ident, $bytes:literal, $oneshot:literal, $streaming:literal, $verify:literal,
     $ctx:ident, $init:ident, $update:ident, $final:ident, $clear:ident,
     $digest:ident, $digest_short:ident, $compare:ident, $compare_short:ident) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $streaming, tc_capability = $verify))]
        #[doc = concat!("HMAC using ", stringify!($name), ".")]
        pub struct $name(());

        #[cfg(any(tc_capability = $oneshot, tc_capability = $streaming, tc_capability = $verify))]
        impl $name {
            /// Length of a full tag, in bytes.
            pub const TAG_BYTES: usize = $bytes;

            /// Minimum length accepted by the regular truncated-tag operations.
            pub const MIN_TAG_BYTES: usize = default_minimum($bytes);

            #[cfg(tc_capability = $oneshot)]
            /// Authenticate the complete message and return a full-length tag.
            pub fn authenticate(key: &[u8], message: &[u8]) -> Result<[u8; $bytes], Error> {
                let mut tag = [0; $bytes];
                Self::authenticate_into(key, message, &mut tag)?;
                Ok(tag)
            }

            #[cfg(tc_capability = $oneshot)]
            /// Write a tag of the requested length into the output slice.
            pub fn authenticate_into(key: &[u8], message: &[u8], tag: &mut [u8]) -> Result<(), Error> {
                validate_length(tag.len(), $bytes, false)?;
                // SAFETY: Key and message are readable and the tag is a separate writable slice.
                status(unsafe { sys::$digest(span(key), span(message), buffer(tag)) })
            }

            #[cfg(tc_capability = $oneshot)]
            /// Write a tag shorter than the regular minimum, for a protocol with short tags.
            pub fn authenticate_short_tag(key: &[u8], message: &[u8], tag: &mut [u8]) -> Result<(), Error> {
                validate_length(tag.len(), $bytes, true)?;
                // SAFETY: Key and message are readable and the tag is a separate writable slice.
                status(unsafe { sys::$digest_short(span(key), span(message), buffer(tag)) })
            }

            #[cfg(tc_capability = $streaming)]
            /// Start an incremental full-tag authentication.
            pub fn authenticator(key: &[u8]) -> Result<$stream, Error> {
                let mut state = core::mem::MaybeUninit::zeroed();
                // SAFETY: C consumes the key during this call into exclusive storage.
                status(unsafe { sys::$init(state.as_mut_ptr(), span(key)) })?;
                // SAFETY: The selected HMAC initializer returned a complete context.
                Ok($stream(unsafe { state.assume_init() }))
            }

            #[cfg(tc_capability = $verify)]
            /// Verify a tag in constant time. A mismatch returns `Error::Invalid`.
            pub fn verify(key: &[u8], message: &[u8], tag: &[u8]) -> Result<(), Error> {
                validate_length(tag.len(), $bytes, false)?;
                // SAFETY: The three inputs are readable for the duration of the call.
                status(unsafe { sys::$compare(span(key), span(message), span(tag)) })
            }

            #[cfg(tc_capability = $verify)]
            /// Verify a tag shorter than the regular minimum, in constant time.
            pub fn verify_short_tag(key: &[u8], message: &[u8], tag: &[u8]) -> Result<(), Error> {
                validate_length(tag.len(), $bytes, true)?;
                // SAFETY: The three inputs are readable for the duration of the call.
                status(unsafe { sys::$compare_short(span(key), span(message), span(tag)) })
            }
        }

        #[cfg(tc_capability = $streaming)]
        #[doc = concat!("Incremental HMAC-", stringify!($name), " state. Dropping it clears the keyed state.")]
        pub struct $stream(sys::$ctx);

        #[cfg(tc_capability = $streaming)]
        impl $stream {
            /// Storage occupied by the streaming state.
            pub const BYTES: usize = core::mem::size_of::<Self>();

            /// Absorb a message chunk.
            pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
                // SAFETY: The input slice is separate from the exclusive state.
                status(unsafe { sys::$update(&mut self.0, span(chunk)) })
            }

            /// Return the full tag and clear the consumed state.
            pub fn finalize(mut self) -> Result<[u8; $bytes], Error> {
                let mut tag = [0; $bytes];
                // SAFETY: The tag has full digest capacity and lives outside the state.
                status(unsafe { sys::$final(&mut self.0, tag.as_mut_ptr()) })?;
                Ok(tag)
            }
        }

        #[cfg(tc_capability = $streaming)]
        impl Drop for $stream {
            fn drop(&mut self) {
                // SAFETY: The stream owns the writable native state.
                unsafe { sys::$clear(&mut self.0) }
            }
        }
    };
}

algorithm!(
    Sha1,
    Sha1Authenticator,
    20,
    "hmac-sha1-generate-oneshot",
    "hmac-sha1-generate-stream",
    "hmac-sha1-verify",
    TC_HMAC_SHA1_ctx,
    TC_HMAC_SHA1_init,
    TC_HMAC_SHA1_update,
    TC_HMAC_SHA1_final,
    TC_HMAC_SHA1_ctx_clear,
    TC_HMAC_SHA1_digest,
    TC_HMAC_SHA1_digest_short_tag,
    TC_HMAC_SHA1_verify,
    TC_HMAC_SHA1_verify_short_tag
);

algorithm!(
    Sha224,
    Sha224Authenticator,
    28,
    "hmac-sha224-generate-oneshot",
    "hmac-sha224-generate-stream",
    "hmac-sha224-verify",
    TC_HMAC_SHA224_ctx,
    TC_HMAC_SHA224_init,
    TC_HMAC_SHA224_update,
    TC_HMAC_SHA224_final,
    TC_HMAC_SHA224_ctx_clear,
    TC_HMAC_SHA224_digest,
    TC_HMAC_SHA224_digest_short_tag,
    TC_HMAC_SHA224_verify,
    TC_HMAC_SHA224_verify_short_tag
);

algorithm!(
    Sha256,
    Sha256Authenticator,
    32,
    "hmac-sha256-generate-oneshot",
    "hmac-sha256-generate-stream",
    "hmac-sha256-verify",
    TC_HMAC_SHA256_ctx,
    TC_HMAC_SHA256_init,
    TC_HMAC_SHA256_update,
    TC_HMAC_SHA256_final,
    TC_HMAC_SHA256_ctx_clear,
    TC_HMAC_SHA256_digest,
    TC_HMAC_SHA256_digest_short_tag,
    TC_HMAC_SHA256_verify,
    TC_HMAC_SHA256_verify_short_tag
);

algorithm!(
    Sha384,
    Sha384Authenticator,
    48,
    "hmac-sha384-generate-oneshot",
    "hmac-sha384-generate-stream",
    "hmac-sha384-verify",
    TC_HMAC_SHA384_ctx,
    TC_HMAC_SHA384_init,
    TC_HMAC_SHA384_update,
    TC_HMAC_SHA384_final,
    TC_HMAC_SHA384_ctx_clear,
    TC_HMAC_SHA384_digest,
    TC_HMAC_SHA384_digest_short_tag,
    TC_HMAC_SHA384_verify,
    TC_HMAC_SHA384_verify_short_tag
);

algorithm!(
    Sha512,
    Sha512Authenticator,
    64,
    "hmac-sha512-generate-oneshot",
    "hmac-sha512-generate-stream",
    "hmac-sha512-verify",
    TC_HMAC_SHA512_ctx,
    TC_HMAC_SHA512_init,
    TC_HMAC_SHA512_update,
    TC_HMAC_SHA512_final,
    TC_HMAC_SHA512_ctx_clear,
    TC_HMAC_SHA512_digest,
    TC_HMAC_SHA512_digest_short_tag,
    TC_HMAC_SHA512_verify,
    TC_HMAC_SHA512_verify_short_tag
);
