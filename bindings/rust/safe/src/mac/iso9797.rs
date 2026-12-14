// SPDX-License-Identifier: GPL-2.0-or-later
//! ISO/IEC 9797-1 Algorithm 1, Algorithm 3, and the three-key retail extension.
//!
//! Select the algorithm, key bundle, padding, and operation used by the
//! protocol. For no padding or Method 1, authenticate a fixed or separately
//! authenticated message length. Use short tags only when the protocol fixes
//! their length and limits failed verifications under each key.

#![cfg_attr(
    tc_capability = "iso9797-alg3-tdea2-method2-generate-stream",
    doc = r#"
Stream a two-key retail MAC with Method 2 padding using
`iso9797-alg3-tdea2-method2-generate-stream` in the application manifest.

```
use tiny_crypto_rust::mac::iso9797::alg3_tdea2::Method2;
use tiny_crypto_rust::Error;

fn tag(key: &[u8; 16], header: &[u8], body: &[u8]) -> Result<[u8; 8], Error> {
    let mut mac = Method2::authenticator(key)?;
    mac.update(header)?;
    mac.update(body)?;
    mac.finalize()
}
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "iso9797-alg3-tdea2-method2-generate-stream",
        tc_capability = "iso9797-alg3-tdea2-method1-verify",
        not(tc_capability = "iso9797-alg3-tdea2-method2-verify")
    ),
    doc = r#"
Generating a Method 2 tag and verifying a Method 1 tag are independent selections.

```compile_fail,E0599
use tiny_crypto_rust::mac::iso9797::alg3_tdea2::Method2;

Method2::verify(&[0; 16], b"message", &[0; 8]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "iso9797-alg3-tdea2-method2-generate-stream",
        not(tc_capability = "iso9797-alg3-tdea2-method2-generate-oneshot")
    ),
    doc = r#"
The streaming selector exposes `authenticator` for this padding and key bundle.

```compile_fail,E0599
use tiny_crypto_rust::mac::iso9797::alg3_tdea2::Method2;

Method2::authenticate(&[0; 16], b"message").unwrap();
```
"#
)]

#[cfg(any(tc_iso9797_generate_oneshot, tc_iso9797_generate_stream))]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// An eight-byte MAC.
pub type Tag = [u8; 8];

/// An ISO 9797 algorithm and padding combination. Use the named types in the
/// algorithm modules.
pub struct Mac<const KEY_BYTES: usize, const ALGORITHM: u16, const PADDING: u8>;

#[cfg(any(tc_iso9797_generate_oneshot, tc_iso9797_verify))]
fn check_short_tag(length: usize) -> Result<(), Error> {
    if (4..8).contains(&length) {
        Ok(())
    } else {
        Err(Error::Argument)
    }
}

/// A streaming ISO 9797 generation context that owns and clears its schedule.
#[cfg(tc_iso9797_generate_stream)]
pub struct Authenticator(sys::TC_DES_ISO9797_ctx);

#[cfg(tc_iso9797_generate_stream)]
impl Authenticator {
    /// Storage occupied by the native stream state.
    pub const BYTES: usize = core::mem::size_of::<Self>();

    fn new(
        algorithm: sys::TC_DES_ISO9797_algorithm,
        padding: sys::TC_DES_ISO9797_padding,
        key: &[u8],
    ) -> Result<Self, Error> {
        let mut state = core::mem::MaybeUninit::zeroed();
        // SAFETY: The key remains readable and disjoint from the fresh context.
        status(unsafe {
            sys::TC_DES_ISO9797_init(state.as_mut_ptr(), algorithm, padding, span(key))
        })?;
        // SAFETY: The selected mode initialized its context over zeroed storage.
        Ok(Self(unsafe { state.assume_init() }))
    }

    /// Absorb the next chunk of a message.
    pub fn update(&mut self, message: &[u8]) -> Result<(), Error> {
        // SAFETY: The input slice cannot overlap the mutable state.
        status(unsafe { sys::TC_DES_ISO9797_update(&mut self.0, span(message)) })
    }

    /// Return the full tag and clear the state.
    pub fn finalize(mut self) -> Result<Tag, Error> {
        let mut tag = [0; 8];
        // SAFETY: The tag buffer is disjoint from the state.
        status(unsafe { sys::TC_DES_ISO9797_final(&mut self.0, buffer(&mut tag)) })?;
        Ok(tag)
    }
}

#[cfg(tc_iso9797_generate_stream)]
impl Drop for Authenticator {
    fn drop(&mut self) {
        // SAFETY: The authenticator owns the writable state.
        unsafe { sys::TC_DES_ISO9797_ctx_clear(&mut self.0) };
    }
}

macro_rules! operations {
    ($key_bytes:literal, $algorithm:ident, $padding:ident, $oneshot:literal, $stream:literal, $verify:literal) => {
        #[cfg(any(tc_capability = $oneshot, tc_capability = $stream, tc_capability = $verify))]
        impl Mac<$key_bytes, { sys::$algorithm as u16 }, { sys::$padding as u8 }> {
            #[cfg(tc_capability = $oneshot)]
            /// Authenticate one message and return its full tag.
            pub fn authenticate(key: &[u8; $key_bytes], message: &[u8]) -> Result<Tag, Error> {
                let mut tag = [0; 8];
                // SAFETY: The key and message are borrowed and separate from the output array.
                status(unsafe {
                    sys::TC_DES_ISO9797_MAC(
                        sys::$algorithm,
                        sys::$padding,
                        span(key),
                        span(message),
                        buffer(&mut tag),
                    )
                })?;
                Ok(tag)
            }

            #[cfg(tc_capability = $oneshot)]
            /// Write the leading four to seven bytes of the tag, as specified by the protocol.
            pub fn authenticate_short_into(
                key: &[u8; $key_bytes],
                message: &[u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                check_short_tag(tag.len())?;
                // SAFETY: The writable tag cannot overlap either input slice.
                status(unsafe {
                    sys::TC_DES_ISO9797_MAC_short_tag(
                        sys::$algorithm,
                        sys::$padding,
                        span(key),
                        span(message),
                        buffer(tag),
                    )
                })
            }

            #[cfg(tc_capability = $stream)]
            /// Start an authenticator and expand the key into its streaming state.
            pub fn authenticator(key: &[u8; $key_bytes]) -> Result<Authenticator, Error> {
                Authenticator::new(sys::$algorithm, sys::$padding, key)
            }

            #[cfg(tc_capability = $verify)]
            /// Verify a full tag in constant time. A mismatch returns `Error::Invalid`.
            pub fn verify(key: &[u8; $key_bytes], message: &[u8], tag: &Tag) -> Result<(), Error> {
                // SAFETY: The native verifier borrows each input for this call.
                status(unsafe {
                    sys::TC_DES_ISO9797_verify(
                        sys::$algorithm,
                        sys::$padding,
                        span(key),
                        span(message),
                        span(tag),
                    )
                })
            }

            #[cfg(tc_capability = $verify)]
            /// Verify the protocol's four- to seven-byte tag in constant time.
            pub fn verify_short(
                key: &[u8; $key_bytes],
                message: &[u8],
                tag: &[u8],
            ) -> Result<(), Error> {
                check_short_tag(tag.len())?;
                // SAFETY: The native verifier borrows each input for this call.
                status(unsafe {
                    sys::TC_DES_ISO9797_verify_short_tag(
                        sys::$algorithm,
                        sys::$padding,
                        span(key),
                        span(message),
                        span(tag),
                    )
                })
            }
        }
    };
}

macro_rules! profile {
    (
        $module:ident, $description:literal, $key_bytes:literal, $algorithm:ident,
        $aligned_oneshot:literal, $aligned_stream:literal, $aligned_verify:literal,
        $method1_oneshot:literal, $method1_stream:literal, $method1_verify:literal,
        $method2_oneshot:literal, $method2_stream:literal, $method2_verify:literal
    ) => {
        #[cfg(any(
                            tc_capability = $aligned_oneshot, tc_capability = $aligned_stream, tc_capability = $aligned_verify,
                            tc_capability = $method1_oneshot, tc_capability = $method1_stream, tc_capability = $method1_verify,
                            tc_capability = $method2_oneshot, tc_capability = $method2_stream, tc_capability = $method2_verify,
                        ))]
        #[doc = $description]
        pub mod $module {
            use super::{sys, Mac};

            #[cfg(any(tc_capability = $aligned_oneshot, tc_capability = $aligned_stream, tc_capability = $aligned_verify))]
            /// No padding. Requires a nonempty message made of complete eight-byte blocks.
            pub type NoPadding = Mac<
                $key_bytes,
                { sys::$algorithm as u16 },
                { sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD_NONE as u8 },
            >;

            #[cfg(any(tc_capability = $method1_oneshot, tc_capability = $method1_stream, tc_capability = $method1_verify))]
            /// Pad a short final block with zeros. An empty message uses one zero block.
            pub type Method1 = Mac<
                $key_bytes,
                { sys::$algorithm as u16 },
                { sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD1 as u8 },
            >;

            #[cfg(any(tc_capability = $method2_oneshot, tc_capability = $method2_stream, tc_capability = $method2_verify))]
            /// Append `0x80` and zero-fill to the end of the block, even for an aligned message.
            pub type Method2 = Mac<
                $key_bytes,
                { sys::$algorithm as u16 },
                { sys::TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD2 as u8 },
            >;
        }

        operations!(
            $key_bytes,
            $algorithm,
            TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD_NONE,
            $aligned_oneshot,
            $aligned_stream,
            $aligned_verify
        );
        operations!(
            $key_bytes,
            $algorithm,
            TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD1,
            $method1_oneshot,
            $method1_stream,
            $method1_verify
        );
        operations!(
            $key_bytes,
            $algorithm,
            TC_DES_ISO9797_padding_TC_DES_ISO9797_PAD2,
            $method2_oneshot,
            $method2_stream,
            $method2_verify
        );
    };
}

profile!(
    alg1_tdea2,
    "Algorithm 1 (CBC-MAC) with two-key TDEA.",
    16,
    TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG1,
    "iso9797-alg1-tdea2-aligned-generate-oneshot",
    "iso9797-alg1-tdea2-aligned-generate-stream",
    "iso9797-alg1-tdea2-aligned-verify",
    "iso9797-alg1-tdea2-method1-generate-oneshot",
    "iso9797-alg1-tdea2-method1-generate-stream",
    "iso9797-alg1-tdea2-method1-verify",
    "iso9797-alg1-tdea2-method2-generate-oneshot",
    "iso9797-alg1-tdea2-method2-generate-stream",
    "iso9797-alg1-tdea2-method2-verify"
);

profile!(
    alg1_tdea3,
    "Algorithm 1 (CBC-MAC) with three-key TDEA.",
    24,
    TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG1,
    "iso9797-alg1-tdea3-aligned-generate-oneshot",
    "iso9797-alg1-tdea3-aligned-generate-stream",
    "iso9797-alg1-tdea3-aligned-verify",
    "iso9797-alg1-tdea3-method1-generate-oneshot",
    "iso9797-alg1-tdea3-method1-generate-stream",
    "iso9797-alg1-tdea3-method1-verify",
    "iso9797-alg1-tdea3-method2-generate-oneshot",
    "iso9797-alg1-tdea3-method2-generate-stream",
    "iso9797-alg1-tdea3-method2-verify"
);

profile!(
    alg3_tdea2,
    "Algorithm 3 (retail MAC) with a two-key bundle.",
    16,
    TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG3,
    "iso9797-alg3-tdea2-aligned-generate-oneshot",
    "iso9797-alg3-tdea2-aligned-generate-stream",
    "iso9797-alg3-tdea2-aligned-verify",
    "iso9797-alg3-tdea2-method1-generate-oneshot",
    "iso9797-alg3-tdea2-method1-generate-stream",
    "iso9797-alg3-tdea2-method1-verify",
    "iso9797-alg3-tdea2-method2-generate-oneshot",
    "iso9797-alg3-tdea2-method2-generate-stream",
    "iso9797-alg3-tdea2-method2-verify"
);

profile!(
    alg3_tdea3,
    "Three-key retail MAC extension.",
    24,
    TC_DES_ISO9797_algorithm_TC_DES_ISO9797_ALG3_3KEY_EXTENSION,
    "iso9797-alg3-tdea3-aligned-generate-oneshot",
    "iso9797-alg3-tdea3-aligned-generate-stream",
    "iso9797-alg3-tdea3-aligned-verify",
    "iso9797-alg3-tdea3-method1-generate-oneshot",
    "iso9797-alg3-tdea3-method1-generate-stream",
    "iso9797-alg3-tdea3-method1-verify",
    "iso9797-alg3-tdea3-method2-generate-oneshot",
    "iso9797-alg3-tdea3-method2-generate-stream",
    "iso9797-alg3-tdea3-method2-verify"
);
