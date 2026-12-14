// SPDX-License-Identifier: GPL-2.0-or-later
//! HKDF extract, expand, and combined derivation as specified by RFC 5869.
//!
//! Use `derive_into` to derive one output directly from input keying material.
//! Use `extract` followed by `expand_into` when the protocol reuses the
//! pseudorandom key. Give each purpose its own `info` value.

#![cfg_attr(
    tc_capability = "hkdf-sha256-derive",
    doc = r#"
Derive a session key when `hkdf-sha256-derive` is enabled.

```
use tiny_crypto_rust::kdf::hkdf::Sha256;

# fn derive(secret: &[u8], salt: &[u8]) -> Result<[u8; 32], tiny_crypto_rust::Error> {
let mut session_key = [0; 32];
Sha256::derive_into(salt, secret, b"example session key v1", &mut session_key)?;
Ok(session_key)
# }
# assert!(derive(&[1; 32], &[2; 16]).is_ok());
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "hkdf-sha256-derive",
        not(tc_capability = "hkdf-sha256-extract")
    ),
    doc = r#"
The combined derivation feature provides `derive_into`.

```compile_fail,E0599
use tiny_crypto_rust::kdf::hkdf::Sha256;

Sha256::extract(b"salt", b"key material").unwrap();
```
"#
)]

#[cfg(tc_hkdf_output)]
use crate::buffer;
use crate::{span, status, Error};
use tiny_crypto_c_sys as sys;

/// One borrowed piece of input keying material. HKDF reads pieces in order
/// as one concatenated secret.
#[cfg(tc_hkdf_parts)]
pub use crate::byte_part::BytePart as InputPart;

/// Pseudorandom key returned by extraction. The owned bytes are wiped on drop.
#[cfg(tc_hkdf_extract)]
pub struct Prk<const N: usize>([u8; N]);

#[cfg(tc_hkdf_extract)]
impl<const N: usize> Prk<N> {
    /// Borrow the secret bytes for expansion.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

#[cfg(tc_hkdf_extract)]
impl<const N: usize> Drop for Prk<N> {
    fn drop(&mut self) {
        // SAFETY: This object owns its writable secret bytes.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}

#[cfg(tc_hkdf_output)]
fn check_output(length: usize, maximum: usize) -> Result<(), Error> {
    if length == 0 || length > maximum {
        Err(Error::Limit)
    } else {
        Ok(())
    }
}

macro_rules! algorithm {
    ($hash:ident, $digest_bytes:literal, $sel_x:literal, $sel_e:literal,
     $sel_d:literal, $extract:ident, $expand:ident, $derive:ident) => {
        #[cfg(any(tc_capability = $sel_x, tc_capability = $sel_e, tc_capability = $sel_d))]
        #[doc = concat!("HKDF using ", stringify!($hash), ".")]
        pub struct $hash(());

        #[cfg(any(tc_capability = $sel_x, tc_capability = $sel_e, tc_capability = $sel_d))]
        impl $hash {
            /// Length of the extracted pseudorandom key.
            pub const PRK_BYTES: usize = $digest_bytes;

            /// Maximum bytes produced by expansion or combined derivation.
            pub const MAX_OUTPUT_BYTES: usize = 255 * $digest_bytes;

            #[cfg(tc_capability = $sel_x)]
            /// Extract a pseudorandom key from one secret. Pass an empty salt
            /// for the RFC's all-zero salt.
            pub fn extract(salt: &[u8], secret: &[u8]) -> Result<Prk<$digest_bytes>, Error> {
                Self::extract_parts(salt, &[InputPart::new(secret)])
            }

            #[cfg(tc_capability = $sel_x)]
            /// Extract from a concatenation of borrowed secret components.
            pub fn extract_parts(
                salt: &[u8],
                secret: &[InputPart<'_>],
            ) -> Result<Prk<$digest_bytes>, Error> {
                let mut prk = Prk([0; $digest_bytes]);
                // SAFETY: Span descriptors and inputs remain readable during the call.
                // The writable PRK is separate and exactly one digest long.
                status(unsafe {
                    sys::$extract(
                        span(salt),
                        InputPart::native_parts(secret),
                        secret.len(),
                        prk.0.as_mut_ptr(),
                    )
                })?;
                Ok(prk)
            }

            #[cfg(tc_capability = $sel_e)]
            /// Expand a pseudorandom key of at least `PRK_BYTES` bytes.
            /// Exactly `output.len()` bytes are derived.
            pub fn expand_into(prk: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
                check_output(output.len(), Self::MAX_OUTPUT_BYTES)?;
                if prk.len() < Self::PRK_BYTES {
                    return Err(Error::Argument);
                }
                // SAFETY: The output is writable and disjoint from the readable inputs.
                status(unsafe { sys::$expand(span(prk), span(info), buffer(output)) })
            }

            #[cfg(tc_capability = $sel_d)]
            /// Extract from one secret and expand directly into the output.
            /// Pass an empty salt for the RFC's all-zero salt.
            pub fn derive_into(
                salt: &[u8],
                secret: &[u8],
                info: &[u8],
                output: &mut [u8],
            ) -> Result<(), Error> {
                Self::derive_parts_into(salt, &[InputPart::new(secret)], info, output)
            }

            #[cfg(tc_capability = $sel_d)]
            /// Extract from a concatenation of borrowed secret components and
            /// expand directly into the output.
            pub fn derive_parts_into(
                salt: &[u8],
                secret: &[InputPart<'_>],
                info: &[u8],
                output: &mut [u8],
            ) -> Result<(), Error> {
                check_output(output.len(), Self::MAX_OUTPUT_BYTES)?;
                // SAFETY: Span descriptors and inputs are readable and disjoint from output.
                status(unsafe {
                    sys::$derive(
                        span(salt),
                        InputPart::native_parts(secret),
                        secret.len(),
                        span(info),
                        buffer(output),
                    )
                })
            }
        }
    };
}

algorithm!(
    Sha1,
    20,
    "hkdf-sha1-extract",
    "hkdf-sha1-expand",
    "hkdf-sha1-derive",
    TC_HKDF_SHA1_extract,
    TC_HKDF_SHA1_expand,
    TC_HKDF_SHA1_derive
);

algorithm!(
    Sha224,
    28,
    "hkdf-sha224-extract",
    "hkdf-sha224-expand",
    "hkdf-sha224-derive",
    TC_HKDF_SHA224_extract,
    TC_HKDF_SHA224_expand,
    TC_HKDF_SHA224_derive
);

algorithm!(
    Sha256,
    32,
    "hkdf-sha256-extract",
    "hkdf-sha256-expand",
    "hkdf-sha256-derive",
    TC_HKDF_SHA256_extract,
    TC_HKDF_SHA256_expand,
    TC_HKDF_SHA256_derive
);

algorithm!(
    Sha384,
    48,
    "hkdf-sha384-extract",
    "hkdf-sha384-expand",
    "hkdf-sha384-derive",
    TC_HKDF_SHA384_extract,
    TC_HKDF_SHA384_expand,
    TC_HKDF_SHA384_derive
);

algorithm!(
    Sha512,
    64,
    "hkdf-sha512-extract",
    "hkdf-sha512-expand",
    "hkdf-sha512-derive",
    TC_HKDF_SHA512_extract,
    TC_HKDF_SHA512_expand,
    TC_HKDF_SHA512_derive
);
