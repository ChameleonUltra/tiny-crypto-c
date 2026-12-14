// SPDX-License-Identifier: GPL-2.0-or-later
//! One-step key derivation using SHA, as specified by SP 800-56C Rev. 2
//! section 4.1 option 1. Supply the shared secret and the protocol's encoded
//! `FixedInfo`, which describes what the derived key is used for.

#![cfg_attr(
    tc_capability = "sskdf-sha256",
    doc = r#"
Derive a key when `sskdf-sha256` is enabled.

```
use tiny_crypto_rust::kdf::sskdf::Sha256;

# fn derive(secret: &[u8], fixed_info: &[u8]) -> Result<[u8; 32], tiny_crypto_rust::Error> {
let mut key = [0; 32];
Sha256::derive_into(secret, fixed_info, &mut key)?;
Ok(key)
# }
# derive(&[42; 32], b"encoded context").unwrap();
```
"#
)]

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// One borrowed piece of the already encoded `FixedInfo`. The derivation
/// processes the pieces in order as one string.
pub use crate::byte_part::BytePart as FixedInfo;

macro_rules! algorithm {
    ($hash:ident, $digest:literal, $selector:literal, $derive:ident) => {
        #[cfg(tc_capability = $selector)]
        #[doc = concat!("One-step KDF using ", stringify!($hash), ".")]
        pub struct $hash(());

        #[cfg(tc_capability = $selector)]
        impl $hash {
            /// Maximum output length in bytes, from the 32-bit block counter.
            pub const MAX_OUTPUT_BYTES: u64 = u32::MAX as u64 * $digest;

            /// Derive exactly `output.len()` bytes from a nonempty shared secret.
            pub fn derive_into(
                secret: &[u8],
                fixed_info: &[u8],
                output: &mut [u8],
            ) -> Result<(), Error> {
                Self::derive_parts_into(secret, &[FixedInfo::new(fixed_info)], output)
            }

            /// Derive a key using encoded context pieces in order without
            /// copying their bytes.
            pub fn derive_parts_into(
                secret: &[u8],
                fixed_info: &[FixedInfo<'_>],
                output: &mut [u8],
            ) -> Result<(), Error> {
                if secret.is_empty() {
                    return Err(Error::Argument);
                }
                if output.is_empty() || output.len() as u64 > Self::MAX_OUTPUT_BYTES {
                    return Err(Error::Limit);
                }
                // SAFETY: The descriptors and inputs are readable and disjoint from
                // the writable output for this call.
                status(unsafe {
                    sys::$derive(
                        span(secret),
                        FixedInfo::native_parts(fixed_info),
                        fixed_info.len(),
                        buffer(output),
                    )
                })
            }
        }
    };
}

algorithm!(Sha1, 20, "sskdf-sha1", TC_SSKDF_SHA1);
algorithm!(Sha224, 28, "sskdf-sha224", TC_SSKDF_SHA224);
algorithm!(Sha256, 32, "sskdf-sha256", TC_SSKDF_SHA256);
algorithm!(Sha384, 48, "sskdf-sha384", TC_SSKDF_SHA384);
algorithm!(Sha512, 64, "sskdf-sha512", TC_SSKDF_SHA512);
