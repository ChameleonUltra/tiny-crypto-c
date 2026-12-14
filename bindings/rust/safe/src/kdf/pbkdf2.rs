// SPDX-License-Identifier: GPL-2.0-or-later
//! PBKDF2 with HMAC-SHA, as specified in RFC 8018 section 5.2.
//!
//! Supply the password as bytes in the encoding your protocol uses. Choose
//! the salt, iteration count and maximum HMAC calls according to your storage
//! policy. Bound password and salt lengths separately.

#![cfg_attr(
    tc_capability = "pbkdf2-sha256",
    doc = r#"
```
use core::num::NonZeroU32;
use tiny_crypto_rust::kdf::pbkdf2::Sha256;

fn derive_key(
    password: &[u8],
    salt: &[u8; 16],
    iterations: NonZeroU32,
    max_hmac_calls: u32,
    key: &mut [u8; 32],
) -> Result<(), tiny_crypto_rust::Error> {
    Sha256::derive_into(password, salt, iterations, max_hmac_calls, key)
}
# derive_key(b"test", &[0; 16], NonZeroU32::MIN, 1, &mut [0; 32]).unwrap();
```
"#
)]

use crate::{buffer, span, status, Error};
use core::num::NonZeroU32;
use tiny_crypto_c_sys as sys;

macro_rules! algorithm {
    ($hash:ident, $selector:literal, $digest:ident, $derive:ident) => {
        #[cfg(tc_capability = $selector)]
        #[doc = concat!("PBKDF2 using HMAC with ", stringify!($hash), ".")]
        pub struct $hash(());

        #[cfg(tc_capability = $selector)]
        impl $hash {
            /// Maximum bytes addressable by the 32-bit PBKDF2 block index.
            pub const MAX_OUTPUT_BYTES: u64 = u32::MAX as u64 * sys::$digest as u64;

            /// Fill the output using `iterations` HMAC calls per digest block.
            /// Empty or oversized output and totals above `max_hmac_calls`
            /// return [Error::Limit] before writing. Partial blocks cost a full block.
            /// The native implementation wipes scratch storage on return and
            /// clears the output if hashing fails.
            pub fn derive_into(
                password: &[u8],
                salt: &[u8],
                iterations: NonZeroU32,
                max_hmac_calls: u32,
                output: &mut [u8],
            ) -> Result<(), Error> {
                if output.is_empty() || output.len() as u64 > Self::MAX_OUTPUT_BYTES {
                    return Err(Error::Limit);
                }
                // SAFETY: The slices remain valid for this call. The exclusive
                // output borrow keeps it disjoint from both inputs.
                status(unsafe {
                    sys::$derive(
                        span(password),
                        span(salt),
                        iterations.get(),
                        max_hmac_calls,
                        buffer(output),
                    )
                })
            }
        }
    };
}

algorithm!(
    Sha1,
    "pbkdf2-sha1",
    TC_SHA1_DIGESTLEN,
    TC_PBKDF2_HMAC_SHA1_derive_bounded
);
algorithm!(
    Sha224,
    "pbkdf2-sha224",
    TC_SHA224_DIGESTLEN,
    TC_PBKDF2_HMAC_SHA224_derive_bounded
);
algorithm!(
    Sha256,
    "pbkdf2-sha256",
    TC_SHA256_DIGESTLEN,
    TC_PBKDF2_HMAC_SHA256_derive_bounded
);
algorithm!(
    Sha384,
    "pbkdf2-sha384",
    TC_SHA384_DIGESTLEN,
    TC_PBKDF2_HMAC_SHA384_derive_bounded
);
algorithm!(
    Sha512,
    "pbkdf2-sha512",
    TC_SHA512_DIGESTLEN,
    TC_PBKDF2_HMAC_SHA512_derive_bounded
);
