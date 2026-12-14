// SPDX-License-Identifier: GPL-2.0-or-later
//! AN10922 symmetric key diversification.
//!
//! Supply the master key and the diversification bytes defined by the card
//! application. The derived key uses the same algorithm as the master key.
//! TDEA preserves the key version from the master key's first component.

#![cfg_attr(
    tc_capability = "an10922-aes128",
    doc = r#"
Derive an AES card key when `an10922-aes128` is enabled.

```
use tiny_crypto_rust::kdf::an10922::Aes128;

# fn card_key(master: &[u8; 16], encoded_input: &[u8]) -> Result<[u8; 16], tiny_crypto_rust::Error> {
let mut key = [0; 16];
Aes128::diversify_into(master, encoded_input, &mut key)?;
Ok(key)
# }
# card_key(&[0; 16], b"example card input").unwrap();
```
"#
)]

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

macro_rules! algorithm {
    ($name:ident, $bytes:literal, $selector:literal, $algorithm:ident, $input_max:ident,
     $description:literal) => {
        #[cfg(tc_capability = $selector)]
        #[doc = $description]
        pub struct $name(());

        #[cfg(tc_capability = $selector)]
        impl $name {
            /// Length of the master and derived keys, in bytes.
            pub const KEY_BYTES: usize = $bytes;

            /// Maximum diversification input length, in bytes.
            pub const MAX_INPUT_BYTES: usize = sys::$input_max as usize;

            /// Derive a card key from a nonempty diversification input.
            /// An invalid input leaves the caller's key buffer unchanged.
            pub fn diversify_into(
                master: &[u8; $bytes],
                input: &[u8],
                key: &mut [u8; $bytes],
            ) -> Result<(), Error> {
                if input.is_empty() || input.len() > Self::MAX_INPUT_BYTES {
                    return Err(Error::Argument);
                }
                // SAFETY: The two borrowed inputs are readable and disjoint from the
                // fixed-size writable key buffer.
                status(unsafe {
                    sys::TC_AN10922_diversify(
                        sys::$algorithm,
                        span(master),
                        span(input),
                        buffer(key),
                    )
                })
            }
        }
    };
}

algorithm!(
    Aes128,
    16,
    "an10922-aes128",
    TC_AN10922_algorithm_TC_AN10922_AES128,
    TC_AN10922_AES128_INPUT_MAX,
    "AES-128 key diversification."
);
algorithm!(
    Tdea2Key,
    16,
    "an10922-tdea2",
    TC_AN10922_algorithm_TC_AN10922_TDEA_2KEY,
    TC_AN10922_TDEA_INPUT_MAX,
    "Two-key TDEA key diversification."
);
algorithm!(
    Tdea3Key,
    24,
    "an10922-tdea3",
    TC_AN10922_algorithm_TC_AN10922_TDEA_3KEY,
    TC_AN10922_TDEA_INPUT_MAX,
    "Three-key TDEA key diversification."
);
