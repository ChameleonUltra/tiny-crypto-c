// SPDX-License-Identifier: GPL-2.0-or-later
//! SP 800-108r1 key derivation with HMAC or CMAC.
//!
//! The protocol determines the digest, derivation mode, and counter placement.
//! The output slice sets the number of bytes to derive. For conventional fixed
//! input, the `kbkdf-fixed-input` feature exposes an encoder that binds that
//! length into the encoded context.

//! If a party that knows the derivation key also controls some of the fixed
//! input or IV, use HMAC, or apply the CMAC key-control mitigations in
//! SP 800-108r1 sections 4.1–4.3. Use DES and TDEA only with existing protocols.

#![cfg_attr(
    all(
        tc_capability = "kbkdf-hmac-sha256-counter",
        tc_capability = "kbkdf-fixed-input"
    ),
    doc = r#"
Derive a 32-byte session key with `kbkdf-hmac-sha256-counter` and `kbkdf-fixed-input`.
This example uses the counter before the fixed input.

```
use tiny_crypto_rust::kdf::kbkdf::{fixed_input_into, CounterWidth, HmacSha256};
use tiny_crypto_rust::Error;

fn session_key(root_key: &[u8; 32], session_id: &[u8; 16]) -> Result<[u8; 32], Error> {
    let mut key = [0; 32];
    let mut fixed = [0; 32];
    let fixed = fixed_input_into(b"session key", session_id, key.len(), &mut fixed)?;
    HmacSha256::counter_into(root_key, CounterWidth::Bits32, &[], fixed, &mut key)?;
    Ok(key)
}
# assert!(session_key(&[0x42; 32], &[0; 16]).is_ok());
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "kbkdf-hmac-sha256-counter",
        tc_capability = "kbkdf-hmac-sha384-pipeline",
        not(tc_capability = "kbkdf-hmac-sha384-counter")
    ),
    doc = r#"
The two features provide different modes on their respective digests.

```compile_fail,E0599
use tiny_crypto_rust::kdf::kbkdf::{CounterWidth, HmacSha384};

HmacSha384::counter_into(b"key", CounterWidth::Bits32, &[], b"context", &mut [0; 16]).unwrap();
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "kbkdf-cmac-aes128-counter",
        tc_capability = "kbkdf-fixed-input"
    ),
    doc = r#"
Derive a data key from trusted provisioning context. Enable
`kbkdf-cmac-aes128-counter` and `kbkdf-fixed-input`.

```
use tiny_crypto_rust::kdf::kbkdf::{fixed_input_into, Aes128Cmac, CounterWidth};
use tiny_crypto_rust::Error;

fn data_key(root_key: &[u8; 16], device_id: &[u8; 8]) -> Result<[u8; 16], Error> {
    let mut key = [0; 16];
    let mut fixed = [0; 24];
    let context = fixed_input_into(b"data key", device_id, key.len(), &mut fixed)?;
    Aes128Cmac::counter_into(root_key, CounterWidth::Bits32, &[], context, &mut key)?;
    Ok(key)
}
# assert!(data_key(&[0x42; 16], b"device42").is_ok());
```
"#
)]
#![cfg_attr(
    all(
        tc_capability = "kbkdf-cmac-aes128-counter",
        tc_capability = "kbkdf-cmac-aes256-pipeline",
        not(tc_capability = "kbkdf-cmac-aes256-counter")
    ),
    doc = r#"
Selecting AES-128 counter mode and AES-256 double-pipeline mode keeps
AES-256 counter mode unavailable.

```compile_fail,E0599
use tiny_crypto_rust::kdf::kbkdf::{Aes256Cmac, CounterWidth};

Aes256Cmac::counter_into(&[0; 32], CounterWidth::Bits32, &[], b"context", &mut [0; 16]).unwrap();
```
"#
)]

use crate::{buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

/// Width of the big-endian counter specified by the protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[cfg(tc_kbkdf_derive)]
pub enum CounterWidth {
    /// One byte.
    Bits8 = sys::TC_KBKDF_COUNTER_8 as u8,
    /// Two bytes.
    Bits16 = sys::TC_KBKDF_COUNTER_16 as u8,
    /// Three bytes.
    Bits24 = sys::TC_KBKDF_COUNTER_24 as u8,
    /// Four bytes.
    Bits32 = sys::TC_KBKDF_COUNTER_32 as u8,
}

/// Position of the optional counter in feedback and double-pipeline mode.
#[cfg(tc_kbkdf_chained)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CounterPosition {
    /// Before the chaining value.
    BeforeChainingValue = sys::TC_KBKDF_CTR_BEFORE_ITER as u8,
    /// Between the chaining value and the fixed input.
    AfterChainingValue = sys::TC_KBKDF_CTR_AFTER_ITER as u8,
    /// After the fixed input.
    AfterFixedInput = sys::TC_KBKDF_CTR_AFTER_FIXED as u8,
}

/// Optional counter configuration for feedback and double-pipeline mode.
#[cfg(tc_kbkdf_chained)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counter {
    /// Width of each encoded counter value.
    pub width: CounterWidth,
    /// Where the encoded counter goes in each PRF input.
    pub position: CounterPosition,
}

/// Write `label || 0x00 || context || [8 * key_bytes]_32` and return the written prefix.
///
/// The label cannot contain a zero byte. The key length must be nonzero and
/// fit into a 32-bit bit count. Argument errors leave the output unchanged.
#[cfg(tc_capability = "kbkdf-fixed-input")]
pub fn fixed_input_into<'a>(
    label: &[u8],
    context: &[u8],
    key_bytes: usize,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let written = label
        .len()
        .checked_add(context.len())
        .and_then(|length| length.checked_add(5))
        .ok_or(Error::Limit)?;
    if key_bytes == 0 || written > output.len() {
        return Err(Error::Argument);
    }
    if key_bytes > (u32::MAX / 8) as usize {
        return Err(Error::Limit);
    }
    // SAFETY: The slice borrows keep both inputs disjoint from the writable output.
    // The native encoder rejects a zero byte in the label before writing.
    status(unsafe {
        sys::TC_KBKDF_fixed_input(span(label), span(context), key_bytes, buffer(output))
    })
    .map_err(|_| Error::Argument)?;
    Ok(&output[..written])
}

#[cfg(tc_kbkdf_derive)]
fn check_lengths(
    key: &[u8],
    output: &[u8],
    output_per_block: usize,
    width: Option<CounterWidth>,
) -> Result<(), Error> {
    if key.is_empty() || output.is_empty() {
        return Err(Error::Argument);
    }
    let blocks = output.len().div_ceil(output_per_block);
    let bits = width.unwrap_or(CounterWidth::Bits32) as u8;
    if blocks as u64 >= (1u64 << bits) {
        return Err(Error::Limit);
    }
    Ok(())
}

#[cfg(tc_kbkdf_chained)]
fn chained_params(counter: Option<Counter>) -> sys::TC_KBKDF_params {
    match counter {
        Some(counter) => sys::TC_KBKDF_params {
            counter_bits: counter.width as u8,
            counter_location: counter.position as u8,
            use_counter: 1,
        },
        None => sys::TC_KBKDF_params {
            counter_bits: 0,
            counter_location: 0,
            use_counter: 0,
        },
    }
}

macro_rules! prf {
    (
        $name:ident, $algorithm:literal, $key:ty, $block_bytes:literal,
        $counter:literal => $native_counter:ident,
        $feedback:literal => $native_feedback:ident,
        $pipeline:literal => $native_pipeline:ident
    ) => {
        #[cfg(any(tc_capability = $counter, tc_capability = $feedback, tc_capability = $pipeline))]
        #[doc = concat!("KBKDF with ", $algorithm, ".")]
        pub struct $name;

        #[cfg(any(tc_capability = $counter, tc_capability = $feedback, tc_capability = $pipeline))]
        impl $name {
            #[cfg(tc_capability = $counter)]
            /// Derive key bytes with the counter between `before` and `after`.
            pub fn counter_into(
                key: &$key,
                width: CounterWidth,
                before: &[u8],
                after: &[u8],
                output: &mut [u8],
            ) -> Result<(), Error> {
                check_lengths(key, output, $block_bytes, Some(width))?;
                let params = sys::TC_KBKDF_params {
                    counter_bits: width as u8,
                    counter_location: 0,
                    use_counter: 1,
                };
                // SAFETY: The input spans and the output remain borrowed for the call.
                status(unsafe {
                    sys::$native_counter(
                        span(key),
                        &params,
                        span(before),
                        span(after),
                        buffer(output),
                    )
                })
            }

            #[cfg(tc_capability = $feedback)]
            /// Derive key bytes in feedback mode. The IV may be empty.
            ///
            /// Each full PRF output becomes the next block's chaining value.
            pub fn feedback_into(
                key: &$key,
                iv: &[u8],
                fixed: &[u8],
                counter: Option<Counter>,
                output: &mut [u8],
            ) -> Result<(), Error> {
                check_lengths(key, output, $block_bytes, counter.map(|value| value.width))?;
                let params = chained_params(counter);
                // SAFETY: The input spans and the output remain borrowed for the call.
                status(unsafe {
                    sys::$native_feedback(span(key), &params, span(iv), span(fixed), buffer(output))
                })
            }

            #[cfg(tc_capability = $pipeline)]
            /// Derive key bytes in double-pipeline mode.
            ///
            /// The fixed input seeds the PRF chain used by the output pipeline.
            pub fn pipeline_into(
                key: &$key,
                fixed: &[u8],
                counter: Option<Counter>,
                output: &mut [u8],
            ) -> Result<(), Error> {
                check_lengths(key, output, $block_bytes, counter.map(|value| value.width))?;
                let params = chained_params(counter);
                // SAFETY: The input spans and the output remain borrowed for the call.
                status(unsafe {
                    sys::$native_pipeline(span(key), &params, span(fixed), buffer(output))
                })
            }
        }
    };
}

prf!(
    HmacSha1, "HMAC-SHA-1", [u8], 20,
    "kbkdf-hmac-sha1-counter" => TC_KBKDF_HMAC_SHA1_counter,
    "kbkdf-hmac-sha1-feedback" => TC_KBKDF_HMAC_SHA1_feedback,
    "kbkdf-hmac-sha1-pipeline" => TC_KBKDF_HMAC_SHA1_pipeline
);

prf!(
    HmacSha224, "HMAC-SHA-224", [u8], 28,
    "kbkdf-hmac-sha224-counter" => TC_KBKDF_HMAC_SHA224_counter,
    "kbkdf-hmac-sha224-feedback" => TC_KBKDF_HMAC_SHA224_feedback,
    "kbkdf-hmac-sha224-pipeline" => TC_KBKDF_HMAC_SHA224_pipeline
);

prf!(
    HmacSha256, "HMAC-SHA-256", [u8], 32,
    "kbkdf-hmac-sha256-counter" => TC_KBKDF_HMAC_SHA256_counter,
    "kbkdf-hmac-sha256-feedback" => TC_KBKDF_HMAC_SHA256_feedback,
    "kbkdf-hmac-sha256-pipeline" => TC_KBKDF_HMAC_SHA256_pipeline
);

prf!(
    HmacSha384, "HMAC-SHA-384", [u8], 48,
    "kbkdf-hmac-sha384-counter" => TC_KBKDF_HMAC_SHA384_counter,
    "kbkdf-hmac-sha384-feedback" => TC_KBKDF_HMAC_SHA384_feedback,
    "kbkdf-hmac-sha384-pipeline" => TC_KBKDF_HMAC_SHA384_pipeline
);

prf!(
    HmacSha512, "HMAC-SHA-512", [u8], 64,
    "kbkdf-hmac-sha512-counter" => TC_KBKDF_HMAC_SHA512_counter,
    "kbkdf-hmac-sha512-feedback" => TC_KBKDF_HMAC_SHA512_feedback,
    "kbkdf-hmac-sha512-pipeline" => TC_KBKDF_HMAC_SHA512_pipeline
);

prf!(
    Aes128Cmac, "AES-128-CMAC", [u8; 16], 16,
    "kbkdf-cmac-aes128-counter" => TC_KBKDF_AES_CMAC_counter,
    "kbkdf-cmac-aes128-feedback" => TC_KBKDF_AES_CMAC_feedback,
    "kbkdf-cmac-aes128-pipeline" => TC_KBKDF_AES_CMAC_pipeline
);

prf!(
    Aes192Cmac, "AES-192-CMAC", [u8; 24], 16,
    "kbkdf-cmac-aes192-counter" => TC_KBKDF_AES_CMAC_counter,
    "kbkdf-cmac-aes192-feedback" => TC_KBKDF_AES_CMAC_feedback,
    "kbkdf-cmac-aes192-pipeline" => TC_KBKDF_AES_CMAC_pipeline
);

prf!(
    Aes256Cmac, "AES-256-CMAC", [u8; 32], 16,
    "kbkdf-cmac-aes256-counter" => TC_KBKDF_AES_CMAC_counter,
    "kbkdf-cmac-aes256-feedback" => TC_KBKDF_AES_CMAC_feedback,
    "kbkdf-cmac-aes256-pipeline" => TC_KBKDF_AES_CMAC_pipeline
);

prf!(
    DesCmac, "DES-CMAC", [u8; 8], 8,
    "kbkdf-cmac-des-counter" => TC_KBKDF_DES_CMAC_counter,
    "kbkdf-cmac-des-feedback" => TC_KBKDF_DES_CMAC_feedback,
    "kbkdf-cmac-des-pipeline" => TC_KBKDF_DES_CMAC_pipeline
);

prf!(
    Tdea2Cmac, "two-key TDEA-CMAC", [u8; 16], 8,
    "kbkdf-cmac-tdea2-counter" => TC_KBKDF_DES_CMAC_counter,
    "kbkdf-cmac-tdea2-feedback" => TC_KBKDF_DES_CMAC_feedback,
    "kbkdf-cmac-tdea2-pipeline" => TC_KBKDF_DES_CMAC_pipeline
);

prf!(
    Tdea3Cmac, "three-key TDEA-CMAC", [u8; 24], 8,
    "kbkdf-cmac-tdea3-counter" => TC_KBKDF_DES_CMAC_counter,
    "kbkdf-cmac-tdea3-feedback" => TC_KBKDF_DES_CMAC_feedback,
    "kbkdf-cmac-tdea3-pipeline" => TC_KBKDF_DES_CMAC_pipeline
);
