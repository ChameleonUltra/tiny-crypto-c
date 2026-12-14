// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Derive keys with the installed host library. Declare this module alongside
//! `ffi`, `parse`, `hashing` and `mac`. The output slice sets the requested key
//! length for expand and derive calls. Clear the output after its last use.
//!
//! HKDF can derive keys for different purposes from a shared secret. Use the
//! salt and distinct context labels agreed by both parties.
//!
//! ```
//! use tiny_crypto_host::{hashing::Algorithm, kdf};
//! fn session_keys(secret: &[u8], salt: &[u8]) -> Result<[[u8; 32]; 2], kdf::Error> {
//!     let mut keys = [[0; 32]; 2];
//!     kdf::hkdf_derive(Algorithm::Sha256, salt, secret, b"request", &mut keys[0])?;
//!     kdf::hkdf_derive(Algorithm::Sha256, salt, secret, b"response", &mut keys[1])?;
//!     Ok(keys)
//! }
//! ```

pub use super::parse::Error;
use super::{
    ffi,
    hashing::Algorithm,
    mac,
    parse::{check, spans, BAD_LAYOUT},
};

/// Maximum number of borrowed input slices in one multipart HKDF or SSKDF call.
pub const KDF_MAX_PARTS: usize = ffi::TC_FFI_KDF_MAX_PARTS as usize;

fn kdf_inputs(
    block_size: Option<usize>,
    inputs: &[&[u8]],
) -> Result<(usize, Vec<ffi::TC_FFI_bytes>), Error> {
    let size = block_size.ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
    if inputs.len() > KDF_MAX_PARTS {
        return Err(Error(ffi::TC_FFI_LIMIT));
    }
    Ok((size, spans(inputs)))
}

/// Each HKDF operation can be enabled independently.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u32)]
pub enum HkdfStep {
    /// Convert input key material and salt into a pseudorandom key.
    Extract = ffi::TC_FFI_HKDF_EXTRACT,
    /// Expand the pseudorandom key using the supplied context.
    Expand = ffi::TC_FFI_HKDF_EXPAND,
    /// Run extract followed by expand.
    Derive = ffi::TC_FFI_HKDF_DERIVE,
}

/// Hash length in bytes for an enabled HKDF step.
pub fn hkdf_size(hash: Algorithm, step: HkdfStep) -> Option<usize> {
    // SAFETY: Both selectors are passed by value.
    let size = unsafe { ffi::TC_FFI_hkdf_size(hash as u32, step as u32) };
    (size != 0).then_some(size)
}

/// Extract the pseudorandom key from the supplied input key material.
/// Pass an empty slice for absent salt. The returned prefix is one hash long.
pub fn hkdf_extract<'a>(
    hash: Algorithm,
    salt: &[u8],
    ikm: &[u8],
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let size = hkdf_size(hash, HkdfStep::Extract).ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
    // SAFETY: Input slices remain live and output is exclusive for the call.
    check(unsafe {
        ffi::TC_FFI_hkdf_extract(
            hash as u32,
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })?;
    output.get(..size).ok_or(BAD_LAYOUT)
}

/// Extract from up to [`KDF_MAX_PARTS`] slices concatenated in order.
/// An empty list represents empty input. Only the descriptors are copied.
/// Clear the returned pseudorandom key after the last expansion.
pub fn hkdf_extract_parts<'a>(
    hash: Algorithm,
    salt: &[u8],
    ikm: &[&[u8]],
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let (size, parts) = kdf_inputs(hkdf_size(hash, HkdfStep::Extract), ikm)?;
    // SAFETY: The descriptors, input slices and salt outlive this call.
    // The exclusive output slice is disjoint from every borrowed input.
    check(unsafe {
        ffi::TC_FFI_hkdf_extract_parts(
            hash as u32,
            salt.as_ptr(),
            salt.len(),
            parts.as_ptr(),
            parts.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })?;
    output.get(..size).ok_or(BAD_LAYOUT)
}

/// Expand a pseudorandom key of at least one hash length to 1 through
/// 255 hash lengths. The context is part of the derivation.
pub fn hkdf_expand(
    hash: Algorithm,
    prk: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    // SAFETY: All slices remain live and the destination is exclusively borrowed.
    check(unsafe {
        ffi::TC_FFI_hkdf_expand(
            hash as u32,
            prk.as_ptr(),
            prk.len(),
            info.as_ptr(),
            info.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })
}

/// Extract and expand in one call. The native library wipes the intermediate key.
pub fn hkdf_derive(
    hash: Algorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    // SAFETY: The destination cannot overlap any borrowed input.
    check(unsafe {
        ffi::TC_FFI_hkdf_derive(
            hash as u32,
            salt.as_ptr(),
            salt.len(),
            ikm.as_ptr(),
            ikm.len(),
            info.as_ptr(),
            info.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })
}

/// Derive from up to [`KDF_MAX_PARTS`] borrowed slices in order. The
/// native library wipes the intermediate key. An empty list represents
/// empty input.
pub fn hkdf_derive_parts(
    hash: Algorithm,
    salt: &[u8],
    ikm: &[&[u8]],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    let (_, parts) = kdf_inputs(hkdf_size(hash, HkdfStep::Derive), ikm)?;
    // SAFETY: The descriptors and all input slices remain readable
    // throughout the call and the output is exclusively borrowed.
    check(unsafe {
        ffi::TC_FFI_hkdf_derive_parts(
            hash as u32,
            salt.as_ptr(),
            salt.len(),
            parts.as_ptr(),
            parts.len(),
            info.as_ptr(),
            info.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })
}

/// Bytes per PBKDF2 block, or `None` when this HMAC is unavailable.
pub fn pbkdf2_size(hash: Algorithm) -> Option<usize> {
    // SAFETY: The selector is passed by value.
    let size = unsafe { ffi::TC_FFI_pbkdf2_size(hash as u32) };
    (size != 0).then_some(size)
}

/// Derive from a binary password and salt. Each output block, including
/// a partial block, costs `iterations` HMAC calls. Exceeding `max_hmac_calls`
/// returns `TC_FFI_LIMIT` before writing output.
pub fn pbkdf2(
    hash: Algorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    max_hmac_calls: u32,
    output: &mut [u8],
) -> Result<(), Error> {
    // SAFETY: Both inputs remain borrowed separately from the writable output.
    check(unsafe {
        ffi::TC_FFI_pbkdf2_derive_bounded(
            hash as u32,
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            iterations,
            max_hmac_calls,
            output.as_mut_ptr(),
            output.len(),
        )
    })
}

/// Bytes per single-step KDF block, or `None` when the hash is unavailable.
pub fn sskdf_size(hash: Algorithm) -> Option<usize> {
    // SAFETY: The selector is passed by value.
    let size = unsafe { ffi::TC_FFI_sskdf_size(hash as u32) };
    (size != 0).then_some(size)
}

/// Supply a nonempty shared secret and the protocol's complete FixedInfo
/// encoding for SP 800-56C Rev. 2, section 4.1, option 1.
pub fn sskdf(hash: Algorithm, secret: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
    // SAFETY: The destination is exclusively borrowed and disjoint from both inputs.
    check(unsafe {
        ffi::TC_FFI_sskdf_derive(
            hash as u32,
            secret.as_ptr(),
            secret.len(),
            info.as_ptr(),
            info.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })
}

/// Derive from a nonempty shared secret and up to [`KDF_MAX_PARTS`] borrowed
/// pieces of FixedInfo. The library reads the pieces in order without inserting
/// separators. An empty list and empty pieces contribute zero bytes.
///
/// ```
/// use tiny_crypto_host::{hashing::Algorithm::Sha256, kdf};
/// # fn main() -> Result<(), kdf::Error> {
/// let secret = [0x42; 32];
/// let mut split = [0; 65];
/// let mut whole = [0; 65];
/// kdf::sskdf_parts(Sha256, &secret, &[b"v", &[], b"1"], &mut split)?;
/// kdf::sskdf(Sha256, &secret, b"v1", &mut whole)?;
/// assert_eq!(split, whole);
/// # Ok(())
/// # }
/// ```
pub fn sskdf_parts(
    hash: Algorithm,
    secret: &[u8],
    info: &[&[u8]],
    output: &mut [u8],
) -> Result<(), Error> {
    let (_, parts) = kdf_inputs(sskdf_size(hash), info)?;
    // SAFETY: The descriptors, borrowed fields and secret outlive this call.
    // The exclusive output slice cannot overlap those inputs.
    check(unsafe {
        ffi::TC_FFI_sskdf_derive_parts(
            hash as u32,
            secret.as_ptr(),
            secret.len(),
            parts.as_ptr(),
            parts.len(),
            output.as_mut_ptr(),
            output.len(),
        )
    })
}

/// NXP AN10922 diversification according to the card's key type.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u32)]
pub enum An10922 {
    /// Use a 16-byte AES key.
    Aes128 = ffi::TC_FFI_AN10922_AES128,
    /// Use two independent DES keys for TDEA.
    Tdea2Key = ffi::TC_FFI_AN10922_TDEA_2KEY,
    /// Use three independent DES keys for TDEA.
    Tdea3Key = ffi::TC_FFI_AN10922_TDEA_3KEY,
}

impl An10922 {
    /// Length in bytes for both the master and derived key when available.
    pub fn key_size(self) -> Option<usize> {
        // SAFETY: The selector is passed by value.
        let size = unsafe { ffi::TC_FFI_an10922_size(self as u32) };
        (size != 0).then_some(size)
    }

    /// Supply 1 to 31 input bytes for AES or 1 to 15 for TDEA. The returned
    /// prefix contains the derived key. Excess capacity stays unchanged.
    pub fn diversify<'a>(
        self,
        master: &[u8],
        input: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let size = self.key_size().ok_or(Error(ffi::TC_FFI_UNSUPPORTED))?;
        // SAFETY: Each slice lives through the call. The output is exclusive.
        check(unsafe {
            ffi::TC_FFI_an10922_diversify(
                self as u32,
                master.as_ptr(),
                master.len(),
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
            )
        })?;
        output.get(..size).ok_or(BAD_LAYOUT)
    }
}

/// Width of the iteration counter, in bits.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u32)]
pub enum CounterBits {
    /// Encode the counter in 8 bits.
    Bits8 = 8,
    /// Encode the counter in 16 bits.
    Bits16 = 16,
    /// Encode the counter in 24 bits.
    Bits24 = 24,
    /// Encode the counter in 32 bits.
    Bits32 = 32,
}

/// Position of the optional counter in feedback and double-pipeline mode.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Counter {
    /// Place the counter before the iteration variable.
    BeforeIteration(CounterBits),
    /// Place the counter after the iteration variable.
    AfterIteration(CounterBits),
    /// Place the counter after the fixed input.
    AfterFixed(CounterBits),
}

/// SP 800-108 Rev. 1, sections 4.1 to 4.3. Feedback and pipeline mode
/// accept `None` when the protocol omits the counter entirely.
#[derive(Clone, Copy)]
pub enum Kbkdf<'a> {
    /// Authenticate `prefix || counter || fixed` on each iteration.
    Counter {
        /// Counter width in bits.
        bits: CounterBits,
        /// Fixed input that precedes the counter.
        prefix: &'a [u8],
    },
    /// Use the supplied IV as the first feedback value.
    Feedback {
        /// Initialization vector for the feedback calculation.
        iv: &'a [u8],
        /// Optional iteration counter and placement.
        counter: Option<Counter>,
    },
    /// Derive each iteration value from the previous one, starting with fixed input.
    Pipeline {
        /// Optional iteration counter and placement.
        counter: Option<Counter>,
    },
}

impl Kbkdf<'_> {
    fn mode(self) -> u32 {
        match self {
            Self::Counter { .. } => ffi::TC_FFI_KBKDF_COUNTER,
            Self::Feedback { .. } => ffi::TC_FFI_KBKDF_FEEDBACK,
            Self::Pipeline { .. } => ffi::TC_FFI_KBKDF_PIPELINE,
        }
    }

    /// Check the combination of mode and MAC. The native build also
    /// determines the key widths accepted by CMAC.
    pub fn is_available(self, mac: mac::Algorithm) -> bool {
        // SAFETY: The selectors are passed by value.
        unsafe { ffi::TC_FFI_kbkdf_available(mac as u32, self.mode()) != 0 }
    }

    /// Derive exactly `output.len()` bytes from a nonempty key and the
    /// encoded fixed input. Use [kbkdf_fixed_input] for label and context.
    pub fn derive(
        self,
        mac: mac::Algorithm,
        key: &[u8],
        fixed: &[u8],
        output: &mut [u8],
    ) -> Result<(), Error> {
        let first: &[u8] = match self {
            Self::Counter { prefix, .. } => prefix,
            Self::Feedback { iv, .. } => iv,
            Self::Pipeline { .. } => &[],
        };
        let (bits, location) = match self {
            Self::Counter { bits, .. } => (bits as u32, ffi::TC_FFI_KBKDF_NONE),
            Self::Feedback { counter, .. } | Self::Pipeline { counter } => match counter {
                None => (0, ffi::TC_FFI_KBKDF_NONE),
                Some(Counter::BeforeIteration(bits)) => {
                    (bits as u32, ffi::TC_FFI_KBKDF_BEFORE_ITER)
                }
                Some(Counter::AfterIteration(bits)) => (bits as u32, ffi::TC_FFI_KBKDF_AFTER_ITER),
                Some(Counter::AfterFixed(bits)) => (bits as u32, ffi::TC_FFI_KBKDF_AFTER_FIXED),
            },
        };
        // SAFETY: All input slices remain live and disjoint from output.
        check(unsafe {
            ffi::TC_FFI_kbkdf_derive(
                mac as u32,
                self.mode(),
                bits,
                location,
                key.as_ptr(),
                key.len(),
                first.as_ptr(),
                first.len(),
                fixed.as_ptr(),
                fixed.len(),
                output.as_mut_ptr(),
                output.len(),
            )
        })
    }
}

/// Encode `label || 00 || context || [derived_bytes * 8]_32`. The label
/// must exclude zero bytes. Reserve five bytes beyond the two inputs.
pub fn kbkdf_fixed_input<'a>(
    label: &[u8],
    context: &[u8],
    derived_bytes: usize,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    // SAFETY: The label and context stay borrowed for the call. The output
    // is exclusive and the native implementation checks its capacity.
    check(unsafe {
        ffi::TC_FFI_kbkdf_fixed_input(
            label.as_ptr(),
            label.len(),
            context.as_ptr(),
            context.len(),
            derived_bytes,
            output.as_mut_ptr(),
            output.len(),
        )
    })?;
    let length = label
        .len()
        .checked_add(context.len())
        .and_then(|n| n.checked_add(5))
        .ok_or(BAD_LAYOUT)?;
    output.get(..length).ok_or(BAD_LAYOUT)
}
