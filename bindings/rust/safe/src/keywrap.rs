// SPDX-License-Identifier: GPL-2.0-or-later
//! AES key wrap (KW) and key wrap with padding (KWP). Each operation
//! returns the written prefix of the caller's buffer. Unwrap verifies
//! integrity and wipes the working area if verification fails.

use crate::{borrowed_in_place, buffer, span, status, Error};
use tiny_crypto_c_sys as sys;

const SEMIBLOCK: usize = 8;

/// AES key-encryption key. The owned bytes are wiped on drop.
pub struct Key<const N: usize>([u8; N]);

impl<const N: usize> Drop for Key<N> {
    fn drop(&mut self) {
        // SAFETY: This object owns the writable key bytes.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), N) }
    }
}

#[cfg(any(tc_aes_kw_wrap, tc_aes_kwp_wrap))]
type Wrap = unsafe extern "C" fn(sys::TC_bytes, sys::TC_bytes, sys::TC_buffer) -> sys::TC_status;

#[cfg(any(tc_aes_kw_wrap, tc_aes_kwp_wrap))]
fn wrap(
    key: &[u8],
    input: sys::TC_bytes,
    output: sys::TC_buffer,
    padded: bool,
    operation: Wrap,
) -> Result<usize, Error> {
    let length = input.length;
    let body = if padded {
        if length == 0 || length as u64 > (1u64 << 32) - SEMIBLOCK as u64 {
            return Err(Error::Argument);
        }
        length.checked_next_multiple_of(SEMIBLOCK)
    } else {
        if length < 2 * SEMIBLOCK
            || length % SEMIBLOCK != 0
            || length as u64 > (1u64 << 57) - SEMIBLOCK as u64
        {
            return Err(Error::Argument);
        }
        Some(length)
    };
    let required = body
        .and_then(|length| length.checked_add(SEMIBLOCK))
        .ok_or(Error::Limit)?;
    if output.capacity < required {
        return Err(Error::Limit);
    }
    // SAFETY: The caller lends two disjoint slices or one in-place buffer. The C
    // operation reads the input before overwriting any overlapping bytes.
    status(unsafe { operation(span(key), input, output) })?;
    Ok(required)
}

#[cfg(any(tc_aes_kw_unwrap, tc_aes_kwp_unwrap))]
fn unwrap_capacity(length: usize, capacity: usize, padded: bool) -> Result<usize, Error> {
    let (minimum, maximum) = if padded {
        (2 * SEMIBLOCK, 1u64 << 32)
    } else {
        (3 * SEMIBLOCK, 1u64 << 57)
    };
    if length < minimum || length % SEMIBLOCK != 0 || length as u64 > maximum {
        return Err(Error::Argument);
    }
    let required = length - SEMIBLOCK;
    if capacity < required {
        return Err(Error::Limit);
    }
    Ok(required)
}

#[cfg(tc_aes_kw_unwrap)]
fn unwrap(key: &[u8], input: sys::TC_bytes, output: sys::TC_buffer) -> Result<usize, Error> {
    let length = unwrap_capacity(input.length, output.capacity, false)?;
    // SAFETY: KW accepts the disjoint and in-place layouts used by the callers.
    status(unsafe { sys::TC_AES_KW_unwrap(span(key), input, output) })?;
    Ok(length)
}

#[cfg(tc_aes_kwp_unwrap)]
fn unwrap_padded(key: &[u8], input: sys::TC_bytes, output: sys::TC_buffer) -> Result<usize, Error> {
    unwrap_capacity(input.length, output.capacity, true)?;
    let mut length = 0;
    // SAFETY: The output length has its own storage. KWP accepts exact in-place
    // input/output aliasing and publishes the length only after verification.
    status(unsafe { sys::TC_AES_KWP_unwrap(span(key), input, output, &mut length) })?;
    Ok(length)
}

macro_rules! wrap_methods {
    ($selector:literal, $into:ident, $in_place:ident, $operation:ident, $padded:expr, $doc:literal) => {
        #[cfg(tc_capability = $selector)]
        #[doc = $doc]
        ///
        /// Returns `Error::Argument` for an invalid input length and
        /// `Error::Limit` when the output buffer is too small.
        pub fn $into<'out>(
            &self,
            key_data: &[u8],
            output: &'out mut [u8],
        ) -> Result<&'out mut [u8], Error> {
            let written = wrap(
                &self.0,
                span(key_data),
                buffer(output),
                $padded,
                sys::$operation,
            )?;
            Ok(&mut output[..written])
        }

        #[cfg(tc_capability = $selector)]
        /// Wrap the first `key_data_len` bytes in place, using the rest of
        /// the buffer for the expansion. Returns the wrapped prefix.
        /// Invalid lengths return `Error::Argument`; insufficient capacity
        /// returns `Error::Limit`.
        pub fn $in_place<'out>(
            &self,
            output: &'out mut [u8],
            key_data_len: usize,
        ) -> Result<&'out mut [u8], Error> {
            if key_data_len > output.len() {
                return Err(Error::Argument);
            }
            let (input, target) = borrowed_in_place(output, key_data_len);
            let written = wrap(&self.0, input, target, $padded, sys::$operation)?;
            Ok(&mut output[..written])
        }
    };
}

macro_rules! unwrap_methods {
    ($selector:literal, $into:ident, $in_place:ident, $operation:ident, $doc:literal) => {
        #[cfg(tc_capability = $selector)]
        #[doc = $doc]
        ///
        /// Invalid wrapped lengths return `Error::Argument`; failed integrity
        /// checks return `Error::Invalid`. A short output buffer returns
        /// `Error::Limit`.
        pub fn $into<'out>(
            &self,
            wrapped: &[u8],
            output: &'out mut [u8],
        ) -> Result<&'out mut [u8], Error> {
            let written = $operation(&self.0, span(wrapped), buffer(output))?;
            Ok(&mut output[..written])
        }

        #[cfg(tc_capability = $selector)]
        /// Unwrap the entire slice in place and return the verified key bytes
        /// at its start. Invalid lengths return `Error::Argument` and failed
        /// integrity checks return `Error::Invalid`; the latter clears the
        /// working prefix.
        pub fn $in_place<'out>(&self, wrapped: &'out mut [u8]) -> Result<&'out mut [u8], Error> {
            let (input, output) = borrowed_in_place(wrapped, wrapped.len());
            let written = $operation(&self.0, input, output)?;
            Ok(&mut wrapped[..written])
        }
    };
}

macro_rules! width {
    ($type:ident, $size:literal, $wrap:literal, $unwrap:literal, $wrap_padded:literal, $unwrap_padded:literal) => {
        #[cfg(any(tc_capability = $wrap, tc_capability = $unwrap, tc_capability = $wrap_padded, tc_capability = $unwrap_padded))]
        /// Key for AES key wrapping and unwrapping.
        pub type $type = Key<$size>;

        #[cfg(any(tc_capability = $wrap, tc_capability = $unwrap, tc_capability = $wrap_padded, tc_capability = $unwrap_padded))]
        impl Key<$size> {
            /// Store an AES key-encryption key of this width.
            pub fn new(bytes: [u8; $size]) -> Self {
                Self(bytes)
            }

            wrap_methods!($wrap, wrap_into, wrap_in_place, TC_AES_KW_wrap, false,
                "Wrap at least 16 key bytes in multiples of eight. The output needs eight extra bytes.");
            wrap_methods!($wrap_padded, wrap_padded_into, wrap_padded_in_place, TC_AES_KWP_wrap, true,
                "Wrap nonempty key data with padding. Round its length up to eight bytes and add eight for the output.");
            unwrap_methods!($unwrap, unwrap_into, unwrap_in_place, unwrap,
                "Unwrap into a buffer that is at least the wrapped length minus eight bytes.");
            unwrap_methods!($unwrap_padded, unwrap_padded_into, unwrap_padded_in_place, unwrap_padded,
                "Unwrap with padding. Reserve the wrapped length minus eight bytes, including room for padding.");
        }
    };
}

width!(
    Aes128,
    16,
    "aes128-kw-wrap",
    "aes128-kw-unwrap",
    "aes128-kwp-wrap",
    "aes128-kwp-unwrap"
);
width!(
    Aes192,
    24,
    "aes192-kw-wrap",
    "aes192-kw-unwrap",
    "aes192-kwp-wrap",
    "aes192-kwp-unwrap"
);
width!(
    Aes256,
    32,
    "aes256-kw-wrap",
    "aes256-kw-unwrap",
    "aes256-kwp-wrap",
    "aes256-kwp-unwrap"
);
