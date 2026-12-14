// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Decode complete GZIP members. Declare this module beside ffi and parse.

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, span, workspace, BAD_LAYOUT},
};

/// Maximum DEFLATE Huffman code length in bits.
pub const CODE_BITS: usize = ffi::TC_FFI_GZIP_CODE_BITS as usize;
/// Literal and length table capacity.
pub const LITERAL_CODES: usize = ffi::TC_FFI_GZIP_LITERAL_CODES as usize;
/// Distance table capacity.
pub const DISTANCE_CODES: usize = ffi::TC_FFI_GZIP_DISTANCE_CODES as usize;

/// Decode all members within the combined output and work limits.
/// A decode failure clears the whole destination. A disabled build leaves it intact.
/// The remaining work is available even on error.
pub fn decode<'a>(
    encoded: &[u8],
    output: &'a mut [u8],
    remaining: &mut usize,
) -> Result<&'a [u8], Error> {
    let mut written = 0;
    // SAFETY: The borrows keep all four buffers live and disjoint through this call.
    check(unsafe {
        ffi::TC_FFI_gzip_decode(span(encoded), remaining, workspace(output), &mut written)
    })?;
    output.get(..written).ok_or(BAD_LAYOUT)
}
