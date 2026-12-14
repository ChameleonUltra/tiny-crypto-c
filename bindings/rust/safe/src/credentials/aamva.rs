// SPDX-License-Identifier: GPL-2.0-or-later
//! Read the ASCII payload of a decoded ANSI AAMVA barcode.

use core::{ffi::c_char, mem::MaybeUninit};
use tiny_crypto_c_sys as ffi;

use crate::{borrowed_span, span, status, Error};

fn find<'input>(
    input: &'input [u8],
    identifier: &[u8],
    lookup: unsafe extern "C" fn(
        ffi::TC_bytes,
        *const c_char,
        *mut ffi::TC_bytes,
    ) -> ffi::TC_TLV_result,
) -> Result<Option<&'input [u8]>, Error> {
    let mut found = MaybeUninit::uninit();
    // SAFETY: Each entry point reads a fixed-width identifier and writes a borrowed span.
    let result = unsafe { lookup(span(input), identifier.as_ptr().cast(), found.as_mut_ptr()) };
    if result == ffi::TC_result_TC_RESULT_END {
        return Ok(None);
    }
    status(result)?;
    // SAFETY: The native reader initializes the span only on success.
    borrowed_span(input, unsafe { found.assume_init() }).map(Some)
}

/// Find a complete subfile by its two uppercase ASCII letters.
/// The returned bytes include the subfile designator and final carriage return.
#[cfg(tc_capability = "aamva-subfile")]
pub fn find_subfile<'input>(
    input: &'input [u8],
    designator: &[u8; 2],
) -> Result<Option<&'input [u8]>, Error> {
    find(input, designator, ffi::TC_AAMVA_subfile_find)
}

/// Find a field in a complete text subfile by its three uppercase ASCII letters.
/// An empty field returns `Some("")`. The value borrows the subfile.
#[cfg(tc_capability = "aamva-field")]
pub fn find_field<'input>(
    subfile: &'input [u8],
    identifier: &[u8; 3],
) -> Result<Option<&'input str>, Error> {
    find(subfile, identifier, ffi::TC_AAMVA_field_find)?
        .map(|bytes| core::str::from_utf8(bytes).map_err(|_| Error::NativeFailure))
        .transpose()
}
