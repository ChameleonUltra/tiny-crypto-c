// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow subfiles and fields from a decoded ANSI AAMVA barcode.
//! Declare beside the ffi and parse modules.

pub use super::parse::Error;
use super::{
    ffi,
    parse::{check, field, span, BAD_LAYOUT},
};

fn find<'a>(
    input: &'a [u8],
    code: &[u8],
    lookup: unsafe extern "C" fn(
        ffi::TC_FFI_bytes,
        ffi::TC_FFI_bytes,
        *mut usize,
        *mut usize,
    ) -> i32,
) -> Result<Option<&'a [u8]>, Error> {
    let (mut offset, mut length) = (0, 0);
    // SAFETY: Both inputs stay live and the two outputs are disjoint for this call.
    let status = unsafe { lookup(span(input), span(code), &mut offset, &mut length) };
    if status == ffi::TC_FFI_END {
        return Ok(None);
    }
    check(status)?;
    field(input, offset, length).map(Some).ok_or(BAD_LAYOUT)
}

/// Find a subfile by its two uppercase ASCII letters, returning `None` if absent.
/// The borrowed bytes include the designator and final carriage return.
pub fn find_subfile<'a>(input: &'a [u8], designator: &[u8; 2]) -> Result<Option<&'a [u8]>, Error> {
    find(input, designator, ffi::TC_FFI_aamva_subfile_find)
}

/// Find a field by its three uppercase ASCII letters in a complete text subfile.
/// The value borrows the subfile. An empty field returns `Some("")`, an absent field `None`.
pub fn find_field<'a>(subfile: &'a [u8], identifier: &[u8; 3]) -> Result<Option<&'a str>, Error> {
    find(subfile, identifier, ffi::TC_FFI_aamva_field_find)?
        .map(|bytes| core::str::from_utf8(bytes).map_err(|_| BAD_LAYOUT))
        .transpose()
}
