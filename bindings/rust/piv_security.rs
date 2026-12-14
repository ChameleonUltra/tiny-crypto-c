// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! PIV and TWIC Security Object parsing. Declare beside the generated ffi module.

use super::ffi;

/// Native status, including malformed data, incomplete input and disabled operations.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Error(pub i32);

/// Select the outer 53 container or its contents.
#[derive(Debug, Clone, Copy)]
pub enum Encoding {
    /// Parse only the contents of the data object.
    Contents = 0,
    /// Parse the complete data object including its outer tag and length.
    Container = 1,
}

/// Parsed fields borrow the original bytes. Authenticate the CMS before trusting the map.
#[derive(Debug)]
pub struct SecurityObject<'a> {
    /// Mapping from card object identifiers to signed data groups.
    pub mapping: &'a [u8],
    /// CMS encoding carrying the signed digest list.
    pub cms: &'a [u8],
    /// Bit n-1 represents group n.
    pub groups: u16,
}

impl Encoding {
    /// Read the data-group map and opaque CMS.
    pub fn read(self, encoded: &[u8]) -> Result<SecurityObject<'_>, Error> {
        let mut layout = [0usize; 5];
        // SAFETY: the input and disjoint output stay live for the synchronous call.
        let status = unsafe {
            ffi::TC_FFI_piv_security_read(
                encoded.as_ptr(),
                encoded.len(),
                self as u32,
                layout.as_mut_ptr(),
                layout.len(),
            )
        };
        if status != ffi::TC_FFI_OK {
            return Err(Error(status));
        }
        let [start, len, cms, size, groups] = layout;
        let field = |offset, count| {
            encoded
                .get(offset..)
                .and_then(|rest| rest.get(..count))
                .ok_or(Error(ffi::TC_FFI_ERROR))
        };
        Ok(SecurityObject {
            mapping: field(start, len)?,
            cms: field(cms, size)?,
            groups: u16::try_from(groups).map_err(|_| Error(ffi::TC_FFI_ERROR))?,
        })
    }

    /// Return None when the parsed mapping omits this container.
    pub fn find_group(self, encoded: &[u8], container: u16) -> Result<Option<u8>, Error> {
        let mut group = 0;
        // SAFETY: the input stays live and group is a separate writable value.
        let status = unsafe {
            ffi::TC_FFI_piv_security_group_find(
                encoded.as_ptr(),
                encoded.len(),
                self as u32,
                container.into(),
                &mut group,
            )
        };
        match status {
            ffi::TC_FFI_OK => Ok(Some(group as u8)),
            ffi::TC_FFI_END => Ok(None),
            other => Err(Error(other)),
        }
    }
}
