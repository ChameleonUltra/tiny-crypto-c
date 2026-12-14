// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Bounds for parsing borrowed data, algorithm identifiers and host errors.

use super::ffi;

/// Inclusive input and value bytes, element count, nesting depth and work per call.
#[derive(Debug, Clone, Copy)]
pub struct ParseLimits {
    /// Maximum input size in bytes.
    pub max_input: usize,
    /// Maximum value size in bytes for one element.
    pub max_value: usize,
    /// Maximum number of elements the parser may visit.
    pub max_elements: usize,
    /// Maximum permitted nesting depth.
    pub max_depth: usize,
    /// Work budget available to this operation.
    pub work: usize,
}

impl ParseLimits {
    pub(crate) fn native(self) -> ffi::TC_FFI_limits {
        ffi::TC_FFI_limits {
            max_input: self.max_input,
            max_value: self.max_value,
            max_elements: self.max_elements,
            max_depth: self.max_depth,
        }
    }
}

/// Check a native offset and length before borrowing the original encoding.
pub(crate) fn field(input: &[u8], offset: usize, count: usize) -> Option<&[u8]> {
    input.get(offset..)?.get(..count)
}

/// Native ABI result code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(pub i32);

/// OID contents and optional encoded parameters.
#[derive(Debug, Eq, PartialEq)]
pub struct Algorithm<'a> {
    /// Object identifier contents, without the ASN.1 tag and length.
    pub oid: &'a [u8],
    /// Optional encoded algorithm parameters. Explicit NULL is distinct from absence.
    pub parameters: Option<&'a [u8]>,
}
pub(crate) const BAD_LAYOUT: Error = Error(ffi::TC_FFI_ERROR);
pub(crate) struct Layout<'a, 's> {
    pub(crate) input: &'a [u8],
    pub(crate) row: &'s [usize],
}

impl<'a> Layout<'a, '_> {
    pub(crate) fn required(&self, at: usize) -> Result<&'a [u8], Error> {
        field(self.input, self.row[at], self.row[at + 1]).ok_or(BAD_LAYOUT)
    }

    pub(crate) fn optional(&self, at: usize) -> Result<Option<&'a [u8]>, Error> {
        if self.row[at] == usize::MAX && self.row[at + 1] == 0 {
            Ok(None)
        } else {
            self.required(at).map(Some)
        }
    }

    pub(crate) fn optional_text(&self, index: usize) -> Result<Option<&'a str>, Error> {
        self.optional(index)?
            .map(core::str::from_utf8)
            .transpose()
            .map_err(|_| BAD_LAYOUT)
    }

    pub(crate) fn algorithm(&self, at: usize) -> Result<Algorithm<'a>, Error> {
        Ok(Algorithm {
            oid: self.required(at)?,
            parameters: self.optional(at + 2)?,
        })
    }
}
pub(crate) fn check(status: i32) -> Result<(), Error> {
    match status {
        ffi::TC_FFI_OK => Ok(()),
        _ => Err(Error(status)),
    }
}

pub(crate) fn span(input: &[u8]) -> ffi::TC_FFI_bytes {
    ffi::TC_FFI_bytes {
        data: input.as_ptr(),
        length: input.len(),
    }
}

// Keep the original slices alive through every use of these descriptors.
pub(crate) fn spans(input: &[&[u8]]) -> Vec<ffi::TC_FFI_bytes> {
    input.iter().map(|bytes| span(bytes)).collect()
}

pub(crate) fn workspace(output: &mut [u8]) -> ffi::TC_FFI_workspace {
    ffi::TC_FFI_workspace {
        data: output.as_mut_ptr().cast(),
        capacity: output.len(),
    }
}

pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: Each byte is exclusively owned. Volatile stores survive dead-store removal.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

// In-place input comes from the same exclusive pointer as the destination.
pub(crate) fn buffers(
    input: Option<&[u8]>,
    output: &mut [u8],
) -> (*const u8, usize, *mut u8, usize) {
    let capacity = output.len();
    let dest = output.as_mut_ptr();
    match input {
        Some(bytes) => (bytes.as_ptr(), bytes.len(), dest, capacity),
        None => (dest.cast_const(), capacity, dest, capacity),
    }
}

/// A fixed, aligned window into owned storage. Moving the owner keeps its address stable.
pub(crate) struct Storage {
    bytes: Vec<u8>,
    offset: usize,
}

impl Storage {
    pub(crate) fn new(size: usize, alignment: usize) -> Result<Self, Error> {
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        if !alignment.is_power_of_two() {
            return Err(BAD_LAYOUT);
        }
        let capacity = size
            .checked_add(alignment - 1)
            .ok_or(Error(ffi::TC_FFI_LIMIT))?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| Error(ffi::TC_FFI_LIMIT))?;
        bytes.resize(capacity, 0u8);
        let offset = bytes.as_ptr().align_offset(alignment);
        if offset >= alignment {
            return Err(BAD_LAYOUT);
        }
        bytes.truncate(offset + size);
        Ok(Self { bytes, offset })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes[self.offset..]
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[self.offset..]
    }
}

/// Map a rejected callback or an unwind to the caller's native failure code.
pub(crate) fn callback_status(callback: impl FnOnce() -> bool, failure: i32) -> i32 {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    match catch_unwind(AssertUnwindSafe(callback)) {
        Ok(true) => ffi::TC_FFI_OK,
        Ok(false) => failure,
        Err(payload) => {
            // An arbitrary panic payload can itself panic in Drop. Keep
            // that second unwind away from the C callback boundary.
            if let Err(nested) = catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                core::mem::forget(nested);
            }
            failure
        }
    }
}

// Read each discriminant from the generated constants and reject any unknown
// value before exposing a catalog entry to the caller.
macro_rules! layout_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$note:meta])* $variant:ident = $value:ident),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(i32)]
        pub enum $name {
            $($(#[$note])* $variant = constants::$value),+
        }

        impl TryFrom<usize> for $name {
            type Error = Error;
            fn try_from(value: usize) -> Result<Self, Error> {
                match i32::try_from(value).map_err(|_| BAD_LAYOUT)? {
                    $(constants::$value => Ok(Self::$variant),)+
                    _ => Err(BAD_LAYOUT),
                }
            }
        }
    };
}
pub(crate) use layout_enum;

pub(crate) fn narrow<T: TryFrom<usize>>(value: usize) -> Result<T, Error> {
    T::try_from(value).map_err(|_| BAD_LAYOUT)
}

type Reader = unsafe extern "C" fn(ffi::TC_FFI_bytes, ffi::TC_FFI_limits, *mut usize, usize) -> i32;

pub(crate) fn read_bounded<const N: usize>(
    input: &[u8],
    limits: ParseLimits,
    reader: Reader,
) -> Result<[usize; N], Error> {
    let mut row = [0; N];
    // SAFETY: Each reader receives its advertised layout size, separate from the borrowed value.
    check(unsafe { reader(span(input), limits.native(), row.as_mut_ptr(), row.len()) })?;
    Ok(row)
}

pub(crate) fn flag(value: usize) -> Result<bool, Error> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(BAD_LAYOUT),
    }
}
