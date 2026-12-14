// SPDX-License-Identifier: GPL-2.0-or-later
use core::{iter::FusedIterator, mem::MaybeUninit};

use super::{checked_span, ffi, read_status, span, Element, Error, Limits, TagClass};

/// A cursor over definite-length siblings. Iteration ends after the first error.
pub struct Cursor<'input> {
    input: &'input [u8],
    native: ffi::TC_TLV_reader,
    done: bool,
}

impl<'input> Cursor<'input> {
    pub(super) fn new(
        input: &'input [u8],
        profile: ffi::TC_TLV_profile,
        limits: Limits,
    ) -> Result<Self, Error> {
        let mut native = MaybeUninit::uninit();
        // SAFETY: The native cursor borrows input and copies the limits on success.
        unsafe {
            read_status(ffi::TC_TLV_reader_init(
                native.as_mut_ptr(),
                span(input),
                profile,
                &limits.into(),
            ))?;
            Ok(Self {
                input,
                native: native.assume_init(),
                done: false,
            })
        }
    }

    /// Open the child field of a definite constructed element in this cursor's
    /// input, decoded with the same encoding.
    /// Children inherit the encoding and get their own element budget. The two
    /// padded ISO 7816 encodings skip padding only between root elements.
    pub fn children(&self, element: &Element<'input>) -> Result<Self, Error> {
        if !element.header.is_constructed()
            || element.header.value_len().is_none()
            || element.profile != self.native.profile
        {
            return Err(Error::Argument);
        }
        checked_span(self.input, span(element.encoded)).map_err(|_| Error::Argument)?;
        if element.value.len() > self.native.limits.max_value {
            return Err(Error::Limit);
        }
        let header = element.header;
        let item = ffi::TC_TLV_element {
            header: ffi::TC_TLV_header {
                number: header.number,
                length: header.value_length.unwrap_or(0),
                tag: header.tag,
                tag_length: header.tag_length,
                header_length: header.header_length,
                tag_class: match header.class {
                    TagClass::Universal => 0,
                    TagClass::Application => 1,
                    TagClass::ContextSpecific => 2,
                    TagClass::Private => 3,
                },
                constructed: u8::from(header.constructed),
                indefinite: u8::from(header.value_length.is_none()),
            },
            encoded: span(element.encoded),
            value: span(element.value),
        };
        let mut native = MaybeUninit::uninit();
        // SAFETY: C checks containment in its parent and records the borrowed value.
        unsafe {
            read_status(ffi::TC_TLV_reader_child(
                native.as_mut_ptr(),
                &self.native,
                &item,
            ))?;
            Ok(Self {
                input: element.value,
                native: native.assume_init(),
                done: false,
            })
        }
    }
}

impl<'input> Iterator for Cursor<'input> {
    type Item = Result<Element<'input>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut output = MaybeUninit::uninit();
        // SAFETY: The cursor's native input remains alive for 'input.
        let result = unsafe { ffi::TC_TLV_next(&mut self.native, output.as_mut_ptr()) };
        if result == ffi::TC_result_TC_RESULT_END {
            self.done = true;
            return None;
        }
        let item = read_status(result).and_then(|()| {
            Element::from_native(
                self.input,
                // SAFETY: The native cursor just returned a complete element.
                unsafe { output.assume_init() },
                self.native.profile,
            )
        });
        self.done = item.is_err();
        Some(item)
    }
}

impl FusedIterator for Cursor<'_> {}
