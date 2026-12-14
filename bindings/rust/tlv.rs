// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! TLV framing and definite-length encoding with the installed host ABI.
//! Declare this module beside `ffi` and `parse`. The readers use the byte,
//! element and depth limits in [`ParseLimits`]. They charge no work units.
//! Use typed DER readers to check the content of an ASN.1 value.
//!
//! Collect the value of an octet string arriving in two chunks. Only
//! accept the result after the decoder confirms the field is complete.
//!
//! ```
//! use tiny_crypto_host::tlv::{Error, EventKind, ParseLimits, Profile::Der};
//! # fn main() -> Result<(), Error> {
//! let limits = ParseLimits {
//!     max_input: 4, max_value: 2, max_elements: 1, max_depth: 1, work: 0,
//! };
//! let mut stream = Der.stream(limits)?;
//! let mut value = Vec::new();
//! for chunk in [&[4, 2, b'A'][..], b"B"] {
//!     stream.push(chunk, |event| {
//!         if event.kind == EventKind::Value {
//!             value.extend_from_slice(event.bytes);
//!         }
//!         Ok(())
//!     })?;
//! }
//! stream.finish()?;
//! assert_eq!(value, b"AB");
//! # Ok(())
//! # }
//! ```

pub use super::parse::{Error, ParseLimits};
use super::{
    ffi,
    parse::{check, span, wipe, workspace, Storage, BAD_LAYOUT},
};

use core::{ffi::c_void, iter::FusedIterator};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

type Layout = [usize; ffi::TC_FFI_TLV_LAYOUT_ENTRIES as usize];

/// The class encoded in the high two bits of the first tag byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagClass {
    /// Universal ASN.1 tag class.
    Universal,
    /// Application-defined tag class.
    Application,
    /// Tag interpreted according to its enclosing structure.
    ContextSpecific,
    /// Private-use tag class.
    Private,
}

/// A borrowed tag and length. The declared value can exceed the available prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    /// Complete tag and length bytes.
    pub encoded: &'a [u8],
    /// Encoded tag bytes, including the class and constructed bits.
    pub tag: &'a [u8],
    /// Numeric tag value with class and constructed bits removed.
    pub number: u32,
    /// TLV tag class.
    pub class: TagClass,
    /// Whether the value contains nested elements.
    pub constructed: bool,
    /// None for an indefinite-length BER object, including after a tree read.
    pub value_len: Option<usize>,
}

/// One complete element borrowing the start of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element<'a> {
    /// Decoded tag and length preceding this value.
    pub header: Header<'a>,
    /// Includes the end-of-contents marker for indefinite BER.
    pub encoded: &'a [u8],
    /// Excludes the header and any closing end-of-contents marker.
    pub value: &'a [u8],
}

/// Tag rules for one element. Padding profiles emit no padding bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Profile {
    /// Require canonical DER encoding.
    Der = ffi::TC_FFI_TLV_DER,
    /// ISO 7816 BER-TLV with no filler bytes.
    Iso7816 = ffi::TC_FFI_TLV_ISO7816,
    /// Permit BER framing for the selected operation.
    Ber = ffi::TC_FFI_TLV_BER,
    /// ISO 7816 BER-TLV allowing zero filler bytes.
    Iso7816PadZero = ffi::TC_FFI_TLV_ISO7816_PAD_ZERO,
    /// ISO 7816 BER-TLV allowing zero and FF filler bytes.
    Iso7816PadZeroFf = ffi::TC_FFI_TLV_ISO7816_PAD_ZERO_FF,
}

type Reader =
    unsafe extern "C" fn(u32, ffi::TC_FFI_bytes, ffi::TC_FFI_limits, *mut usize, usize) -> i32;

impl Profile {
    fn decode<'a>(
        self,
        input: &'a [u8],
        limits: ParseLimits,
        reader: Reader,
    ) -> Result<(Header<'a>, usize, usize), Error> {
        let mut layout = [0; ffi::TC_FFI_TLV_LAYOUT_ENTRIES as usize];
        // SAFETY: Only the three ABI readers below are used. Input remains
        // live, and the separate layout has the advertised entry capacity.
        check(unsafe {
            reader(
                self as u32,
                span(input),
                limits.native(),
                layout.as_mut_ptr(),
                layout.len(),
            )
        })?;
        Self::header_layout(input, layout)
    }

    fn header_layout(input: &[u8], layout: Layout) -> Result<(Header<'_>, usize, usize), Error> {
        let [tag_len, header_len, number, class, constructed, indefinite, value_len, total] =
            layout;
        if tag_len == 0 || tag_len >= header_len || constructed > 1 || indefinite > 1 {
            return Err(BAD_LAYOUT);
        }
        let encoded = input.get(..header_len).ok_or(BAD_LAYOUT)?;
        let header = Header {
            encoded,
            tag: encoded.get(..tag_len).ok_or(BAD_LAYOUT)?,
            number: number.try_into().map_err(|_| BAD_LAYOUT)?,
            class: match u32::try_from(class).map_err(|_| BAD_LAYOUT)? {
                ffi::TC_FFI_TLV_CLASS_UNIVERSAL => TagClass::Universal,
                ffi::TC_FFI_TLV_CLASS_APPLICATION => TagClass::Application,
                ffi::TC_FFI_TLV_CLASS_CONTEXT_SPECIFIC => TagClass::ContextSpecific,
                ffi::TC_FFI_TLV_CLASS_PRIVATE => TagClass::Private,
                _ => return Err(BAD_LAYOUT),
            },
            constructed: constructed != 0,
            value_len: (indefinite == 0).then_some(value_len),
        };
        Ok((header, value_len, total))
    }

    /// Inspect the first header before its payload arrives. A partial header
    /// returns `TC_FFI_MORE`.
    pub fn read_header(self, input: &[u8], limits: ParseLimits) -> Result<Header<'_>, Error> {
        let (header, _, _) = self.decode(input, limits, ffi::TC_FFI_tlv_header_read)?;
        Ok(header)
    }

    /// Read the first definite-length element without inspecting nested tags.
    pub fn read(self, input: &[u8], limits: ParseLimits) -> Result<Element<'_>, Error> {
        self.element(input, limits, ffi::TC_FFI_tlv_read)
    }

    /// Check nested framing through the end of the first element. Native
    /// scratch holds up to 32 levels regardless of the requested depth.
    /// For a single-object message also require `element.encoded.len() == input.len()`.
    pub fn read_tree(self, input: &[u8], limits: ParseLimits) -> Result<Element<'_>, Error> {
        self.element(input, limits, ffi::TC_FFI_tlv_read_tree)
    }

    fn element<'a>(
        self,
        input: &'a [u8],
        limits: ParseLimits,
        reader: Reader,
    ) -> Result<Element<'a>, Error> {
        let (header, value_len, total) = self.decode(input, limits, reader)?;
        Self::element_layout(input, header, value_len, total)
    }

    fn element_layout<'a>(
        input: &'a [u8],
        header: Header<'a>,
        value_len: usize,
        total: usize,
    ) -> Result<Element<'a>, Error> {
        let encoded = input.get(..total).ok_or(BAD_LAYOUT)?;
        let (value, trailer) = encoded
            .get(header.encoded.len()..)
            .and_then(|body| body.split_at_checked(value_len))
            .ok_or(BAD_LAYOUT)?;
        let expected: &[u8] = if header.value_len.is_none() {
            &[0, 0]
        } else {
            &[]
        };
        if trailer != expected {
            return Err(BAD_LAYOUT);
        }
        Ok(Element {
            header,
            encoded,
            value,
        })
    }

    /// Return the complete element size in bytes for an already encoded tag.
    pub fn encoded_size(self, tag: &[u8], value_length: usize) -> Result<usize, Error> {
        let mut size = 0;
        // SAFETY: The tag stays borrowed and the output count is separate.
        let status = unsafe {
            ffi::TC_FFI_tlv_encoded_size(
                self as u32,
                tag.as_ptr(),
                tag.len(),
                value_length,
                &mut size,
            )
        };
        check(status)?;
        Ok(size)
    }

    /// Return the written prefix of output. An error leaves the whole buffer unchanged.
    pub fn encode<'a>(
        self,
        tag: &[u8],
        value: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let mut written = 0;
        // SAFETY: Exclusive output and the local count are disjoint from the borrowed inputs.
        let status = unsafe {
            ffi::TC_FFI_tlv_encode(
                self as u32,
                tag.as_ptr(),
                tag.len(),
                value.as_ptr(),
                value.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut written,
            )
        };
        check(status)?;
        output.get(..written).ok_or(BAD_LAYOUT)
    }
}

/// Definite-length siblings borrowing the original field. The first error
/// ends iteration, including `TC_FFI_MORE` for a truncated root.
pub struct Cursor<'a> {
    profile: Profile,
    input: &'a [u8],
    limits: ParseLimits,
    child: bool,
    state: [usize; ffi::TC_FFI_TLV_CURSOR_ENTRIES as usize],
    done: bool,
}

impl<'a> Cursor<'a> {
    fn read_next(&mut self) -> Result<Option<Element<'a>>, Error> {
        let previous = self.state[0];
        // SAFETY: Input remains borrowed. The state array carries the offset and
        // count from the preceding call for this same immutable field.
        let status = unsafe {
            ffi::TC_FFI_tlv_next(
                self.profile as u32,
                span(self.input),
                self.limits.native(),
                u32::from(self.child),
                self.state.as_mut_ptr(),
                self.state.len(),
            )
        };
        if status == ffi::TC_FFI_END {
            return Ok(None);
        }
        check(status)?;
        let [end, _, layout @ ..] = self.state;
        // Root padding can occupy the gap between the previous and actual start.
        let start = end
            .checked_sub(layout[layout.len() - 1])
            .ok_or(BAD_LAYOUT)?;
        if start < previous {
            return Err(BAD_LAYOUT);
        }
        let encoded = self.input.get(start..end).ok_or(BAD_LAYOUT)?;
        let (header, value_len, total) = Profile::header_layout(encoded, layout)?;
        Profile::element_layout(encoded, header, value_len, total).map(Some)
    }
}

impl<'a> Iterator for Cursor<'a> {
    type Item = Result<Element<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.read_next().transpose();
        self.done = !matches!(item, Some(Ok(_)));
        item
    }
}

impl FusedIterator for Cursor<'_> {}

/// Event data is valid only for the duration of the callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'a> {
    /// Absolute byte offset from the start of the field.
    pub offset: usize,
    /// Root elements have depth zero.
    pub depth: usize,
    /// Traversal event at this position in the encoded input.
    pub kind: EventKind<'a>,
    /// Header bytes, primitive contents, or a BER end marker.
    /// The slice is empty when a definite-length element closes.
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Position of a value in a depth-first traversal.
pub enum EventKind<'a> {
    /// Complete tag and length, including a header assembled across chunks.
    Begin(Header<'a>),
    /// Part or all of a primitive value.
    Value,
    /// End of a constructed value.
    Close,
}

/// Return `Err(SinkError)` to reject the message and stop receiving events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinkError;

struct Visitor<F> {
    visit: F,
    panic: Option<Box<dyn std::any::Any + Send>>,
}

impl<F: FnMut(Event<'_>) -> Result<(), SinkError>> Visitor<F> {
    unsafe extern "C" fn dispatch(
        context: *mut c_void,
        kind: u32,
        offset: usize,
        depth: usize,
        data: *const u8,
        length: usize,
        header: *const usize,
    ) -> i32 {
        // SAFETY: run passes a unique visitor to one synchronous native call.
        // No reference to the visitor or event can escape the invocation.
        let visitor = unsafe { &mut *context.cast::<Self>() };
        let result = catch_unwind(AssertUnwindSafe(|| {
            let bytes = if length == 0 {
                &[]
            } else {
                // SAFETY: The ABI lends a contiguous chunk or buffered header
                // until this callback returns.
                unsafe { core::slice::from_raw_parts(data, length) }
            };
            let event_kind = match kind {
                ffi::TC_FFI_TLV_BEGIN => {
                    // SAFETY: BEGIN supplies an aligned, complete header layout.
                    let layout = unsafe { *header.cast::<Layout>() };
                    let (decoded, _, _) =
                        Profile::header_layout(bytes, layout).map_err(|_| SinkError)?;
                    EventKind::Begin(decoded)
                }
                ffi::TC_FFI_TLV_VALUE => EventKind::Value,
                ffi::TC_FFI_TLV_CLOSE => EventKind::Close,
                _ => return Err(SinkError),
            };
            (visitor.visit)(Event {
                offset,
                depth,
                kind: event_kind,
                bytes,
            })
        }));
        match result {
            Ok(Ok(())) => ffi::TC_FFI_OK,
            Ok(Err(SinkError)) => ffi::TC_FFI_SINK_ERROR,
            Err(payload) => {
                // Returning a sink error stops further events before we unwind.
                visitor.panic = Some(payload);
                ffi::TC_FFI_SINK_ERROR
            }
        }
    }

    fn run(visit: F, call: impl FnOnce(ffi::TC_FFI_tlv_visit, *mut c_void) -> i32) -> i32 {
        let mut visitor = Self { visit, panic: None };
        let status = call(
            Some(Self::dispatch),
            core::ptr::from_mut(&mut visitor).cast(),
        );
        if let Some(payload) = visitor.panic {
            resume_unwind(payload);
        }
        status
    }
}

impl Profile {
    /// Iterate over roots, skipping padding only in the selected padded card
    /// profiles. Validation begins on the first call to `next`.
    pub fn cursor(self, input: &[u8], limits: ParseLimits) -> Cursor<'_> {
        Cursor {
            profile: self,
            input,
            limits,
            child: false,
            state: [0; ffi::TC_FFI_TLV_CURSOR_ENTRIES as usize],
            done: false,
        }
    }

    /// Iterate over children of one complete, definite-length constructed
    /// element. Pass its encoded bytes, including the header. Children have
    /// their own element budget and never skip padding.
    pub fn children(self, parent: &[u8], limits: ParseLimits) -> Cursor<'_> {
        Cursor {
            child: true,
            ..self.cursor(parent, limits)
        }
    }

    /// Check framing for the entire field, including every root and child.
    pub fn validate(self, input: &[u8], limits: ParseLimits) -> Result<(), Error> {
        // SAFETY: Input remains live and there is no callback or context.
        check(unsafe {
            ffi::TC_FFI_tlv_walk(
                self as u32,
                span(input),
                limits.native(),
                None,
                core::ptr::null_mut(),
            )
        })
    }

    /// Visit the complete field under one budget with up to 32 nesting frames.
    /// Discard collected events on error. Rejection returns `TC_FFI_SINK_ERROR`.
    /// A visitor panic resumes in Rust after the native call returns.
    pub fn walk(
        self,
        input: &[u8],
        limits: ParseLimits,
        visit: impl FnMut(Event<'_>) -> Result<(), SinkError>,
    ) -> Result<(), Error> {
        check(Visitor::run(visit, |callback, context| {
            // SAFETY: The input and visitor remain borrowed for this synchronous walk.
            unsafe {
                ffi::TC_FFI_tlv_walk(self as u32, span(input), limits.native(), callback, context)
            }
        }))
    }

    /// Start an incremental decoder. All chunks share the supplied limits.
    pub fn stream(self, limits: ParseLimits) -> Result<Stream, Error> {
        let mut stream = Stream {
            storage: Storage::new(Stream::workspace_size(), 1)?,
        };
        // SAFETY: The native decoder accepts byte-aligned workspace and copies
        // the limits. The owned storage remains exclusive through finish.
        check(unsafe {
            ffi::TC_FFI_tlv_stream_init(
                &workspace(stream.storage.as_mut_slice()),
                self as u32,
                limits.native(),
            )
        })?;
        Ok(stream)
    }
}

/// Both outcomes mean the entire input chunk was consumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// All supplied elements are complete. More roots may follow.
    AtBoundary,
    /// Supply the next chunk to complete an open element.
    InElement,
}

/// One field in progress. Dropping the decoder clears its private workspace.
pub struct Stream {
    storage: Storage,
}

impl Stream {
    /// Native state size in bytes, zero if the library omits stream decoding.
    pub fn workspace_size() -> usize {
        // SAFETY: Constant size query.
        unsafe { ffi::TC_FFI_tlv_stream_size() }
    }

    /// Feed one chunk. Copy any bytes needed beyond a single callback.
    /// Discard all events if the visitor rejects the message or parsing fails.
    /// A visitor panic resumes after the native call has returned.
    pub fn push(
        &mut self,
        chunk: &[u8],
        visit: impl FnMut(Event<'_>) -> Result<(), SinkError>,
    ) -> Result<Progress, Error> {
        let work = workspace(self.storage.as_mut_slice());
        let status = Visitor::run(visit, |callback, context| {
            // SAFETY: The exclusive decoder borrow prevents reentry. The ABI
            // retains neither the chunk nor the callback after this call.
            unsafe { ffi::TC_FFI_tlv_stream_feed(&work, span(chunk), callback, context) }
        });
        match status {
            ffi::TC_FFI_OK => Ok(Progress::AtBoundary),
            ffi::TC_FFI_MORE => Ok(Progress::InElement),
            error => Err(Error(error)),
        }
    }

    /// Consume the decoder at end of input. A partial element fails validation.
    pub fn finish(mut self) -> Result<(), Error> {
        // SAFETY: The decoder owns the initialized state until this call completes.
        check(unsafe { ffi::TC_FFI_tlv_stream_finish(&workspace(self.storage.as_mut_slice())) })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        wipe(self.storage.as_mut_slice());
    }
}
