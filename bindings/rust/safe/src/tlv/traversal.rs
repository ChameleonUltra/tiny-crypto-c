// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
use core::ffi::c_void;
#[cfg(any(tc_tlv_tree, tc_tlv_stream))]
use core::mem::MaybeUninit;
#[cfg(tc_tlv_stream)]
use core::{marker::PhantomData, slice};

use super::{ffi, span, Error, Frames, Limits};
#[cfg(tc_tlv_tree)]
use super::{read_status, Element};
#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
use super::{status, Header};

#[cfg(tc_tlv_tree)]
pub(super) fn read_tree<'input, const N: usize>(
    input: &'input [u8],
    profile: ffi::TC_TLV_profile,
    limits: Limits,
    frames: &mut Frames<N>,
) -> Result<Element<'input>, Error> {
    let mut output = MaybeUninit::uninit();
    // SAFETY: The decoder initializes each frame before use and retains no scratch pointer.
    unsafe {
        read_status(ffi::TC_TLV_read_tree(
            span(input),
            profile,
            &limits.into(),
            frames.native(),
            output.as_mut_ptr(),
        ))?;
        Element::from_native(input, output.assume_init(), profile)
    }
}

#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
/// One event with a byte offset in the entire field and a zero-based depth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event<'bytes> {
    /// Byte offset within the original encoding.
    pub offset: usize,
    /// Number of enclosing constructed elements.
    pub depth: usize,
    /// Traversal event at this position in the encoded input.
    pub kind: EventKind,
    /// The exact header, a primitive value chunk, or a BER end-of-contents marker.
    /// A definite close has an empty slice.
    pub bytes: &'bytes [u8],
}

#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
/// The part of the element represented by a traversal event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    /// A complete tag and length field.
    Begin(Header),
    /// A chunk of primitive content.
    Value,
    /// The element is complete.
    Close,
}

#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
impl<'bytes> Event<'bytes> {
    fn new(native: &ffi::TC_TLV_event, bytes: &'bytes [u8]) -> Self {
        let kind = match native.kind {
            ffi::TC_TLV_event_kind_TC_TLV_BEGIN => {
                EventKind::Begin(Header::from_native(&native.header))
            }
            ffi::TC_TLV_event_kind_TC_TLV_VALUE => EventKind::Value,
            _ => EventKind::Close,
        };
        Self {
            offset: native.offset,
            depth: native.depth,
            kind,
            bytes,
        }
    }
}

#[cfg(any(tc_tlv_walk, tc_tlv_stream))]
unsafe extern "C" fn dispatch<F: FnMut(&ffi::TC_TLV_event)>(
    user: *mut c_void,
    event: *const ffi::TC_TLV_event,
) {
    // SAFETY: The synchronous native call keeps both the callback and the event alive.
    unsafe { (&mut *user.cast::<F>())(&*event) };
}

#[cfg(tc_tlv_walk)]
pub(super) fn walk<'input, const N: usize>(
    input: &'input [u8],
    profile: ffi::TC_TLV_profile,
    limits: Limits,
    frames: &mut Frames<N>,
    mut visit: impl FnMut(Event<'input>),
) -> Result<(), Error> {
    fn run<F: FnMut(&ffi::TC_TLV_event)>(
        input: &[u8],
        profile: ffi::TC_TLV_profile,
        limits: Limits,
        frames: ffi::TC_TLV_frames,
        callback: &mut F,
    ) -> Result<(), Error> {
        // SAFETY: C borrows the callback and frames for this call only.
        unsafe {
            status(ffi::TC_TLV_walk(
                span(input),
                profile,
                &limits.into(),
                frames,
                Some(dispatch::<F>),
                (callback as *mut F).cast(),
            ))
        }
    }
    let mut fault = false;
    run(
        input,
        profile,
        limits,
        frames.native(),
        &mut |event: &ffi::TC_TLV_event| {
            let bytes = event
                .offset
                .checked_add(event.bytes.length)
                .and_then(|end| input.get(event.offset..end));
            match bytes {
                Some(bytes) if !fault => visit(Event::new(event, bytes)),
                _ => fault = true,
            }
        },
    )?;
    if fault {
        Err(Error::NativeFailure)
    } else {
        Ok(())
    }
}

#[cfg(tc_tlv_stream)]
/// An incremental decoder that borrows its nesting scratch until finishing.
pub struct Stream<'scratch> {
    native: ffi::TC_TLV_stream,
    scratch: PhantomData<&'scratch mut ffi::TC_TLV_frame>,
}

#[cfg(tc_tlv_stream)]
/// Where the decoder stopped after accepting a complete chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Every element supplied so far is complete.
    AtBoundary,
    /// The next chunk continues the current element.
    InElement,
}

#[cfg(tc_tlv_stream)]
impl<'scratch> Stream<'scratch> {
    pub(super) fn new<const N: usize>(
        profile: ffi::TC_TLV_profile,
        limits: Limits,
        frames: &'scratch mut Frames<N>,
    ) -> Result<Self, Error> {
        let mut native = MaybeUninit::uninit();
        // SAFETY: The mutable borrow keeps the frame array alive and exclusive.
        unsafe {
            status(ffi::TC_TLV_stream_init(
                native.as_mut_ptr(),
                profile,
                &limits.into(),
                frames.native(),
            ))?;
            Ok(Self {
                native: native.assume_init(),
                scratch: PhantomData,
            })
        }
    }

    /// Consume a chunk and visit events. Event bytes are valid only during the
    /// callback, which must return normally. Wait for `finish` before acting on
    /// events. If a decode fails, discard the partial message and its events.
    pub fn push(
        &mut self,
        chunk: &[u8],
        mut visit: impl for<'bytes> FnMut(Event<'bytes>),
    ) -> Result<Progress, Error> {
        fn run<F: FnMut(&ffi::TC_TLV_event)>(
            stream: &mut ffi::TC_TLV_stream,
            chunk: &[u8],
            callback: &mut F,
        ) -> ffi::TC_TLV_result {
            // SAFETY: C consumes the chunk synchronously and retains no callback pointer.
            unsafe {
                ffi::TC_TLV_stream_feed(
                    stream,
                    span(chunk),
                    Some(dispatch::<F>),
                    (callback as *mut F).cast(),
                )
            }
        }
        let result = run(&mut self.native, chunk, &mut |event: &ffi::TC_TLV_event| {
            let bytes = if event.bytes.length == 0 {
                &[]
            } else {
                // SAFETY: C borrows these bytes from the current chunk or its header buffer.
                unsafe { slice::from_raw_parts(event.bytes.data, event.bytes.length) }
            };
            visit(Event::new(event, bytes));
        });
        if result == ffi::TC_result_TC_RESULT_MORE {
            return Ok(Progress::InElement);
        }
        status(result)?;
        Ok(Progress::AtBoundary)
    }

    /// Complete the message and release scratch. A partial element returns `Error::Invalid`.
    pub fn finish(mut self) -> Result<(), Error> {
        // SAFETY: The decoder remains initialized and owns its scratch borrow.
        unsafe { status(ffi::TC_TLV_stream_finish(&mut self.native)) }
    }
}
