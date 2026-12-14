// SPDX-License-Identifier: GPL-2.0-or-later
use super::{ccl_status, CclError, Record};
use crate::span;
use core::{ffi::c_void, marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

/// A staging callback rejected a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinkError;

/// Bounded CSV import that stages complete records through a callback.
pub struct Stream<'a, F: FnMut(Record) -> Result<(), SinkError>> {
    native: sys::TC_TWIC_CCL_stream,
    sink: PhantomData<&'a mut F>,
}

impl<'a, F: FnMut(Record) -> Result<(), SinkError>> Stream<'a, F> {
    /// Set inclusive byte and record limits. The callback must return without
    /// panicking across the native call.
    pub fn new(sink: &'a mut F, max_bytes: usize, max_records: usize) -> Result<Self, CclError> {
        unsafe extern "C" fn stage<F: FnMut(Record) -> Result<(), SinkError>>(
            context: *mut c_void,
            record: *const sys::TC_TWIC_CCL_record,
        ) -> sys::TC_status {
            // SAFETY: The stream borrows this callback exclusively until it is consumed.
            let callback = unsafe { &mut *context.cast::<F>() };
            // SAFETY: The parser lends one initialized record for this callback.
            match callback(Record::from_native(unsafe { &*record })) {
                Ok(()) => sys::TC_result_TC_RESULT_OK,
                Err(SinkError) => sys::TC_result_TC_RESULT_ERROR,
            }
        }

        let mut native = MaybeUninit::uninit();
        // SAFETY: The stream borrows its sink exclusively and stores the matching callback.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_stream_init(
                native.as_mut_ptr(),
                max_bytes,
                max_records,
                Some(stage::<F>),
                (sink as *mut F).cast(),
            )
        })?;
        Ok(Self {
            // SAFETY: The successful initializer installed the callback and its context.
            native: unsafe { native.assume_init() },
            sink: PhantomData,
        })
    }

    /// Feed a chunk. Complete records are staged immediately. The first
    /// error is returned again on subsequent calls.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), CclError> {
        // SAFETY: The parser consumes this chunk synchronously under an exclusive borrow.
        ccl_status(unsafe { sys::TC_TWIC_CCL_stream_update(&mut self.native, span(chunk)) })
    }

    /// Check for a nonempty list ending at a record boundary. Verify the
    /// download's provenance and freshness before publishing staged records.
    pub fn finish(mut self) -> Result<usize, CclError> {
        // SAFETY: Consuming the stream keeps the borrowed sink live through the last record.
        ccl_status(unsafe { sys::TC_TWIC_CCL_stream_finish(&mut self.native) })?;
        Ok(self.native.records)
    }
}
