// SPDX-License-Identifier: GPL-2.0-or-later
use super::{ccl_status, CclError, Fascn};
use crate::span;
#[cfg(tc_capability = "twic-ccl-index-source")]
use core::ffi::c_void;
use core::{marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

/// Packed, sorted 25-byte FASC-N keys in caller-owned memory.
#[cfg(tc_capability = "twic-ccl-index-memory")]
pub struct PackedKeys<'a> {
    image: sys::TC_bytes,
    borrowed: PhantomData<&'a [u8]>,
}

#[cfg(tc_capability = "twic-ccl-index-memory")]
impl<'a> PackedKeys<'a> {
    /// Describe an image. Opening the index validates its size and key order.
    pub fn new(image: &'a [u8]) -> Self {
        Self {
            image: span(image),
            borrowed: PhantomData,
        }
    }
}

/// A backing store failed to read a requested key.
#[cfg(tc_capability = "twic-ccl-index-source")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceError;

/// Random access to sorted FASC-N keys.
///
/// Keep each key at the same position for the lifetime of its index. The
/// implementation may reuse a buffer for successive reads.
#[cfg(tc_capability = "twic-ccl-index-source")]
pub trait KeySource {
    /// Read the key at the requested position into the caller's buffer.
    fn read_key(&mut self, position: usize) -> Result<&Fascn, SourceError>;
}

/// Validated key order and a bounded binary membership search.
pub struct Index<'a> {
    native: sys::TC_TWIC_CCL_index,
    borrowed: PhantomData<&'a mut ()>,
}

impl<'a> Index<'a> {
    /// Open an index over a packed image.
    #[cfg(tc_capability = "twic-ccl-index-memory")]
    pub fn from_memory(keys: &'a PackedKeys<'_>, max_records: usize) -> Result<Self, CclError> {
        let mut native = MaybeUninit::uninit();
        // SAFETY: The index borrows the stable keys descriptor for its entire lifetime.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_index_from_memory(&keys.image, max_records, native.as_mut_ptr())
        })?;
        Ok(Self {
            // SAFETY: Successful memory indexing initialized the descriptor.
            native: unsafe { native.assume_init() },
            borrowed: PhantomData,
        })
    }

    /// Validate the key count and ordering before using random-access lookup.
    ///
    /// Source callbacks must return without panicking across the native call.
    #[cfg(tc_capability = "twic-ccl-index-source")]
    pub fn from_source<S: KeySource>(
        source: &'a mut S,
        count: usize,
        max_records: usize,
    ) -> Result<Self, CclError> {
        unsafe extern "C" fn read<S: KeySource>(
            context: *mut c_void,
            position: usize,
            out: *mut sys::TC_bytes,
        ) -> sys::TC_status {
            // SAFETY: The index holds the source borrow. Native lookup consumes the
            // returned bytes before calling the source again.
            let source = unsafe { &mut *context.cast::<S>() };
            match source.read_key(position) {
                Ok(key) => {
                    // SAFETY: The native reader supplies a writable span and consumes it synchronously.
                    unsafe { *out = span(key) };
                    sys::TC_result_TC_RESULT_OK
                }
                Err(SourceError) => sys::TC_result_TC_RESULT_ERROR,
            }
        }

        let descriptor = sys::TC_TWIC_CCL_source {
            context: (source as *mut S).cast(),
            count,
            read: Some(read::<S>),
        };
        let mut native = MaybeUninit::uninit();
        // SAFETY: C copies the descriptor and the index keeps the exclusive source borrow.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_index_prepare(&descriptor, max_records, native.as_mut_ptr())
        })?;
        Ok(Self {
            // SAFETY: Successful preparation filled the source-backed index.
            native: unsafe { native.assume_init() },
            borrowed: PhantomData,
        })
    }

    #[cfg(all(
        tc_capability = "twic-ccl-index-source",
        tc_capability = "twic-ccl-snapshot"
    ))]
    pub(super) fn native(&self) -> &sys::TC_TWIC_CCL_index {
        &self.native
    }

    /// Search for a key, making at most `max_reads` backing-store reads.
    pub fn contains(&mut self, fascn: &Fascn, max_reads: usize) -> Result<bool, CclError> {
        let mut listed = 0;
        // SAFETY: The query retains its source borrow and writes only to the local flag.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_index_contains(&self.native, span(fascn), max_reads, &mut listed)
        })?;
        Ok(listed != 0)
    }
}
