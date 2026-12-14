// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! TWIC canceled card list checks for the installed host ABI.
//! Use the host module with the generated `ffi` and shared `parse` modules.

pub use super::parse::Error;
use super::{
    ffi,
    parse::{callback_status, check, span, workspace, Storage},
};
use std::ffi::c_void;

const KEY_BYTES: usize = ffi::TC_FFI_FASCN_BYTES as usize;
/// Binary identifier from a TWIC card.
pub type Fascn = [u8; KEY_BYTES];

/// Scan all rows for a binary FASC-N. Absence applies only to this CSV input.
pub fn contains(csv: &[u8], fascn: &Fascn, max_records: usize) -> Result<bool, Error> {
    let mut listed = 0;
    // SAFETY: The input slices outlive the synchronous scan and the result is separate.
    let status = unsafe {
        ffi::TC_FFI_twic_ccl_contains(
            csv.as_ptr(),
            csv.len(),
            fascn.as_ptr(),
            fascn.len(),
            max_records,
            &mut listed,
        )
    };
    match status {
        ffi::TC_FFI_OK => Ok(listed != 0),
        other => Err(Error(other)),
    }
}

/// Trusted publication and completed retrieval times in Unix seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Publication time attributed to the cancellation list.
    pub published_at: u64,
    /// Time the local reader received the list.
    pub received_at: u64,
}

/// The current Unix time, inclusive age limit in seconds and publication floor.
#[derive(Clone, Copy, Debug)]
pub struct FreshnessPolicy {
    /// Time against which the publication age is measured.
    pub now: u64,
    /// Maximum permitted age of the cancellation list.
    pub max_age: u64,
    /// Earliest acceptable publication, to prevent rollback.
    pub minimum_publication: u64,
}

impl FreshnessPolicy {
    /// Return false only for a stale publication. Invalid timestamps return an error.
    pub fn is_fresh(&self, metadata: Metadata) -> Result<bool, Error> {
        // SAFETY: Only integer values cross the ABI boundary.
        let status = unsafe {
            ffi::TC_FFI_twic_ccl_check_freshness(
                metadata.published_at,
                metadata.received_at,
                self.now,
                self.max_age,
                self.minimum_publication,
            )
        };
        match status {
            ffi::TC_FFI_OK => Ok(true),
            ffi::TC_FFI_STALE => Ok(false),
            other => Err(Error(other)),
        }
    }
}

type Packed = [u8; ffi::TC_FFI_TWIC_CCL_RECORD_BYTES as usize];

/// One identifier and the date it was added to the list.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Record {
    /// Federal Agency Smart Credential Number.
    pub fascn: Fascn,
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
}

impl From<&Packed> for Record {
    fn from(bytes: &Packed) -> Self {
        let mut fascn = [0; KEY_BYTES];
        let (key, date) = bytes.split_at(KEY_BYTES);
        fascn.copy_from_slice(key);
        Self {
            fascn,
            year: u16::from_be_bytes([date[0], date[1]]),
            month: date[2],
            day: date[3],
        }
    }
}

/// Decode a single CSV record without its line terminator.
pub fn read_record(line: &[u8]) -> Result<Record, Error> {
    let mut bytes = [0; ffi::TC_FFI_TWIC_CCL_RECORD_BYTES as usize];
    // SAFETY: The fixed-width output is separate from the borrowed line.
    check(unsafe { ffi::TC_FFI_twic_ccl_read(span(line), workspace(&mut bytes)) })?;
    Ok(Record::from(&bytes))
}

// The allocation stays at a fixed address. Its private pointer keeps each
// handle and lease local to one thread. No slice aliases the native state.
struct Workspace {
    _storage: Storage,
    native: ffi::TC_FFI_workspace,
}

impl Workspace {
    fn new(size: usize, alignment: usize) -> Result<Self, Error> {
        if alignment == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        if size == 0 {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        let mut storage = Storage::new(size, alignment)?;
        let native = workspace(storage.as_mut_slice());
        Ok(Self {
            _storage: storage,
            native,
        })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        // SAFETY: All leases and callbacks have finished before deallocation.
        unsafe { ffi::TC_FFI_twic_ccl_clear(&self.native) };
    }
}

/// Reject a row and stop this import.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinkError;

/// Incremental CSV import. Stage records privately until finish succeeds.
pub struct Stream<F> {
    work: Workspace,
    sink: F,
    count: usize,
}

impl<F: FnMut(Record) -> Result<(), SinkError>> Stream<F> {
    /// Bound the entire import, including row terminators.
    pub fn new(sink: F, max_bytes: usize, max_records: usize) -> Result<Self, Error> {
        // SAFETY: Constant size and alignment queries.
        let work = unsafe {
            Workspace::new(
                ffi::TC_FFI_twic_ccl_stream_size(),
                ffi::TC_FFI_twic_ccl_stream_alignment(),
            )?
        };
        // SAFETY: Fresh, zeroed and aligned storage stays stationary.
        check(unsafe { ffi::TC_FFI_twic_ccl_stream_init(&work.native, max_bytes, max_records) })?;
        Ok(Self {
            work,
            sink,
            count: 0,
        })
    }

    /// A rejected row or unwinding callback leaves a sticky sink error.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
        unsafe extern "C" fn visit<F: FnMut(Record) -> Result<(), SinkError>>(
            context: *mut c_void,
            bytes: *const u8,
        ) -> i32 {
            callback_status(
                || {
                    // SAFETY: Each synchronous visit borrows the stack pair
                    // exclusively and copies the native record before returning.
                    let (sink, count) = unsafe { &mut *context.cast::<(&mut F, &mut usize)>() };
                    let record = unsafe { &*bytes.cast::<Packed>() };
                    if sink(Record::from(record)).is_err() {
                        return false;
                    }
                    **count += 1;
                    true
                },
                ffi::TC_FFI_SINK_ERROR,
            )
        }
        let mut context = (&mut self.sink, &mut self.count);
        // SAFETY: Only the native state and callback pair can change. Both
        // are disjoint and the callback context expires when update returns.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_stream_update(
                &self.work.native,
                span(chunk),
                Some(visit::<F>),
                std::ptr::from_mut(&mut context).cast(),
            )
        })
    }

    /// Complete validation and return the accepted record count.
    pub fn finish(self) -> Result<usize, Error> {
        // SAFETY: Consuming the stream guarantees one finalization.
        check(unsafe { ffi::TC_FFI_twic_ccl_stream_finish(&self.work.native) })?;
        Ok(self.count)
    }
}

/// The requested key could not be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceError;

/// Owned, validated copy of sorted binary keys.
pub struct Index(Workspace);

impl Index {
    /// Required native bytes, or None for unsupported or unrepresentable sizes.
    pub fn size(count: usize) -> Option<usize> {
        // SAFETY: Scalar query.
        let size = unsafe { ffi::TC_FFI_twic_ccl_index_size(count) };
        (size != 0).then_some(size)
    }

    fn allocate(count: usize, max_records: usize) -> Result<Self, Error> {
        if count == 0 {
            return Err(Error(ffi::TC_FFI_INVALID));
        }
        if count > max_records {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        // SAFETY: Constant alignment query.
        let alignment = unsafe { ffi::TC_FFI_twic_ccl_index_alignment() };
        Ok(Self(Workspace::new(
            Self::size(count).unwrap_or(0),
            alignment,
        )?))
    }

    /// Copy a packed image of consecutive 25-byte keys.
    pub fn from_memory(image: &[u8], max_records: usize) -> Result<Self, Error> {
        if image.len() % KEY_BYTES != 0 {
            return Err(Error(ffi::TC_FFI_INVALID));
        }
        let index = Self::allocate(image.len() / KEY_BYTES, max_records)?;
        // SAFETY: The native index owns the copy after the call.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_index_from_memory(&index.0.native, span(image), max_records)
        })?;
        Ok(index)
    }

    /// Read zero-based keys during construction. Lookups use the owned copy.
    pub fn from_source<F: FnMut(usize) -> Result<Fascn, SourceError>>(
        count: usize,
        max_records: usize,
        mut source: F,
    ) -> Result<Self, Error> {
        unsafe extern "C" fn read<F: FnMut(usize) -> Result<Fascn, SourceError>>(
            context: *mut c_void,
            position: usize,
            key: *mut u8,
        ) -> i32 {
            callback_status(
                || {
                    // SAFETY: The constructor borrows source exclusively for
                    // synchronous calls. Each output is a fresh 25-byte buffer.
                    let source = unsafe { &mut *context.cast::<F>() };
                    let Ok(value) = source(position) else {
                        return false;
                    };
                    unsafe { key.cast::<Fascn>().write(value) };
                    true
                },
                ffi::TC_FFI_SOURCE_ERROR,
            )
        }
        let index = Self::allocate(count, max_records)?;
        // SAFETY: No callback or borrowed source survives preparation.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_index_prepare(
                &index.0.native,
                count,
                max_records,
                Some(read::<F>),
                std::ptr::from_mut(&mut source).cast(),
            )
        })?;
        Ok(index)
    }

    /// Search using at most max_reads key reads.
    pub fn contains(&self, fascn: &Fascn, max_reads: usize) -> Result<bool, Error> {
        let mut listed = 0;
        // SAFETY: Both inputs remain live and separate from the output.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_index_contains(&self.0.native, span(fascn), max_reads, &mut listed)
        })?;
        Ok(listed != 0)
    }
}

/// Serialized publication store. Use at least two slots for replacements.
pub struct Store(Workspace);

impl Store {
    /// Native allocation size, or None for unsupported or invalid dimensions.
    pub fn size(slots: usize, records_per_slot: usize) -> Option<usize> {
        // SAFETY: Scalar query.
        let size = unsafe { ffi::TC_FFI_twic_ccl_store_size(slots, records_per_slot) };
        (size != 0).then_some(size)
    }

    /// Allocate fixed capacity once for every slot.
    pub fn new(slots: usize, records_per_slot: usize) -> Result<Self, Error> {
        if slots == 0 || records_per_slot == 0 {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        // SAFETY: Constant alignment query.
        let alignment = unsafe { ffi::TC_FFI_twic_ccl_store_alignment() };
        let work = Workspace::new(Self::size(slots, records_per_slot).unwrap_or(0), alignment)?;
        // SAFETY: Exclusive, aligned allocation sized for these dimensions.
        check(unsafe { ffi::TC_FFI_twic_ccl_store_init(&work.native, slots, records_per_slot) })?;
        Ok(Self(work))
    }

    /// Stage an owned copy in a free zero-based slot. Authenticate the image
    /// and check freshness independently before publication.
    pub fn prepare(
        &self,
        slot: usize,
        image: &[u8],
        metadata: Metadata,
    ) -> Result<Prepared<'_>, Error> {
        // SAFETY: Serialized native operation copies the image into a free slot.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_store_prepare(
                &self.0.native,
                slot,
                span(image),
                metadata.published_at,
                metadata.received_at,
            )
        })?;
        Ok(Prepared {
            store: self,
            slot: Some(slot),
        })
    }

    /// Borrow the active revision. Returns TC_FFI_UNAVAILABLE before publication.
    pub fn acquire(&self) -> Result<Reader<'_>, Error> {
        let (mut slot, mut revision, mut published_at, mut received_at) = (0, 0, 0, 0);
        // SAFETY: Outputs are separate. Only success creates a release obligation.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_store_acquire(
                &self.0.native,
                &mut slot,
                &mut revision,
                &mut published_at,
                &mut received_at,
            )
        })?;
        Ok(Reader {
            store: self,
            slot,
            revision,
            metadata: Metadata {
                published_at,
                received_at,
            },
        })
    }
}

/// Dropping an unpublished candidate discards it.
#[must_use = "publish the candidate or drop it to discard"]
pub struct Prepared<'a> {
    store: &'a Store,
    slot: Option<usize>,
}

impl Prepared<'_> {
    /// Start with revision zero. A failed publication discards the candidate.
    pub fn publish(mut self, expected_revision: usize) -> Result<(), Error> {
        let slot = self.slot.ok_or(Error(ffi::TC_FFI_ARGUMENT))?;
        // SAFETY: This handle owns the only lease on the prepared slot.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_store_publish(&self.store.0.native, slot, expected_revision)
        })?;
        self.slot = None;
        Ok(())
    }
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            // SAFETY: Only an unpublished slot retains a handle.
            unsafe { ffi::TC_FFI_twic_ccl_store_discard(&self.store.0.native, slot) };
        }
    }
}

/// Acquired revision. Drop it to release the slot even after replacement.
pub struct Reader<'a> {
    store: &'a Store,
    slot: usize,
    revision: usize,
    metadata: Metadata,
}

impl Reader<'_> {
    /// Zero-based slot held by this reader. After replacement, the store can
    /// reuse the slot only when the last reader of this revision drops.
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// Return the publication revision associated with this view.
    pub fn revision(&self) -> usize {
        self.revision
    }

    /// Return the list's publication and receipt times.
    pub fn metadata(&self) -> Metadata {
        self.metadata
    }

    /// A replacement makes further lookups return TC_FFI_STALE.
    pub fn contains(&self, fascn: &Fascn, max_reads: usize) -> Result<bool, Error> {
        let mut listed = 0;
        // SAFETY: This lease pins the slot and the output is disjoint.
        check(unsafe {
            ffi::TC_FFI_twic_ccl_snapshot_contains(
                &self.store.0.native,
                self.slot,
                span(fascn),
                max_reads,
                &mut listed,
            )
        })?;
        Ok(listed != 0)
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        // SAFETY: Exactly one release per non-cloneable acquired handle.
        unsafe { ffi::TC_FFI_twic_ccl_store_release(&self.store.0.native, self.slot) };
    }
}
